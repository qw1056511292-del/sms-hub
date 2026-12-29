"""Tests for SMS Hub v1.1 features: SSE live stream, one-time share links, search, stats, and retention purge."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from sms_hub.mcp_server import McpServer, SmsHubApiClient
from sms_hub.server import AppConfig, create_server


class V11FeaturesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.admin_token = "v11-admin-secret"
        self.cfg = AppConfig(
            api_token=self.admin_token,
            webhook_token=self.admin_token,
            data_dir=Path(self._tmp.name),
            initial_phones=[
                {"phone": "+15550101111", "provider": "push", "country": "US", "label": "SIM-A"},
                {"phone": "+15550102222", "provider": "push", "country": "CA", "label": "SIM-B"},
            ],
            storytrain_client=None,
        )
        self.httpd = create_server("127.0.0.1", 0, self.cfg)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.cfg.close()
        self._tmp.cleanup()

    def _req(
        self,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        token: str | None = None,
        accept: str = "application/json",
    ) -> tuple[int, str]:
        headers = {"Accept": accept}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def _create_member(self, name: str, phones: list[str]) -> str:
        st, raw = self._req(
            "/api/v1/tokens",
            method="POST",
            body={"name": name, "role": "member", "allowed_phones": phones},
            token=self.admin_token,
        )
        self.assertEqual(st, 200)
        return json.loads(raw)["token_info"]["token"]

    def test_search_q_and_mcp_query(self) -> None:
        self._req(
            "/api/v1/phones/+15550101111/ingest",
            method="POST",
            body={"sender": "OpenAI", "content": "Your ChatGPT login code is 314159"},
            token=self.admin_token,
        )
        self._req(
            "/api/v1/phones/+15550102222/ingest",
            method="POST",
            body={"sender": "GitHub", "content": "Sudo notice: no numeric code here"},
            token=self.admin_token,
        )

        st, raw = self._req("/api/v1/messages?q=314159", token=self.admin_token)
        self.assertEqual(st, 200)
        items = json.loads(raw)["messages"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["sender"], "OpenAI")

        st, raw = self._req("/api/v1/messages?q=sudo", token=self.admin_token)
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(raw)["messages"]), 1)

        mcp = McpServer(SmsHubApiClient(self.base, self.admin_token))
        resp = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "get_latest_messages", "arguments": {"q": "chatgpt"}},
            }
        )
        assert resp is not None
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(len(payload["messages"]), 1)
        self.assertEqual(payload["messages"][0]["code"], "314159")

    def test_one_time_share_link_lifecycle_and_rbac(self) -> None:
        member_tok = self._create_member("alice", ["+15550101111"])
        self._req(
            "/api/v1/phones/+15550101111/ingest",
            method="POST",
            body={"sender": "Stripe", "content": "Stripe code: 882244"},
            token=self.admin_token,
        )

        # Member cannot share unauthorized phone
        st, _ = self._req(
            "/api/v1/shares",
            method="POST",
            body={"phone": "+15550102222", "ttl_seconds": 300, "max_views": 1},
            token=member_tok,
        )
        self.assertEqual(st, 403)

        # Member can share authorized phone (burn after 1 view)
        st, raw = self._req(
            "/api/v1/shares",
            method="POST",
            body={"phone": "+15550101111", "ttl_seconds": 300, "max_views": 1, "sender_filter": "Stripe", "label": "QA OTP"},
            token=member_tok,
        )
        self.assertEqual(st, 200)
        share = json.loads(raw)["share"]
        slug = share["slug"]

        # First view (public HTML, no token needed) succeeds and masks phone
        st, html = self._req(f"/s/{slug}", accept="text/html")
        self.assertEqual(st, 200)
        self.assertIn("882244", html)
        self.assertIn("QA OTP", html)
        self.assertNotIn("+15550101111", html)

        # Second view is burned (410 Gone)
        st, raw = self._req(f"/s/{slug}?format=json")
        self.assertEqual(st, 410)
        self.assertEqual(json.loads(raw)["status"], "exhausted")

        # Expired share link returns 410
        exp_share = self.cfg.db.create_share_link("+15550101111", "admin", ttl_seconds=60, max_views=5)
        with self.cfg.db._lock:
            self.cfg.db._conn.execute(
                "UPDATE share_links SET expires_at = ? WHERE id = ?",
                (time.time() - 5, exp_share["id"]),
            )
            self.cfg.db._conn.commit()
        st, raw = self._req(f"/s/{exp_share['slug']}?format=json")
        self.assertEqual(st, 410)
        self.assertEqual(json.loads(raw)["status"], "expired")

        # Revoke works
        st, raw = self._req(
            "/api/v1/shares",
            method="POST",
            body={"phone": "+15550101111", "ttl_seconds": 300, "max_views": 5},
            token=member_tok,
        )
        sid = json.loads(raw)["share"]["id"]
        rslug = json.loads(raw)["share"]["slug"]
        st, _ = self._req(f"/api/v1/shares/{sid}", method="DELETE", token=member_tok)
        self.assertEqual(st, 200)
        st, _ = self._req(f"/s/{rslug}?format=json")
        self.assertEqual(st, 404)

    def test_stats_and_retention_purge(self) -> None:
        old_ts = time.time() - 10 * 86400
        self.cfg.db.ingest_message(
            "+15550101111",
            {"sender": "OldApp", "content": "Old code 100200", "received_at": old_ts},
        )
        rec_new, _ = self.cfg.db.ingest_message(
            "+15550101111",
            {"sender": "OpenAI", "content": "Fresh code 556677"},
        )
        self.cfg.db.ingest_message(
            "+15550102222",
            {"sender": "Carrier", "content": "Welcome to roaming"},
        )

        # Admin sees all 3 messages (2 with OTP)
        st, raw = self._req("/api/v1/stats", token=self.admin_token)
        self.assertEqual(st, 200)
        stats = json.loads(raw)
        self.assertEqual(stats["total_messages"], 3)
        self.assertEqual(stats["otp_hits"], 2)
        self.assertEqual(stats["last_24h"], 2)
        self.assertEqual(len(stats["hourly_24h"]), 24)
        self.assertIn("tokens_count", stats)

        # Member only sees scoped phone stats
        member_tok = self._create_member("bob", ["+15550102222"])
        st, raw = self._req("/api/v1/stats", token=member_tok)
        self.assertEqual(st, 200)
        mstats = json.loads(raw)
        self.assertEqual(mstats["total_messages"], 1)
        self.assertNotIn("tokens_count", mstats)

        # Member cannot delete or purge
        st, _ = self._req(f"/api/v1/messages/{rec_new['seq']}", method="DELETE", token=member_tok)
        self.assertEqual(st, 403)
        st, _ = self._req(
            "/api/v1/admin/messages/purge",
            method="POST",
            body={"older_than_days": 5},
            token=member_tok,
        )
        self.assertEqual(st, 403)

        # Admin purge removes only the 10-day-old message
        st, raw = self._req(
            "/api/v1/admin/messages/purge",
            method="POST",
            body={"older_than_days": 5},
            token=self.admin_token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["deleted"], 1)

        # Admin single-message delete removes rec_new
        st, _ = self._req(f"/api/v1/messages/{rec_new['seq']}", method="DELETE", token=self.admin_token)
        self.assertEqual(st, 200)

        st, raw = self._req("/api/v1/stats", token=self.admin_token)
        self.assertEqual(json.loads(raw)["total_messages"], 1)

    def test_sse_stream_live_push_and_rbac(self) -> None:
        member_tok = self._create_member("carol", ["+15550101111"])
        stream_out: list[str] = []

        def _consume() -> None:
            url = f"{self.base}/api/v1/stream?token={member_tok}&max_events=1"
            with urllib.request.urlopen(url, timeout=5) as resp:
                for raw_line in resp:
                    stream_out.append(raw_line.decode("utf-8", "replace"))

        t = threading.Thread(target=_consume, daemon=True)
        t.start()
        time.sleep(0.2)

        # Unauthorized phone message must NOT leak into carol's stream
        self._req(
            "/api/v1/phones/+15550102222/ingest",
            method="POST",
            body={"sender": "Secret", "content": "Secret code 999000"},
            token=self.admin_token,
        )
        time.sleep(0.1)
        # Authorized phone message MUST arrive immediately
        self._req(
            "/api/v1/phones/+15550101111/ingest",
            method="POST",
            body={"sender": "Cloudflare", "content": "Cloudflare code: 445566"},
            token=self.admin_token,
        )
        t.join(timeout=5)
        joined = "".join(stream_out)
        self.assertIn("event: ready", joined)
        self.assertIn("event: message", joined)
        self.assertIn("445566", joined)
        self.assertNotIn("999000", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
