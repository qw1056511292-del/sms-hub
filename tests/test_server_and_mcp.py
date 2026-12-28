"""Unified HTTP API, Web Console, SmsForwarder compatibility, and stdio MCP integration tests."""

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


class ServerAndMcpIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.admin_token = "root-admin-secret-999"
        self.cfg = AppConfig(
            api_token=self.admin_token,
            webhook_token=self.admin_token,
            data_dir=Path(self._tmp.name),
            initial_phones=[
                {"phone": "+15550101234", "provider": "storytrain", "country": "Canada"},
                {"phone": "+15550105678", "provider": "roamless", "country": "United States"},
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
        self.cfg.db.close()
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

    def test_web_ui_and_health(self) -> None:
        st, html = self._req("/ui", accept="text/html")
        self.assertEqual(st, 200)
        self.assertIn("SMS Hub", html)
        self.assertIn("API_BASE", html)

        st, raw = self._req("/health")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["phones_count"], 2)

    def test_rbac_member_and_ingest_tokens_over_http(self) -> None:
        st, raw = self._req(
            "/api/v1/tokens",
            method="POST",
            body={"name": "ops-alice", "role": "member", "allowed_phones": ["+15550105678"]},
            token=self.admin_token,
        )
        self.assertEqual(st, 200)
        member_tok = json.loads(raw)["token_info"]["token"]

        st, raw = self._req(
            "/api/v1/tokens",
            method="POST",
            body={"name": "phone-bridge", "role": "ingest", "allowed_phones": ["+15550105678"]},
            token=self.admin_token,
        )
        self.assertEqual(st, 200)
        ingest_tok = json.loads(raw)["token_info"]["token"]

        st, _ = self._req(
            "/api/v1/phones/+15550105678/ingest",
            method="POST",
            body={"sender": "OpenAI", "content": "Your code is 778899"},
            token=ingest_tok,
        )
        self.assertEqual(st, 200)

        st, _ = self._req("/api/v1/phones/+15550105678/messages", token=ingest_tok)
        self.assertEqual(st, 403)

        st, _ = self._req(
            "/api/v1/phones/+15550101234/ingest",
            method="POST",
            body={"sender": "Other", "content": "Code 111111"},
            token=ingest_tok,
        )
        self.assertEqual(st, 403)

        st, raw = self._req("/api/v1/phones/5550105678/code", token=member_tok)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["code"], "778899")

        st, _ = self._req("/api/v1/phones/+15550101234/code", token=member_tok)
        self.assertEqual(st, 403)

        st, _ = self._req("/api/v1/audit", token=member_tok)
        self.assertEqual(st, 403)

        st, raw = self._req("/api/v1/audit", token=self.admin_token)
        self.assertEqual(st, 200)
        actions = [(x["actor_name"], x["action"]) for x in json.loads(raw)["logs"]]
        self.assertIn(("ops-alice", "get_code"), actions)

    def test_smsforwarder_webhook_13digit_timestamp(self) -> None:
        st, raw = self._req(
            "/webhook/smsforwarder",
            method="POST",
            body={
                "from": "10690001",
                "msg": "Your verification code is 429108, valid for 5 minutes.",
                "sim_info": "SIM1_Carrier_+15550109999",
                "timestamp": "1765868400000",
            },
            token=self.admin_token,
        )
        self.assertEqual(st, 200)
        rec = json.loads(raw)["record"]
        self.assertEqual(rec["phone"], "+15550109999")
        self.assertEqual(rec["code"], "429108")
        self.assertEqual(rec["provider"], "smsforwarder")

    def test_mcp_server_end_to_end(self) -> None:
        mcp = McpServer(SmsHubApiClient(self.base, self.admin_token))

        init_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "sms-hub-mcp")

        tools_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_resp is not None
        tools = tools_resp["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        self.assertTrue({"list_phones", "get_latest_code", "wait_for_code", "ingest_sms"}.issubset(tool_names))
        for tool in tools:
            ann = tool.get("annotations") or {}
            for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                self.assertIsInstance(ann.get(key), bool, f"{tool['name']} missing boolean {key}")

        wait_out: dict = {}

        def _wait() -> None:
            wait_out["resp"] = mcp.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "wait_for_code",
                        "arguments": {"phone": "+15550105678", "timeout": 5, "sender": "Claude"},
                    },
                }
            )

        t = threading.Thread(target=_wait)
        t.start()
        time.sleep(0.15)
        mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ingest_sms",
                    "arguments": {
                        "phone": "+15550105678",
                        "sender": "Claude",
                        "content": "Claude verification code: 604912",
                    },
                },
            }
        )
        t.join(timeout=5)
        resp = wait_out["resp"]
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["code"], "604912")


if __name__ == "__main__":
    unittest.main(verbosity=2)
