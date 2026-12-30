"""Tests for SMS Hub v1.2: SMS enrichment, zero-race cursor/after_seq, agent-config, MCP v1.2, and integrations."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from integrations.openai_agents_tools import ANTHROPIC_TOOLS, OPENAI_TOOLS, dispatch_tool_call
from integrations.playwright.sms_hub_otp import SmsHubOtpHelper
from sms_hub.agent_config import build_agent_configs
from sms_hub.extract import classify_sms, extract_expires_hint, extract_links
from sms_hub.mcp_server import McpServer, SmsHubApiClient
from sms_hub.server import AppConfig, create_server


class V12AgentBridgeTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.admin_token = "v12-admin-secret"
        self.cfg = AppConfig(
            api_token=self.admin_token,
            webhook_token=self.admin_token,
            data_dir=Path(self._tmp.name),
            initial_phones=[{"phone": "+15550101234", "provider": "push", "country": "US"}],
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

    def _req(self, path: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
        headers = {"Accept": "application/json", "Authorization": f"Bearer {self.admin_token}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_classify_sms_enrichment(self) -> None:
        otp = classify_sms("OpenAI", "Your ChatGPT verification code is 928374. Valid for 10 minutes.")
        self.assertEqual(otp["category"], "otp")
        self.assertEqual(otp["service_guess"], "OpenAI")
        self.assertEqual(otp["expires_hint"], "10 minutes")

        ml = classify_sms("Linear", "Verify your login at https://linear.app/magic?t=abc123.")
        self.assertEqual(ml["category"], "magic_link")
        self.assertEqual(ml["links"], ["https://linear.app/magic?t=abc123"])
        self.assertEqual(ml["service_guess"], "Linear")

        sec = classify_sms("GitHub", "Security notice: new login detected from Tokyo.")
        self.assertEqual(sec["category"], "security_alert")
        self.assertEqual(sec["service_guess"], "GitHub")

        dlv = classify_sms("Courier", "Your package has been delivered to locker B12.")
        self.assertEqual(dlv["category"], "delivery")

        bill = classify_sms("Stripe", "Payment successful for invoice #4021.")
        self.assertEqual(bill["category"], "billing")

        self.assertEqual(extract_links("See https://example.com/a, and https://example.com/a."), ["https://example.com/a"])
        self.assertEqual(extract_expires_hint("验证码有效期为5分钟"), "5分钟")

    def test_zero_race_cursor_and_extract_mode(self) -> None:
        # Step 1: Capture cursor BEFORE SMS arrives
        st, cur = self._req("/api/v1/phones/+15550101234/cursor")
        self.assertEqual(st, 200)
        seq = cur["seq"]

        # Step 2: Simulate SMS arriving BEFORE /wait is even called (classic race condition!)
        self._req(
            "/api/v1/phones/+15550101234/ingest",
            method="POST",
            body={"sender": "Linear", "content": "Click to verify: https://linear.app/login?x=1"},
        )
        self._req(
            "/api/v1/phones/+15550101234/ingest",
            method="POST",
            body={"sender": "OpenAI", "content": "Your verification code is 718293, valid for 5 minutes."},
        )

        # Step 3a: extract=link catches the magic link immediately
        st, link_hit = self._req(
            f"/api/v1/phones/+15550101234/wait?after_seq={seq}&extract=link&timeout=3"
        )
        self.assertEqual(st, 200)
        self.assertEqual(link_hit["category"], "magic_link")
        self.assertEqual(link_hit["links"], ["https://linear.app/login?x=1"])

        # Step 3b: extract=code catches the OTP immediately (skipping the link message)
        st, code_hit = self._req(
            f"/api/v1/phones/+15550101234/wait?after_seq={seq}&extract=code&timeout=3"
        )
        self.assertEqual(st, 200)
        self.assertEqual(code_hit["code"], "718293")
        self.assertEqual(code_hit["expires_hint"], "5 minutes")
        self.assertEqual(code_hit["service_guess"], "OpenAI")

    def test_mcp_new_tools_and_agent_wrappers(self) -> None:
        mcp = McpServer(SmsHubApiClient(self.base, self.admin_token))
        tools_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools_resp is not None
        tools = tools_resp["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("get_inbox_cursor", names)
        self.assertIn("create_share_link", names)
        self.assertEqual(len(OPENAI_TOOLS), len(tools))
        self.assertEqual(len(ANTHROPIC_TOOLS), len(tools))

        # Test Playwright Python helper context manager with zero race
        helper = SmsHubOtpHelper(self.base, self.admin_token)
        with helper.expect_code("+15550101234", sender="Stripe", timeout=5) as handle:
            self._req(
                "/api/v1/phones/+15550101234/ingest",
                method="POST",
                body={"sender": "Stripe", "content": "Stripe code is 654321"},
            )
        self.assertEqual(handle.result["code"], "654321")

        # Test OpenAI/Anthropic Python dispatcher directly
        cur = dispatch_tool_call("get_inbox_cursor", {"phone": "+15550101234"}, base_url=self.base, token=self.admin_token)
        self.assertGreaterEqual(cur["seq"], 1)

        share_res = dispatch_tool_call(
            "create_share_link",
            {"phone": "+15550101234", "ttl_seconds": 300, "max_views": 1, "label": "Agent Share"},
            base_url=self.base,
            token=self.admin_token,
        )
        self.assertTrue(share_res["share_url"].startswith(self.base + "/s/"))

    def test_agent_config_generator_no_secret_leak(self) -> None:
        cfg = build_agent_configs("https://sms.example.com/")
        self.assertEqual(cfg["url"], "https://sms.example.com")
        self.assertIn("${SMS_HUB_TOKEN}", json.dumps(cfg["cursor"]))
        self.assertIn("after_seq=", cfg["curl_zero_race"])
        self.assertNotIn(self.admin_token, json.dumps(cfg))

        st, api_cfg = self._req("/api/v1/agent-config?url=https://hub.test")
        self.assertEqual(st, 200)
        self.assertEqual(api_cfg["url"], "https://hub.test")
        self.assertNotIn(self.admin_token, json.dumps(api_cfg))


if __name__ == "__main__":
    unittest.main(verbosity=2)
