"""Slack, Discord, Telegram, Feishu, DingTalk, WeCom, and signed Webhook notifier tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sms_hub.notifiers import build_notification_request, send_single_notification


class NotifierPayloadTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_msg = {
            "phone": "+15550101234",
            "local_number": "5550101234",
            "provider": "storytrain",
            "sender": "OpenAI",
            "time": "2026-12-16 15:30:00",
            "content": "Your OpenAI verification code is: 482910",
            "code": "482910",
        }

    def test_feishu_signed_card_and_masking(self) -> None:
        url, headers, body = build_notification_request(
            {
                "channel": "feishu",
                "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/abc",
                "secret": "feishu-sec",
                "mask_phone": True,
            },
            self.sample_msg,
        )
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["msg_type"], "interactive")
        self.assertIn("timestamp", data)
        self.assertIn("sign", data)
        card_text = data["card"]["elements"][0]["content"]
        self.assertIn("+155****1234", card_text)
        self.assertIn("482910", card_text)

    def test_dingtalk_signed_url(self) -> None:
        url, _, body = build_notification_request(
            {
                "channel": "dingtalk",
                "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=xxx",
                "secret": "SEC123456",
            },
            self.sample_msg,
        )
        self.assertIn("&timestamp=", url)
        self.assertIn("&sign=", url)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["msgtype"], "markdown")

    def test_wecom_markdown(self) -> None:
        _, _, body = build_notification_request(
            {"channel": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"},
            self.sample_msg,
        )
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["msgtype"], "markdown")
        self.assertIn("482910", data["markdown"]["content"])

    def test_telegram_copy_text_button(self) -> None:
        url, _, body = build_notification_request(
            {"channel": "telegram", "webhook_url": "123456:BOT_TOKEN", "secret": "-100999"},
            self.sample_msg,
        )
        self.assertEqual(url, "https://api.telegram.org/bot123456:BOT_TOKEN/sendMessage")
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["chat_id"], "-100999")
        btn = data["reply_markup"]["inline_keyboard"][0][0]
        self.assertEqual(btn["copy_text"]["text"], "482910")

    def test_slack_and_discord_payloads(self) -> None:
        _, _, slack_body = build_notification_request(
            {"channel": "slack", "webhook_url": "https://hooks.slack.com/services/T00/B00/XXX"},
            self.sample_msg,
        )
        slack_data = json.loads(slack_body.decode("utf-8"))
        self.assertEqual(slack_data["blocks"][0]["type"], "header")
        self.assertIn("482910", slack_data["blocks"][1]["text"]["text"])

        _, _, discord_body = build_notification_request(
            {"channel": "discord", "webhook_url": "https://discord.com/api/webhooks/123/abc"},
            self.sample_msg,
        )
        discord_data = json.loads(discord_body.decode("utf-8"))
        self.assertEqual(discord_data["embeds"][0]["fields"][0]["name"], "OTP Code")
        self.assertIn("482910", discord_data["embeds"][0]["fields"][0]["value"])

    def test_custom_webhook_hmac_delivery(self) -> None:
        received: dict = {}

        class Receiver(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                received["body"] = self.rfile.read(length)
                received["sig"] = self.headers.get("X-Hub-Signature-256")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        srv = HTTPServer(("127.0.0.1", 0), Receiver)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            secret = "wh-secret-xyz"
            ok, detail = send_single_notification(
                {
                    "channel": "webhook",
                    "webhook_url": f"http://127.0.0.1:{srv.server_address[1]}/hook",
                    "secret": secret,
                },
                self.sample_msg,
            )
            self.assertTrue(ok, detail)
            expected = "sha256=" + hmac.new(secret.encode(), received["body"], hashlib.sha256).hexdigest()
            self.assertEqual(received["sig"], expected)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
