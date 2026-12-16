"""SQLite persistence, legacy JSONL migration, multi-tenant RBAC, and audit tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sms_hub.db import SmsHubDB


class DbAndRbacTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = SmsHubDB(
            Path(self._tmp.name),
            initial_phones=[
                {"phone": "+15550101234", "provider": "storytrain", "country": "Canada"},
                {"phone": "+15550105678", "provider": "roamless", "country": "United States"},
            ],
        )

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_phone_normalization_and_dedup(self) -> None:
        rec1, new1 = self.db.ingest_message(
            "+15550105678",
            {"sender": "OpenAI", "content": "Code 482910", "time": "12:17", "provider": "roamless"},
        )
        rec2, new2 = self.db.ingest_message(
            "5550105678",
            {"sender": "OpenAI", "content": "Code 482910", "time": "12:17", "provider": "roamless"},
        )
        self.assertTrue(new1)
        self.assertFalse(new2)
        self.assertEqual(rec1["seq"], rec2["seq"])
        self.assertEqual(self.db.resolve_local_key("15550105678"), "5550105678")

    def test_member_token_phone_and_sender_isolation(self) -> None:
        self.db.ingest_message("+15550101234", {"sender": "Stripe", "content": "OTP 111222"})
        self.db.ingest_message("+15550105678", {"sender": "OpenAI", "content": "OTP 333444"})
        self.db.ingest_message("+15550105678", {"sender": "Bank", "content": "OTP 555666"})

        tok = self.db.create_token(
            name="ops-alice",
            role="member",
            allowed_phones=["+15550105678"],
            sender_allowlist=["OpenAI"],
        )
        principal = self.db.authenticate_token(tok["token"], root_admin_token="root-xyz")
        self.assertIsNotNone(principal)
        assert principal is not None
        self.assertFalse(principal.is_admin)
        self.assertTrue(principal.can_access_phone("5550105678"))
        self.assertFalse(principal.can_access_phone("+15550101234"))

        phones = self.db.list_phones(principal=principal)
        self.assertEqual([p["phone"] for p in phones], ["+15550105678"])

        msgs = self.db.list_messages(principal=principal)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["code"], "333444")

        self.assertTrue(self.db.revoke_token(tok["id"]))
        self.assertIsNone(self.db.authenticate_token(tok["token"], root_admin_token="root-xyz"))

    def test_legacy_jsonl_auto_migration(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "phones.json").write_text(
                json.dumps([{"phone": "+15550105678", "provider": "roamless"}]), encoding="utf-8"
            )
            (p / "messages.jsonl").write_text(
                json.dumps({"phone": "+15550105678", "sender": "+15550199", "content": "OTP 987654", "time": "10:00"}) + "\n",
                encoding="utf-8",
            )
            migrated = SmsHubDB(p)
            try:
                msgs = migrated.list_messages(phone="5550105678")
                self.assertEqual(len(msgs), 1)
                self.assertEqual(msgs[0]["code"], "987654")
            finally:
                migrated.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
