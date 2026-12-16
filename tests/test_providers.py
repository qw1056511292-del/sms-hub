"""Storytrain double-hash signing and Roamless ADB XML/notification parser unit tests."""

from __future__ import annotations

import hashlib
import hmac
import unittest

from sms_hub.extract import extract_code, mask_phone, strip_area_code
from sms_hub.providers.roamless import (
    find_sms_tab_center,
    is_on_messages_page,
    parse_notifications,
    parse_ui_messages,
)
from sms_hub.providers.storytrain import StorytrainClient


class ProvidersTest(unittest.TestCase):
    def test_storytrain_double_hash_signature(self) -> None:
        c = StorytrainClient("AKID123", "SEC456", host="www.storytrain.info")
        uri = "/api/v2/phone-number/5550101234/messages"
        date = "20261216T070000Z"
        cr = c.canonical_request("GET", uri, b"", date)
        expected_sts = hashlib.sha256(cr.encode("utf-8")).hexdigest()
        expected_sig = hmac.new(b"SEC456", expected_sts.encode("utf-8"), hashlib.sha256).hexdigest()
        _, got_sig = c.sign("GET", uri, b"", date=date)
        self.assertEqual(got_sig, expected_sig)

    def test_extract_and_mask(self) -> None:
        self.assertEqual(extract_code("Your OpenAI verification code is: 482910"), "482910")
        self.assertEqual(extract_code("Order #9999 code: AB-1234", pattern=r"AB-(\d{4})"), "1234")
        self.assertEqual(strip_area_code("+1 (555) 010-1234"), "5550101234")
        self.assertEqual(mask_phone("+15550101234"), "+155****1234")

    def test_roamless_xml_and_notification_parsers(self) -> None:
        xml = """<?xml version='1.0' encoding='UTF-8' ?>
        <hierarchy>
          <node resource-id="row.22395" class="android.view.View" bounds="[0,577][1080,780]">
            <node text="+15550199" />
            <node text="12:17 AM" />
            <node text="Your OpenAI verification code is: 482910" />
          </node>
          <node text="Messages" bounds="[704,2264][816,2296]" />
        </hierarchy>"""
        self.assertTrue(is_on_messages_page(xml))
        self.assertEqual(find_sms_tab_center(xml), (760, 2280))
        msgs = parse_ui_messages(xml)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].code, "482910")

        dump = """
        NotificationRecord(0x1: pkg=com.roamless.roamless user=0 id=1 tag=null importance=4 key=0|com.roamless.roamless|1|null|100: Notification())
          when=1797324000000
          extras={
            android.title=String (+15550199)
            android.text=String (Verification code is 884422)
          }
        """
        notifs = parse_notifications(dump)
        self.assertEqual(len(notifs), 1)
        self.assertEqual(notifs[0].code, "884422")


if __name__ == "__main__":
    unittest.main(verbosity=2)
