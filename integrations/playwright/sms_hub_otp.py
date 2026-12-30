"""Zero-race Python helper for Playwright / Selenium / pytest E2E OTP testing with SMS Hub.

Usage:
    from integrations.playwright.sms_hub_otp import SmsHubOtpHelper

    otp = SmsHubOtpHelper(base_url=os.environ["SMS_HUB_URL"], token=os.environ["SMS_HUB_TOKEN"])
    with otp.expect_code("+15550101234", sender="MyApp", timeout=60) as wait:
        page.get_by_role("button", name="Send code").click()
    code = wait.result["code"]
    page.get_by_label("Verification code").fill(code)
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from contextlib import contextmanager
from typing import Any, Iterator


class _WaitHandle:
    def __init__(self) -> None:
        self.result: dict[str, Any] = {}


class SmsHubOtpHelper:
    def __init__(self, base_url: str, token: str, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _get_json(self, path: str, query: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        url = self.base_url + path
        if query:
            clean = {k: v for k, v in query.items() if v is not None and v != ""}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_cursor(self, phone: str) -> int:
        enc = urllib.parse.quote(phone, safe="+")
        return int(self._get_json(f"/api/v1/phones/{enc}/cursor")["seq"])

    def wait_for_sms(
        self,
        phone: str,
        *,
        after_seq: int | None = None,
        sender: str | None = None,
        extract: str = "code",
        timeout: float = 60.0,
        pattern: str | None = None,
    ) -> dict[str, Any]:
        enc = urllib.parse.quote(phone, safe="+")
        return self._get_json(
            f"/api/v1/phones/{enc}/wait",
            query={
                "after_seq": after_seq,
                "sender": sender,
                "extract": extract,
                "timeout": timeout,
                "pattern": pattern,
            },
            timeout=timeout + 15.0,
        )

    @contextmanager
    def expect_code(
        self,
        phone: str,
        *,
        sender: str | None = None,
        extract: str = "code",
        timeout: float = 60.0,
        pattern: str | None = None,
    ) -> Iterator[_WaitHandle]:
        """Snapshot inbox cursor before the block runs, then wait with zero race condition."""
        cursor = self.get_cursor(phone)
        handle = _WaitHandle()
        yield handle
        handle.result = self.wait_for_sms(
            phone,
            after_seq=cursor,
            sender=sender,
            extract=extract,
            timeout=timeout,
            pattern=pattern,
        )
