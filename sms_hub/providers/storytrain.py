"""Storytrain (storytrain.info) API v2 适配器 —— 零第三方依赖。"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..extract import extract_code, sender_match, ssl_context, strip_area_code

DEFAULT_HOST = "www.storytrain.info"
SIGNED_HEADERS = "host;x-custom-date"
DATE_FORMAT_COMPACT = "%Y%m%dT%H%M%SZ"
DATE_FORMAT_ISO = "%Y-%m-%dT%H:%M:%SZ"


class StorytrainError(Exception):
    def __init__(self, message: str, status_code: int | None = None, body: Any = None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.body = body

    def __str__(self) -> str:
        if self.status_code:
            return f"[HTTP {self.status_code}] {self.message}"
        return self.message


@dataclass
class Sms:
    id: int
    content: str
    create_time: str
    from_phone_number: str = ""

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> "Sms":
        return cls(
            id=int(item.get("id") or 0),
            content=item.get("content") or "",
            create_time=item.get("create_time") or "",
            from_phone_number=item.get("from_phone_number") or "",
        )


def _utc_now(fmt: str) -> str:
    return datetime.now(timezone.utc).strftime(fmt)


class StorytrainClient:
    def __init__(
        self,
        secret_id: str,
        secret_key: str,
        host: str = DEFAULT_HOST,
        timeout: float = 20.0,
        date_format: str = DATE_FORMAT_COMPACT,
        user_agent: str = "sms-hub-py/1.0",
    ) -> None:
        if not secret_id or not secret_key:
            raise ValueError("secret_id / secret_key 不能为空")
        self.secret_id = secret_id
        self.secret_key = secret_key
        self.host = host
        self.timeout = timeout
        self.date_format = date_format
        self.user_agent = user_agent

    def canonical_request(
        self, method: str, uri: str, payload_bytes: bytes, date: str
    ) -> str:
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        canonical_headers = f"host:{self.host}\nx-custom-date:{date}\n"
        return (
            f"{method.upper()}\n{uri}\n\n"
            f"{canonical_headers}\n"
            f"{SIGNED_HEADERS}\n{payload_hash}"
        )

    def sign(
        self, method: str, uri: str, payload_bytes: bytes = b"", date: str | None = None
    ) -> tuple[str, str]:
        date = date or _utc_now(self.date_format)
        string_to_sign = hashlib.sha256(
            self.canonical_request(method, uri, payload_bytes, date).encode("utf-8")
        ).hexdigest()
        signature = hmac.new(
            self.secret_key.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return date, signature

    def auth_headers(
        self, method: str, uri: str, payload_bytes: bytes = b"", date: str | None = None
    ) -> dict[str, str]:
        date, signature = self.sign(method, uri, payload_bytes, date)
        return {
            "Host": self.host,
            "x-custom-date": date,
            "Authorization": f"CustomAuth Credential={self.secret_id}, Signature={signature}",
        }

    def request(
        self,
        method: str,
        path: str,
        query: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        *,
        retry_date_format: bool = True,
    ) -> dict[str, Any]:
        method = method.upper()
        uri = "/" + path.lstrip("/")
        url = f"https://{self.host}{uri}"
        if query:
            clean = {k: v for k, v in query.items() if v is not None}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)

        body = b""
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

        def _do(date_fmt: str) -> dict[str, Any]:
            headers = self.auth_headers(method, uri, body, _utc_now(date_fmt))
            headers["User-Agent"] = self.user_agent
            headers["Accept"] = "application/json"
            if body:
                headers["Content-Type"] = "application/json"

            req = urllib.request.Request(
                url, data=body if body else None, headers=headers, method=method
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=ssl_context()) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                try:
                    parsed = json.loads(raw) if raw.strip() else {}
                except json.JSONDecodeError:
                    parsed = {"raw": raw}
                raise StorytrainError(
                    parsed.get("message") or parsed.get("error") or raw[:200] or str(exc),
                    status_code=exc.code,
                    body=parsed,
                ) from None
            except urllib.error.URLError as exc:
                raise StorytrainError(f"网络错误: {exc.reason}") from None

        try:
            data = _do(self.date_format)
        except StorytrainError as exc:
            if retry_date_format and exc.status_code == 401:
                other = (
                    DATE_FORMAT_ISO
                    if self.date_format == DATE_FORMAT_COMPACT
                    else DATE_FORMAT_COMPACT
                )
                data = _do(other)
            else:
                raise

        if isinstance(data, dict) and data.get("status") in ("fail", "error"):
            raise StorytrainError(data.get("message") or "请求失败", body=data)
        return data

    def account(self, user_name: str) -> dict[str, Any]:
        data = self.request("GET", f"/api/v2/accounts/{user_name}")
        return data.get("user", data)

    def balance(self, user_name: str) -> str:
        data = self.request("GET", f"/api/v2/accounts/{user_name}/balance")
        return str(data.get("balance", ""))

    def plans(self) -> list[dict[str, Any]]:
        data = self.request("GET", "/api/v2/phone-number/plans")
        return data.get("results") or []

    def phone_info(self, phone: str) -> dict[str, Any]:
        data = self.request("GET", f"/api/v2/phone-number/{strip_area_code(phone)}")
        return data.get("result", data)

    def set_auto_renew(self, phone: str, enabled: bool) -> dict[str, Any]:
        return self.request(
            "PUT",
            f"/api/v2/phone-number/{strip_area_code(phone)}",
            payload={"auto_renew": bool(enabled)},
        )

    def messages(
        self, phone: str, page: int = 1, per_page: int = 10, order: str = "desc"
    ) -> dict[str, Any]:
        if per_page not in (10, 20, 50):
            raise ValueError("per_page 只能是 10 / 20 / 50")
        if order not in ("asc", "desc"):
            raise ValueError("order 只能是 asc / desc")
        data = self.request(
            "GET",
            f"/api/v2/phone-number/{strip_area_code(phone)}/messages",
            query={"page": page, "per_page": per_page, "order": order},
        )
        result = data.get("result") or {}
        result["items"] = [Sms.from_api(i) for i in result.get("items", [])]
        return result

    def latest_messages(self, phone: str, limit: int = 10) -> list[Sms]:
        per_page = 50 if limit > 20 else (20 if limit > 10 else 10)
        return self.messages(phone, per_page=per_page, order="desc")["items"][:limit]

    def wait_for_code(
        self,
        phone: str,
        timeout: float = 180.0,
        interval: float = 3.0,
        since_id: int | None = None,
        sender: str | None = None,
        pattern: str | None = None,
    ) -> dict[str, Any]:
        baseline = since_id
        if baseline is None:
            existing = self.messages(phone, per_page=10, order="desc")["items"]
            baseline = max((s.id for s in existing), default=0)
        else:
            existing = []
        deadline = time.monotonic() + timeout
        seen: set[int] = {s.id for s in existing}
        while True:
            items = self.messages(phone, per_page=10, order="desc")["items"]
            for sms in sorted(items, key=lambda s: s.id):
                if sms.id in seen or sms.id <= baseline:
                    continue
                seen.add(sms.id)
                if sender and not sender_match(sender, sms.from_phone_number, sms.content):
                    continue
                return {
                    "code": extract_code(sms.content, pattern),
                    "content": sms.content,
                    "from": sms.from_phone_number,
                    "time": sms.create_time,
                    "id": sms.id,
                    "sms": sms,
                }
            if time.monotonic() >= deadline:
                raise StorytrainError(f"等待验证码超时（{timeout:.0f}s）")
            time.sleep(interval)
