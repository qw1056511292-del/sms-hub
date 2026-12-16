"""机器人与 Webhook 异步推送引擎（飞书 / 钉钉 / 企业微信 / Telegram / 自定义签名 Webhook）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .db import SmsHubDB
from .extract import digits_only, mask_phone, normalize_phone_key, sender_match, ssl_context


def _feishu_sign(secret: str, timestamp: str) -> str:
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def _dingtalk_sign(secret: str, timestamp_ms: str) -> str:
    string_to_sign = f"{timestamp_ms}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
    return urllib.parse.quote_plus(base64.b64encode(digest).decode("utf-8"))


def _phone_matches_rule(rule_phones: list[str], msg_phone: str, msg_local: str) -> bool:
    if not rule_phones or "*" in rule_phones:
        return True
    td = digits_only(msg_phone)
    for rp in rule_phones:
        if rp == "*":
            return True
        rd = digits_only(rp)
        rl = normalize_phone_key(rp) if rd else ""
        if msg_local and rl and msg_local == rl:
            return True
        if td and rd and td == rd:
            return True
    return False


def build_notification_request(
    notifier: dict[str, Any], message: dict[str, Any]
) -> tuple[str, dict[str, str], bytes]:
    """构造不同推送渠道的 (url, headers, body_bytes)，纯函数便于单元测试。"""
    channel = notifier["channel"].lower()
    url = notifier["webhook_url"].strip()
    secret = (notifier.get("secret") or "").strip()

    raw_phone = str(message.get("phone") or "")
    display_phone = mask_phone(raw_phone) if notifier.get("mask_phone") else raw_phone
    code = message.get("code") or ""
    sender = str(message.get("sender") or "-")
    content = str(message.get("content") or "")
    msg_time = str(message.get("time") or time.strftime("%Y-%m-%d %H:%M:%S"))
    provider = str(message.get("provider") or "sms")

    title = f"验证码：{code}" if code else f"新短信通知（{display_phone}）"
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "sms-hub/1.0"}

    if channel == "feishu":
        md_lines = [
            f"**号码**：{display_phone}（{provider}）",
            f"**发件方**：{sender}",
            f"**时间**：{msg_time}",
        ]
        if code:
            md_lines.insert(0, f"**验证码**：`{code}`")
        md_lines.append(f"**原文**：{content}")
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "title": {"tag": "plain_text", "content": title},
                    "template": "blue" if code else "grey",
                },
                "elements": [
                    {"tag": "markdown", "content": "\n".join(md_lines)},
                ],
            },
        }
        if secret:
            ts = str(int(time.time()))
            payload["timestamp"] = ts
            payload["sign"] = _feishu_sign(secret, ts)
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if channel == "dingtalk":
        text = (
            f"### {title}\n"
            + (f"- **验证码**：**{code}**\n" if code else "")
            + f"- **号码**：{display_phone} ({provider})\n"
            + f"- **发件方**：{sender}\n"
            + f"- **时间**：{msg_time}\n"
            + f"- **原文**：{content}"
        )
        payload = {"msgtype": "markdown", "markdown": {"title": title, "text": text}}
        if secret:
            ts_ms = str(int(time.time() * 1000))
            sign = _dingtalk_sign(secret, ts_ms)
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}timestamp={ts_ms}&sign={sign}"
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if channel == "wecom":
        text = (
            f"**{title}**\n"
            + (f"> 验证码：<font color=\"info\">{code}</font>\n" if code else "")
            + f"> 号码：{display_phone}（{provider}）\n"
            + f"> 发件方：{sender}\n"
            + f"> 时间：{msg_time}\n"
            + f"> 原文：{content}"
        )
        payload = {"msgtype": "markdown", "markdown": {"content": text}}
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if channel == "telegram":
        # 支持两种填法：
        # 1) webhook_url 填完整 https://api.telegram.org/bot<TOKEN>/sendMessage，secret 填 chat_id
        # 2) webhook_url 直接填 <BOT_TOKEN>，secret 填 chat_id
        if not url.startswith("http"):
            url = f"https://api.telegram.org/bot{url}/sendMessage"
        lines = [
            f"📩 {title}",
            f"Phone: {display_phone} ({provider})",
            f"From: {sender}",
            f"Time: {msg_time}",
            f"Body: {content}",
        ]
        payload = {"text": "\n".join(lines)}
        if secret:
            payload["chat_id"] = secret
        if code:
            # Telegram Bot API 7.11+ native copy_text inline button
            payload["reply_markup"] = {
                "inline_keyboard": [
                    [{"text": f"📋 Copy OTP {code}", "copy_text": {"text": str(code)}}]
                ]
            }
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if channel == "slack":
        text = (
            (f"*OTP Code:* `{code}`\n" if code else "")
            + f"*Phone:* `{display_phone}` ({provider})\n"
            + f"*From:* {sender} | *Time:* {msg_time}\n"
            + f"> {content}"
        )
        payload = {
            "text": f"{title} ({display_phone})",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title}},
                {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            ],
        }
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if channel == "discord":
        fields = [
            {"name": "Phone", "value": f"`{display_phone}` ({provider})", "inline": True},
            {"name": "From", "value": sender, "inline": True},
        ]
        if code:
            fields.insert(0, {"name": "OTP Code", "value": f"**`{code}`**", "inline": True})
        payload = {
            "embeds": [
                {
                    "title": title,
                    "description": content,
                    "color": 0x4F8CFF if code else 0x64748B,
                    "fields": fields,
                    "footer": {"text": f"SMS Hub · {msg_time}"},
                }
            ]
        }
        return url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    # 通用自定义 Webhook（支持 HMAC-SHA256 验签）
    out_msg = dict(message)
    out_msg["phone"] = display_phone
    payload = {"event": "sms.received", "data": out_msg, "timestamp": int(time.time())}
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Hub-Signature-256"] = f"sha256={sig}"
    return url, headers, body


def send_single_notification(
    notifier: dict[str, Any], message: dict[str, Any], timeout: float = 10.0
) -> tuple[bool, str]:
    """同步发送一条推送，返回 (ok, detail)。"""
    url, headers, body = build_notification_request(notifier, message)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
            raw = resp.read().decode("utf-8", "replace")[:200]
            # 飞书/钉钉/企微 HTTP 200 但 errcode/code != 0 也算失败
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    if parsed.get("errcode") not in (None, 0):
                        return False, f"errcode={parsed.get('errcode')} {parsed.get('errmsg', '')}"
                    if parsed.get("code") not in (None, 0):
                        return False, f"code={parsed.get('code')} {parsed.get('msg', '')}"
                    if parsed.get("ok") is False:
                        return False, str(parsed.get("description") or raw)
            except json.JSONDecodeError:
                pass
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", "replace")[:200]
        return False, f"HTTP {exc.code}: {err}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def dispatch_notifications_async(db: SmsHubDB, message: dict[str, Any]) -> None:
    """后台异步分发所有匹配的机器人推送规则（不阻塞入站 HTTP 响应）。"""
    notifiers = db.list_notifiers(include_secret=True)
    matched: list[dict[str, Any]] = []
    for n in notifiers:
        if not n.get("enabled"):
            continue
        if not _phone_matches_rule(
            n.get("phones") or ["*"],
            str(message.get("phone") or ""),
            str(message.get("local_number") or ""),
        ):
            continue
        sf = (n.get("sender_filter") or "").strip()
        if sf and not sender_match(sf, str(message.get("sender") or ""), str(message.get("content") or "")):
            continue
        matched.append(n)

    if not matched:
        return

    def _worker() -> None:
        for n in matched:
            ok, detail = send_single_notification(n, message)
            db.update_notifier_status(n["id"], "ok" if ok else "failed", "" if ok else detail)
            db.record_audit(
                actor_name=f"notifier:{n['name']}",
                actor_role="system",
                action="notify_sent" if ok else "notify_failed",
                phone=str(message.get("phone") or ""),
                detail=f"{n['channel']} -> {detail}",
            )

    threading.Thread(target=_worker, daemon=True).start()
