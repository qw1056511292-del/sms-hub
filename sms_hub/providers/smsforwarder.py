"""SmsForwarder (pppscn/SmsForwarder) 开箱兼容解析器。

解决社区最常见的两个接入坑：
1. 字段命名差异：支持 from / org_from / sender、content / msg / text、sim_info / card_slot / phone。
2. 时间戳精度混用：自动兼容 10 位秒级时间戳、13 位毫秒级时间戳与可读时间字符串。
"""

from __future__ import annotations

import re
import time
from typing import Any


def _format_timestamp(raw_ts: Any) -> str:
    if raw_ts is None or raw_ts == "":
        return time.strftime("%Y-%m-%d %H:%M:%S")
    s = str(raw_ts).strip()
    if re.fullmatch(r"\d{13}", s):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(s) / 1000.0))
    if re.fullmatch(r"\d{10}", s):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(s)))
    return s


def _extract_sim_phone(payload: dict[str, Any]) -> str:
    for key in ("phone", "receive_phone", "to_phone", "sim_number"):
        val = str(payload.get(key) or "").strip()
        if val:
            return val
    # Common SmsForwarder sim_info format: "SIM1_Carrier_+15550105678" or "SIM2_T-Mobile_15550105678"
    sim_info = str(payload.get("sim_info") or payload.get("card_slot") or "")
    m = re.search(r"(\+?\d{7,15})", sim_info)
    if m:
        return m.group(1)
    return ""


def parse_smsforwarder_payload(
    payload: dict[str, Any], path_phone: str = ""
) -> tuple[str, dict[str, Any]]:
    """返回 (target_phone, normalized_ingest_payload)。"""
    phone = (path_phone or "").strip() or _extract_sim_phone(payload)
    if not phone:
        raise ValueError(
            "无法识别接收手机号：请使用 /webhook/smsforwarder/<手机号>，或在 JSON 中提供 phone / sim_info"
        )

    sender = str(
        payload.get("from")
        or payload.get("sender")
        or payload.get("org_from")
        or payload.get("title")
        or "SmsForwarder"
    ).strip()
    content = str(
        payload.get("content")
        or payload.get("msg")
        or payload.get("message")
        or payload.get("text")
        or ""
    ).strip()
    if not content:
        raise ValueError("短信正文 content/msg 不能为空")

    msg_time = _format_timestamp(
        payload.get("timestamp") or payload.get("time") or payload.get("receive_time")
    )

    return phone, {
        "provider": "smsforwarder",
        "transport": "webhook",
        "sender": sender,
        "content": content,
        "time": msg_time,
        "upstream_id": str(payload.get("msg_id") or payload.get("id") or ""),
    }
