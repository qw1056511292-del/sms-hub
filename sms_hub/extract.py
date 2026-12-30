"""号码归一化、脱敏、发送方匹配、验证码抽取与 SSL 上下文工具。"""

from __future__ import annotations

import os
import re
import ssl

# 常见国家/地区区号（按长度降序，用于最长前缀匹配）
_AREA_CODES: tuple[str, ...] = tuple(
    sorted(
        {
            "1", "7", "20", "27", "30", "31", "32", "33", "34", "36", "39", "40",
            "41", "43", "44", "45", "46", "47", "48", "49", "51", "52", "54", "55",
            "56", "57", "60", "61", "62", "63", "64", "65", "66", "81", "82", "84",
            "86", "90", "91", "92", "98", "234", "254", "255", "256", "263", "351",
            "352", "353", "358", "359", "370", "371", "372", "380", "420", "421",
            "423", "852", "853", "855", "856", "880", "886", "966", "971", "972",
        },
        key=lambda c: (-len(c), c),
    )
)

# 验证码抽取：优先带上下文关键词，其次裸 6 位数字，最后 4~8 位数字
_CODE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:code|otp|pin|passcode|verification|验证代码|验证码|动态码|校验码)"
        r"[^0-9]{0,25}(\d{4,8})",
        re.I,
    ),
    re.compile(r"(?:G-)?(\d{6})(?!\d)"),
    re.compile(r"(?<!\d)(\d{4,8})(?!\d)"),
)


def extract_code(text: str, pattern: str | None = None) -> str | None:
    """从短信正文里抽验证码，支持自定义正则（第 1 捕获组优先）。"""
    if not text:
        return None
    if pattern:
        m = re.search(pattern, text)
        if not m:
            return None
        return m.group(1) if m.groups() else m.group(0)
    for pat in _CODE_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)
    return None


def strip_area_code(phone: str, area_code: str | None = None) -> str:
    """Strip country calling code, e.g. '+1 555-010-1234' -> '5550101234'."""
    raw = str(phone).strip()
    d = re.sub(r"\D", "", raw)
    if not d:
        raise ValueError(f"无效号码: {phone!r}")

    if area_code:
        ac = re.sub(r"\D", "", str(area_code))
        if ac and d.startswith(ac) and len(d) - len(ac) >= 7:
            return d[len(ac):]
        return d

    if raw.startswith("+") or raw.startswith("00") or len(d) > 11:
        core = d[2:] if raw.startswith("00") else d
        for code in _AREA_CODES:
            if core.startswith(code) and 7 <= len(core) - len(code) <= 11:
                return core[len(code):]
    return d


def normalize_phone_key(phone: str) -> str:
    """归约为稳定的本地号段主键。"""
    return strip_area_code(phone)


def normalize_e164(phone: str) -> str:
    """保留规范的 E.164（如有 + 或 00 前缀）或纯数字格式。"""
    raw = str(phone).strip()
    digits = re.sub(r"\D", "", raw)
    if not digits:
        raise ValueError(f"无效号码: {phone!r}")
    if raw.startswith("+"):
        return "+" + digits
    if raw.startswith("00") and len(digits) > 9:
        return "+" + digits[2:]
    return digits


def mask_phone(phone: str) -> str:
    """Mask middle digits of a phone number, e.g. '+15550101234' -> '+155****1234'."""
    s = str(phone or "").strip()
    if len(s) <= 7:
        return s
    return s[:4] + "****" + s[-4:]


def digits_only(phone: str) -> str:
    return re.sub(r"\D", "", str(phone or ""))


def sender_match(expect: str | None, sender: str, content: str = "") -> bool:
    """模糊匹配发送方或短信正文关键词。"""
    if not expect:
        return True
    low = expect.lower()
    if low in (sender or "").lower() or low in (content or "").lower():
        return True
    a = digits_only(sender)
    e = digits_only(expect)
    return bool(a and e) and (e in a or a.endswith(e))


# URL extraction for magic links / verification links
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)

# Expiration hints in English & Chinese
_EXPIRES_RE = re.compile(
    r"(?:expires?\s+in|valid\s+for|within|过期时间|有效(?:期|时间)?(?:为)?)\s*[:：]?\s*"
    r"(\d+\s*(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|秒钟?|分钟?|小时))",
    re.I,
)

# Common service fingerprints for agent-friendly normalization
_SERVICE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI", re.compile(r"\b(?:openai|chatgpt)\b", re.I)),
    ("Anthropic", re.compile(r"\b(?:anthropic|claude)\b", re.I)),
    ("Google", re.compile(r"\b(?:google|gmail|g-\d{6})\b", re.I)),
    ("GitHub", re.compile(r"\bgithub\b", re.I)),
    ("Microsoft", re.compile(r"\b(?:microsoft|azure|outlook|office\s*365)\b", re.I)),
    ("Apple", re.compile(r"\b(?:apple|icloud)\b", re.I)),
    ("AWS", re.compile(r"\b(?:aws|amazon web services)\b", re.I)),
    ("Cloudflare", re.compile(r"\bcloudflare\b", re.I)),
    ("Stripe", re.compile(r"\bstripe\b", re.I)),
    ("Slack", re.compile(r"\bslack\b", re.I)),
    ("Discord", re.compile(r"\bdiscord\b", re.I)),
    ("Telegram", re.compile(r"\btelegram\b", re.I)),
    ("WhatsApp", re.compile(r"\bwhatsapp\b", re.I)),
    ("X", re.compile(r"\b(?:twitter|x\s+verification)\b", re.I)),
    ("Linear", re.compile(r"\blinear\b", re.I)),
    ("Vercel", re.compile(r"\bvercel\b", re.I)),
    ("Supabase", re.compile(r"\bsupabase\b", re.I)),
    ("Twilio", re.compile(r"\btwilio\b", re.I)),
    ("Shopify", re.compile(r"\bshopify\b", re.I)),
    ("PayPal", re.compile(r"\bpaypal\b", re.I)),
)

_SECURITY_RE = re.compile(
    r"(?:new\s+(?:login|sign-?in|device)|suspicious|password\s+changed|2fa\s+disabled|"
    r"unauthorized|异地登录|新设备登录|密码已修改|安全提醒|风险提示)",
    re.I,
)
_OTP_HINT_RE = re.compile(
    r"(?:code|otp|pin|passcode|verification|verify|one-?time|2fa|mfa|验证码|动态码|校验码|安全码)",
    re.I,
)
_DELIVERY_RE = re.compile(
    r"(?:delivered|package|parcel|tracking|out for delivery|shipment|courier|快递|取件码|驿站|签收)",
    re.I,
)
_BILLING_RE = re.compile(
    r"(?:charged|payment|invoice|receipt|refund|balance|subscription|扣款|账单|支付成功|余额|消费)",
    re.I,
)


def extract_links(text: str) -> list[str]:
    """Extract unique HTTP(S) links from SMS text (trimming trailing punctuation)."""
    if not text:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for raw in _URL_RE.findall(text):
        cleaned = raw.rstrip(".,;:!?。，；：！？")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def extract_expires_hint(text: str) -> str | None:
    """Extract human-readable expiry hint such as '5 minutes' or '10分钟'."""
    if not text:
        return None
    m = _EXPIRES_RE.search(text)
    if m:
        return re.sub(r"\s+", " ", m.group(1)).strip()
    return None


def guess_service(sender: str, content: str) -> str:
    """Infer a canonical service label from sender and body."""
    combined = f"{sender or ''} {content or ''}"
    for label, pat in _SERVICE_PATTERNS:
        if pat.search(combined):
            return label
    clean_sender = (sender or "").strip()
    return clean_sender if clean_sender and clean_sender.lower() != "unknown" else "unknown"


def classify_sms(sender: str, content: str, code: str | None = None) -> dict[str, object]:
    """Produce structured, agent-ready metadata for an SMS without external dependencies."""
    text = content or ""
    links = extract_links(text)
    expires_hint = extract_expires_hint(text)
    service_guess = guess_service(sender, text)
    parsed_code = code if code is not None else extract_code(text)

    if parsed_code and _OTP_HINT_RE.search(text):
        category = "otp"
    elif links and _OTP_HINT_RE.search(text):
        category = "magic_link"
    elif _SECURITY_RE.search(text):
        category = "security_alert"
    elif _DELIVERY_RE.search(text):
        category = "delivery"
    elif _BILLING_RE.search(text):
        category = "billing"
    elif parsed_code and re.fullmatch(r"\d{4,8}", parsed_code):
        category = "otp"
    else:
        category = "general"

    return {
        "category": category,
        "links": links,
        "expires_hint": expires_hint,
        "service_guess": service_guess,
    }


def ssl_context() -> ssl.SSLContext:
    """创建校验完整的 SSL 上下文，同时兼容自定义 SSL_CERT_FILE 代理证书环境。"""
    ctx = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    if paths.cafile and paths.openssl_cafile and paths.cafile != paths.openssl_cafile:
        if os.path.isfile(paths.openssl_cafile):
            ctx.load_verify_locations(cafile=paths.openssl_cafile)
    return ctx
