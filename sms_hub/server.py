"""SMS Hub v1.0 统一后端 API + 多租户 RBAC + 机器人推送 + 内置 Web 控制台（零依赖）。"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .db import AuthPrincipal, SmsHubDB
from .extract import extract_code, normalize_e164, normalize_phone_key, sender_match
from .notifiers import dispatch_notifications_async, send_single_notification
from .providers.smsforwarder import parse_smsforwarder_payload
from .providers.storytrain import DEFAULT_HOST, StorytrainClient, StorytrainError

CRED_PATH = Path.home() / ".storytrain" / "credentials.json"
WEB_INDEX_PATH = Path(__file__).resolve().parent / "web" / "index.html"
_UNSET: Any = object()

_PHONE_ROUTE_RE = re.compile(
    r"^/api/v1/phones/([^/]+)(?:/(messages|code|wait|ingest))?$"
)
_TOKEN_ID_RE = re.compile(r"^/api/v1/tokens/(\d+)$")
_NOTIFIER_ROUTE_RE = re.compile(r"^/api/v1/notifiers/(\d+)(?:/(test))?$")
_SMSFWD_ROUTE_RE = re.compile(r"^/webhook/smsforwarder(?:/([^/]+))?$")


class AppConfig:
    """服务端运行时配置（优先环境变量，本地调试可回退 ~/.storytrain/credentials.json）。"""

    def __init__(
        self,
        api_token: str | None = None,
        webhook_token: str | None = None,
        data_dir: Path | None = None,
        initial_phones: list[dict[str, Any]] | None = None,
        storytrain_client: Any = _UNSET,
        storytrain_username: str | None = None,
    ) -> None:
        file_conf: dict[str, Any] = {}
        if CRED_PATH.exists():
            try:
                file_conf = json.loads(CRED_PATH.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                file_conf = {}

        self.root_api_token = (
            api_token if api_token is not None else os.environ.get("SMS_API_TOKEN", "")
        )
        raw_wh = webhook_token if webhook_token is not None else os.environ.get("SMS_WEBHOOK_TOKEN")
        if raw_wh == "none":
            self.webhook_token = ""
        elif raw_wh is not None:
            self.webhook_token = raw_wh
        else:
            self.webhook_token = self.root_api_token

        self.data_dir = Path(data_dir or os.environ.get("SMS_DATA_DIR", "/tmp/sms-hub"))

        phones_seed: list[dict[str, Any]] = list(initial_phones or [])
        if not phones_seed and os.environ.get("SMS_PHONES_JSON"):
            try:
                parsed = json.loads(os.environ["SMS_PHONES_JSON"])
                if isinstance(parsed, list):
                    phones_seed = parsed
            except json.JSONDecodeError:
                pass
        legacy_default = os.environ.get("STORYTRAIN_DEFAULT_PHONE", "").strip()
        if legacy_default and not any(
            normalize_phone_key(p.get("phone", "0")) == normalize_phone_key(legacy_default)
            for p in phones_seed
            if p.get("phone")
        ):
            phones_seed.append({"phone": legacy_default, "provider": "storytrain"})

        self.db = SmsHubDB(self.data_dir, initial_phones=phones_seed)

        if storytrain_client is not _UNSET:
            self.storytrain: StorytrainClient | None = storytrain_client
            self.storytrain_username = storytrain_username or ""
        else:
            sid = os.environ.get("STORYTRAIN_SECRET_ID") or file_conf.get("secret_id", "")
            skey = os.environ.get("STORYTRAIN_SECRET_KEY") or file_conf.get("secret_key", "")
            host = os.environ.get("STORYTRAIN_HOST") or file_conf.get("host", DEFAULT_HOST)
            self.storytrain_username = (
                storytrain_username
                if storytrain_username is not None
                else (os.environ.get("STORYTRAIN_USERNAME") or file_conf.get("user_name", ""))
            )
            self.storytrain = StorytrainClient(sid, skey, host=host) if (sid and skey) else None

    def _sync_storytrain_phone(self, phone: str, limit: int = 10) -> None:
        """若该号码底层为 storytrain，把上游最新短信同步写入 SQLite（自动去重并触发推送）。"""
        reg = self.db.get_phone(phone)
        if not reg or reg.get("provider") != "storytrain" or self.storytrain is None:
            return
        api_items = self.storytrain.latest_messages(reg["local_number"], limit=min(limit, 20))
        # 按时间/ID 正序写入，保证 seq 递增顺序一致
        for s in sorted(api_items, key=lambda x: x.id):
            rec, is_new = self.db.ingest_message(
                reg["phone"],
                {
                    "provider": "storytrain",
                    "transport": "api",
                    "sender": s.from_phone_number,
                    "content": s.content,
                    "time": s.create_time,
                    "upstream_id": str(s.id),
                },
            )
            if is_new:
                dispatch_notifications_async(self.db, rec)

    def fetch_phone_messages(
        self,
        phone: str,
        limit: int = 20,
        sender: str | None = None,
        principal: AuthPrincipal | None = None,
        sync_upstream: bool = True,
    ) -> list[dict[str, Any]]:
        if sync_upstream:
            self._sync_storytrain_phone(phone, limit=min(limit, 20))
        return self.db.list_messages(
            phone=phone, limit=limit, sender=sender, principal=principal
        )

    def wait_phone_code(
        self,
        phone: str,
        timeout: float = 60.0,
        interval: float = 3.0,
        sender: str | None = None,
        pattern: str | None = None,
        include_existing: bool = False,
        principal: AuthPrincipal | None = None,
    ) -> dict[str, Any] | None:
        reg = self.db.get_phone(phone)
        provider = reg.get("provider", "push") if reg else "push"

        if provider != "storytrain" or self.storytrain is None:
            return self.db.wait_pushed(
                phone=phone,
                timeout=timeout,
                sender=sender,
                pattern=pattern,
                include_existing=include_existing,
                principal=principal,
            )

        # Storytrain 渠道：先同步一次建立基线，再同时监听 Webhook 入库与上游 API 轮询
        self._sync_storytrain_phone(phone, limit=10)
        if include_existing:
            existing = self.db.list_messages(phone=phone, limit=10, sender=sender, principal=principal)
            if existing:
                hit = dict(existing[0])
                hit["code"] = extract_code(hit.get("content", ""), pattern)
                return hit

        baseline = self.db.latest_seq()
        deadline = time.monotonic() + max(1.0, min(timeout, 240.0))
        while True:
            self._sync_storytrain_phone(phone, limit=10)
            for item in self.db.list_messages(phone=phone, limit=20, sender=sender, principal=principal):
                if int(item.get("seq", 0)) <= baseline:
                    continue
                hit = dict(item)
                hit["code"] = extract_code(hit.get("content", ""), pattern)
                return hit
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(interval, remaining))


def make_handler(cfg: AppConfig) -> type[BaseHTTPRequestHandler]:
    web_html = WEB_INDEX_PATH.read_bytes() if WEB_INDEX_PATH.exists() else b"<h1>SMS Hub</h1>"

    class SmsHubHandler(BaseHTTPRequestHandler):
        server_version = f"SmsHub/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:
            path = self.path.split("?", 1)[0]
            print(f"[{time.strftime('%H:%M:%S')}] {self.command} {path}", flush=True)

        def _client_ip(self) -> str:
            xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            return xff or (self.client_address[0] if self.client_address else "")

        def _json(self, code: int, body: Any) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.end_headers()
            self.wfile.write(raw)

        def _html(self, code: int, content: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)

        def _extract_token(self, qs: dict[str, list[str]]) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            api_key = self.headers.get("X-API-Key", "").strip()
            if api_key:
                return api_key
            return (qs.get("token") or [""])[0].strip()

        def _authenticate(self, qs: dict[str, list[str]]) -> AuthPrincipal | None:
            if not cfg.root_api_token and not cfg.db.list_tokens():
                # 仅在完全未配置任何鉴权令牌的本地测试模式下允许匿名 admin
                return AuthPrincipal(None, "local-dev", "admin", ["*"], [])
            given = self._extract_token(qs)
            return cfg.db.authenticate_token(given, cfg.root_api_token)

        def _check_webhook_auth(self, qs: dict[str, list[str]]) -> AuthPrincipal | None:
            if not cfg.webhook_token:
                return AuthPrincipal(None, "webhook", "ingest", ["*"], [])
            given = self._extract_token(qs)
            if given and hmac.compare_digest(given, cfg.webhook_token):
                return AuthPrincipal(None, "webhook", "ingest", ["*"], [])
            principal = cfg.db.authenticate_token(given, cfg.root_api_token)
            if principal and principal.role in ("admin", "ingest"):
                return principal
            return None

        def _read_json_body(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 256 * 1024:
                self._json(413, {"error": "payload too large"})
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid json"})
                return None
            if not isinstance(data, dict):
                self._json(400, {"error": "json body must be an object"})
                return None
            return data

        def _require_read_phone(self, principal: AuthPrincipal, phone: str) -> bool:
            if principal.role == "ingest":
                self._json(403, {"error": "ingest token cannot read messages"})
                return False
            reg = cfg.db.get_phone(phone)
            local = reg["local_number"] if reg else ""
            if not principal.can_access_phone(phone, local):
                self._json(403, {"error": f"forbidden: no access to phone {phone}"})
                return False
            return True

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path.rstrip("/") or "/"

            # 内置 Web 控制台
            if path == "/ui" or (path == "/" and "text/html" in self.headers.get("Accept", "")):
                self._html(200, web_html)
                return

            if path in ("/", "/health"):
                phones = cfg.db.list_phones()
                self._json(
                    200,
                    {
                        "ok": True,
                        "service": "sms-hub",
                        "version": __version__,
                        "phones_count": len(phones),
                        "phones": [p["phone"] for p in phones],
                    },
                )
                return

            principal = self._authenticate(qs)
            if not principal:
                self._json(401, {"error": "unauthorized"})
                return

            try:
                if path == "/api/v1/whoami":
                    self._json(
                        200,
                        {
                            "name": principal.name,
                            "role": principal.role,
                            "allowed_phones": principal.allowed_phones,
                            "sender_allowlist": principal.sender_allowlist,
                        },
                    )
                    return

                if path == "/api/v1/phones":
                    if principal.role == "ingest":
                        self._json(403, {"error": "forbidden"})
                        return
                    self._json(200, {"phones": cfg.db.list_phones(principal=principal)})
                    return

                # 管理员接口：多租户令牌 / 机器人推送 / 审计日志
                if path == "/api/v1/tokens":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    self._json(200, {"tokens": cfg.db.list_tokens()})
                    return

                if path == "/api/v1/notifiers":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    self._json(200, {"notifiers": cfg.db.list_notifiers(include_secret=False)})
                    return

                if path == "/api/v1/audit":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    limit = max(1, min(int((qs.get("limit") or ["100"])[0]), 500))
                    phone_q = (qs.get("phone") or [""])[0].strip() or None
                    self._json(200, {"logs": cfg.db.list_audit_logs(limit=limit, phone=phone_q)})
                    return

                # 按号码统一路由：/api/v1/phones/{phone}[/messages|/code|/wait]
                m = _PHONE_ROUTE_RE.match(path)
                if m:
                    phone_arg = urllib.parse.unquote(m.group(1))
                    action = m.group(2)
                    if not self._require_read_phone(principal, phone_arg):
                        return

                    if action is None:
                        reg = cfg.db.get_phone(phone_arg)
                        if not reg:
                            self._json(404, {"error": f"phone not registered: {phone_arg}"})
                            return
                        live = (qs.get("live") or ["0"])[0].lower() in ("1", "true", "yes")
                        if live and reg.get("provider") == "storytrain" and cfg.storytrain is not None:
                            reg["live_info"] = cfg.storytrain.phone_info(reg["local_number"])
                        self._json(200, reg)
                        return

                    if action == "messages":
                        limit = max(1, min(int((qs.get("limit") or ["20"])[0]), 200))
                        sender = (qs.get("sender") or [None])[0]
                        sync = (qs.get("sync") or ["1"])[0].lower() not in ("0", "false")
                        items = cfg.fetch_phone_messages(
                            phone_arg,
                            limit=limit,
                            sender=sender,
                            principal=principal,
                            sync_upstream=sync,
                        )
                        reg = cfg.db.get_phone(phone_arg)
                        self._json(
                            200,
                            {
                                "phone": reg["phone"] if reg else normalize_e164(phone_arg),
                                "messages": items,
                            },
                        )
                        return

                    if action == "code":
                        sender = (qs.get("sender") or [None])[0]
                        pattern = (qs.get("pattern") or [None])[0]
                        items = cfg.fetch_phone_messages(
                            phone_arg, limit=10, sender=sender, principal=principal
                        )
                        for item in items:
                            code = extract_code(item.get("content", ""), pattern)
                            if code:
                                cfg.db.record_audit(
                                    principal.name,
                                    principal.role,
                                    "get_code",
                                    phone=item["phone"],
                                    detail=f"sender={item['sender']} code_hit=true",
                                    remote_ip=self._client_ip(),
                                )
                                self._json(200, {**item, "code": code})
                                return
                        self._json(404, {"error": "no matching code found"})
                        return

                    if action == "wait":
                        timeout = max(1.0, min(float((qs.get("timeout") or ["60"])[0]), 240.0))
                        interval = max(1.0, min(float((qs.get("interval") or ["3"])[0]), 15.0))
                        sender = (qs.get("sender") or [None])[0]
                        pattern = (qs.get("pattern") or [None])[0]
                        include_existing = (qs.get("include_existing") or ["0"])[0].lower() in (
                            "1", "true", "yes",
                        )
                        hit = cfg.wait_phone_code(
                            phone_arg,
                            timeout=timeout,
                            interval=interval,
                            sender=sender,
                            pattern=pattern,
                            include_existing=include_existing,
                            principal=principal,
                        )
                        if not hit:
                            self._json(408, {"error": f"等待验证码超时（{timeout:.0f}s）"})
                            return
                        cfg.db.record_audit(
                            principal.name,
                            principal.role,
                            "wait_code",
                            phone=hit.get("phone", phone_arg),
                            detail=f"sender={hit.get('sender', '')}",
                            remote_ip=self._client_ip(),
                        )
                        self._json(200, hit)
                        return

                    self._json(405, {"error": "method not allowed"})
                    return

                # 跨号码汇总查询
                if path == "/api/v1/messages":
                    if principal.role == "ingest":
                        self._json(403, {"error": "forbidden"})
                        return
                    phone_q = (qs.get("phone") or [""])[0].strip()
                    limit = max(1, min(int((qs.get("limit") or ["20"])[0]), 200))
                    sender = (qs.get("sender") or [None])[0]
                    sync = (qs.get("sync") or ["1"])[0].lower() not in ("0", "false")
                    if phone_q:
                        if not self._require_read_phone(principal, phone_q):
                            return
                        items = cfg.fetch_phone_messages(
                            phone_q, limit=limit, sender=sender, principal=principal, sync_upstream=sync
                        )
                    else:
                        if sync:
                            for p in cfg.db.list_phones(principal=principal):
                                if p.get("provider") == "storytrain":
                                    try:
                                        cfg._sync_storytrain_phone(p["phone"], limit=10)
                                    except StorytrainError:
                                        pass
                        items = cfg.db.list_messages(limit=limit, sender=sender, principal=principal)
                    self._json(200, {"messages": items})
                    return

                if path == "/api/v1/code":
                    if principal.role == "ingest":
                        self._json(403, {"error": "forbidden"})
                        return
                    phone_q = (qs.get("phone") or [""])[0].strip()
                    sender = (qs.get("sender") or [None])[0]
                    pattern = (qs.get("pattern") or [None])[0]
                    if phone_q:
                        if not self._require_read_phone(principal, phone_q):
                            return
                        items = cfg.fetch_phone_messages(
                            phone_q, limit=10, sender=sender, principal=principal
                        )
                    else:
                        for p in cfg.db.list_phones(principal=principal):
                            if p.get("provider") == "storytrain":
                                try:
                                    cfg._sync_storytrain_phone(p["phone"], limit=5)
                                except StorytrainError:
                                    pass
                        items = cfg.db.list_messages(limit=20, sender=sender, principal=principal)
                    for item in items:
                        code = extract_code(item.get("content", ""), pattern)
                        if code:
                            cfg.db.record_audit(
                                principal.name,
                                principal.role,
                                "get_code",
                                phone=item["phone"],
                                detail=f"sender={item['sender']}",
                                remote_ip=self._client_ip(),
                            )
                            self._json(200, {**item, "code": code})
                            return
                    self._json(404, {"error": "no matching code found"})
                    return

                # Storytrain 运维只读接口
                if path in ("/api/v1/admin/storytrain/balance", "/api/v1/storytrain/balance"):
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    if cfg.storytrain is None:
                        raise StorytrainError("未配置 Storytrain 凭据", status_code=503)
                    self._json(
                        200,
                        {"balance": cfg.storytrain.balance(cfg.storytrain_username), "currency": "USD"},
                    )
                    return

                if path in ("/api/v1/admin/storytrain/plans", "/api/v1/storytrain/plans"):
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    if cfg.storytrain is None:
                        raise StorytrainError("未配置 Storytrain 凭据", status_code=503)
                    self._json(200, {"plans": cfg.storytrain.plans()})
                    return

                self._json(404, {"error": "not found"})
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            except StorytrainError as exc:
                status = exc.status_code if exc.status_code in (400, 401, 402, 403, 404, 503) else 502
                self._json(status, {"error": exc.message, "upstream": exc.body})
            except Exception as exc:  # noqa: BLE001
                self._json(500, {"error": f"internal error: {exc}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path.rstrip("/") or "/"

            try:
                # 1) Storytrain 官方 Webhook
                if path in ("/webhook/storytrain", "/webhook"):
                    principal = self._check_webhook_auth(qs)
                    if not principal:
                        self._json(401, {"error": "unauthorized"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    raw_phone = str(body.get("from") or body.get("phone") or "").strip()
                    if not raw_phone:
                        self._json(400, {"error": "from (phone) is required"})
                        return
                    if not principal.can_access_phone(raw_phone):
                        self._json(403, {"error": "forbidden for this phone"})
                        return
                    rec, is_new = cfg.db.ingest_message(
                        raw_phone,
                        {
                            "provider": "storytrain",
                            "transport": "webhook",
                            "sender": body.get("to") or body.get("sender") or "",
                            "content": body.get("message") or body.get("content") or "",
                            "time": body.get("date") or body.get("time") or "",
                        },
                    )
                    if is_new:
                        dispatch_notifications_async(cfg.db, rec)
                    cfg.db.record_audit(
                        principal.name, principal.role, "ingest",
                        phone=rec["phone"], detail="storytrain_webhook", remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "is_new": is_new, "record": rec})
                    return

                # 2) SmsForwarder (pppscn/SmsForwarder) 开箱兼容 Webhook
                sm = _SMSFWD_ROUTE_RE.match(path)
                if sm:
                    principal = self._check_webhook_auth(qs)
                    if not principal:
                        self._json(401, {"error": "unauthorized"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    path_phone = urllib.parse.unquote(sm.group(1)) if sm.group(1) else ""
                    target_phone, normalized = parse_smsforwarder_payload(body, path_phone=path_phone)
                    if not principal.can_access_phone(target_phone):
                        self._json(403, {"error": "forbidden for this phone"})
                        return
                    rec, is_new = cfg.db.ingest_message(target_phone, normalized)
                    if is_new:
                        dispatch_notifications_async(cfg.db, rec)
                    cfg.db.record_audit(
                        principal.name, principal.role, "ingest",
                        phone=rec["phone"], detail="smsforwarder", remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "is_new": is_new, "record": rec})
                    return

                # 以下路由走标准多租户 Token 鉴权
                principal = self._authenticate(qs)
                if not principal:
                    self._json(401, {"error": "unauthorized"})
                    return

                # 3) 统一按号码入站推送：POST /api/v1/phones/{phone}/ingest
                pm = _PHONE_ROUTE_RE.match(path)
                if pm and pm.group(2) == "ingest":
                    if principal.role not in ("admin", "ingest"):
                        self._json(403, {"error": "admin or ingest role required"})
                        return
                    phone_arg = urllib.parse.unquote(pm.group(1))
                    if not principal.can_access_phone(phone_arg):
                        self._json(403, {"error": f"forbidden: no ingest access to {phone_arg}"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    if not (body.get("content") or body.get("message")):
                        self._json(400, {"error": "content is required"})
                        return
                    rec, is_new = cfg.db.ingest_message(phone_arg, body)
                    if is_new:
                        dispatch_notifications_async(cfg.db, rec)
                    cfg.db.record_audit(
                        principal.name, principal.role, "ingest",
                        phone=rec["phone"], detail=rec["provider"], remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "is_new": is_new, "record": rec})
                    return

                # 4) 注册/更新号码（仅 admin）
                if path == "/api/v1/phones":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    rec = cfg.db.register_phone(body)
                    cfg.db.record_audit(
                        principal.name, principal.role, "register_phone",
                        phone=rec["phone"], detail=f"provider={rec['provider']}", remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "phone": rec})
                    return

                # 5) 创建多租户子令牌（仅 admin）
                if path == "/api/v1/tokens":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    allowed = body.get("allowed_phones")
                    if isinstance(allowed, str):
                        allowed = [x.strip() for x in allowed.split(",") if x.strip()]
                    senders = body.get("sender_allowlist")
                    if isinstance(senders, str):
                        senders = [x.strip() for x in senders.split(",") if x.strip()]
                    tok = cfg.db.create_token(
                        name=str(body.get("name") or ""),
                        role=str(body.get("role") or "member").lower(),
                        allowed_phones=allowed,
                        sender_allowlist=senders,
                    )
                    cfg.db.record_audit(
                        principal.name, principal.role, "create_token",
                        detail=f"name={tok['name']} role={tok['role']} phones={tok['allowed_phones']}",
                        remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "token_info": tok})
                    return

                # 6) 创建机器人推送规则（仅 admin）
                if path == "/api/v1/notifiers":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    n = cfg.db.create_notifier(body)
                    cfg.db.record_audit(
                        principal.name, principal.role, "create_notifier",
                        detail=f"name={n['name']} channel={n['channel']}", remote_ip=self._client_ip(),
                    )
                    self._json(200, {"ok": True, "notifier": n})
                    return

                # 7) 测试某条推送规则（仅 admin）
                nm = _NOTIFIER_ROUTE_RE.match(path)
                if nm and nm.group(2) == "test":
                    if not principal.is_admin:
                        self._json(403, {"error": "admin role required"})
                        return
                    nid = int(nm.group(1))
                    notifier = cfg.db.get_notifier(nid, include_secret=True)
                    if not notifier:
                        self._json(404, {"error": "notifier not found"})
                        return
                    sample = {
                        "phone": "+15550101234",
                        "provider": "test",
                        "sender": "SMS-Hub",
                        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "content": "SMS Hub test notification. Your verification code is: 123456",
                        "code": "123456",
                    }
                    ok, detail = send_single_notification(notifier, sample)
                    cfg.db.update_notifier_status(nid, "ok" if ok else "failed", "" if ok else detail)
                    cfg.db.record_audit(
                        principal.name, principal.role, "test_notifier",
                        detail=f"id={nid} ok={ok} {detail}", remote_ip=self._client_ip(),
                    )
                    self._json(200 if ok else 502, {"ok": ok, "detail": detail})
                    return

                self._json(404, {"error": "not found"})
            except ValueError as exc:
                self._json(400, {"error": str(exc)})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path.rstrip("/") or "/"

            principal = self._authenticate(qs)
            if not principal:
                self._json(401, {"error": "unauthorized"})
                return
            if not principal.is_admin:
                self._json(403, {"error": "admin role required"})
                return

            tm = _TOKEN_ID_RE.match(path)
            if tm:
                tid = int(tm.group(1))
                deleted = cfg.db.revoke_token(tid)
                if deleted:
                    cfg.db.record_audit(
                        principal.name, principal.role, "revoke_token",
                        detail=f"token_id={tid}", remote_ip=self._client_ip(),
                    )
                self._json(200 if deleted else 404, {"ok": deleted})
                return

            nm = _NOTIFIER_ROUTE_RE.match(path)
            if nm and nm.group(2) is None:
                nid = int(nm.group(1))
                deleted = cfg.db.delete_notifier(nid)
                if deleted:
                    cfg.db.record_audit(
                        principal.name, principal.role, "delete_notifier",
                        detail=f"notifier_id={nid}", remote_ip=self._client_ip(),
                    )
                self._json(200 if deleted else 404, {"ok": deleted})
                return

            pm = _PHONE_ROUTE_RE.match(path)
            if pm and pm.group(2) is None:
                phone_arg = urllib.parse.unquote(pm.group(1))
                deleted = cfg.db.delete_phone(phone_arg)
                if deleted:
                    cfg.db.record_audit(
                        principal.name, principal.role, "delete_phone",
                        phone=phone_arg, remote_ip=self._client_ip(),
                    )
                self._json(200 if deleted else 404, {"ok": deleted})
                return

            self._json(404, {"error": "not found"})

    return SmsHubHandler


def create_server(host: str, port: int, cfg: AppConfig) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(cfg))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SMS Hub v1.0 统一接码与团队 2FA 中枢服务")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--data", help="SQLite 持久化目录（默认 $SMS_DATA_DIR 或 /tmp/sms-hub）")
    parser.add_argument("--token", help="管理员令牌（默认 $SMS_API_TOKEN）")
    args = parser.parse_args(argv)

    cfg = AppConfig(
        api_token=args.token,
        data_dir=Path(args.data).expanduser() if args.data else None,
    )
    httpd = create_server(args.host, args.port, cfg)
    phones_summary = ", ".join(p["phone"] for p in cfg.db.list_phones()) or "(none)"
    print(
        f"SMS Hub v{__version__} listening on http://{args.host}:{args.port} "
        f"(ui=/ui, db={cfg.db.db_path}, phones=[{phones_summary}], auth={'on' if cfg.root_api_token else 'off'})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")
    finally:
        httpd.server_close()
        cfg.db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
