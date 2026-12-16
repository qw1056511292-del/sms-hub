"""SQLite 持久化层：号码路由表、短信收件箱、多租户 RBAC 令牌、机器人推送规则、审计日志。"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .extract import (
    digits_only,
    extract_code,
    normalize_e164,
    normalize_phone_key,
    sender_match,
)

VALID_ROLES = ("admin", "member", "ingest")


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass
class AuthPrincipal:
    """鉴权通过后的操作主体。"""

    token_id: int | None  # None 表示根管理员环境令牌
    name: str
    role: str  # "admin" | "member" | "ingest"
    allowed_phones: list[str]  # ["*"] 表示全部号码
    sender_allowlist: list[str]

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def can_access_phone(self, phone: str, local_number: str = "") -> bool:
        if self.is_admin or "*" in self.allowed_phones:
            return True
        target_digits = digits_only(phone)
        target_local = local_number or (normalize_phone_key(phone) if target_digits else "")
        for allowed in self.allowed_phones:
            if allowed == "*":
                return True
            ad = digits_only(allowed)
            al = normalize_phone_key(allowed) if ad else ""
            if target_local and al and target_local == al:
                return True
            if target_digits and ad and target_digits == ad:
                return True
        return False

    def can_view_sender(self, sender: str, content: str) -> bool:
        if self.is_admin or not self.sender_allowlist:
            return True
        return any(sender_match(rule, sender, content) for rule in self.sender_allowlist)


class SmsHubDB:
    """线程安全的 SQLite 存储 + 长轮询唤醒条件变量。"""

    def __init__(
        self,
        data_dir: Path,
        initial_phones: list[dict[str, Any]] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "sms_hub.db"

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")

        self._init_schema()
        self._import_legacy_jsonl_if_needed()
        for entry in initial_phones or []:
            if entry.get("phone"):
                self.register_phone(entry)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS phones (
                    local_number TEXT PRIMARY KEY,
                    phone        TEXT NOT NULL,
                    provider     TEXT NOT NULL DEFAULT 'push',
                    country      TEXT NOT NULL DEFAULT '',
                    label        TEXT NOT NULL DEFAULT '',
                    expires_at   TEXT NOT NULL DEFAULT '',
                    meta_json    TEXT NOT NULL DEFAULT '{}',
                    last_seen_at REAL,
                    created_at   REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    local_number TEXT NOT NULL,
                    phone        TEXT NOT NULL,
                    provider     TEXT NOT NULL DEFAULT 'push',
                    transport    TEXT NOT NULL DEFAULT 'push',
                    sender       TEXT NOT NULL DEFAULT '',
                    content      TEXT NOT NULL,
                    code         TEXT,
                    msg_time     TEXT NOT NULL DEFAULT '',
                    upstream_id  TEXT NOT NULL DEFAULT '',
                    received_at  REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_phone_id
                    ON messages(local_number, id DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_received
                    ON messages(received_at DESC);

                CREATE TABLE IF NOT EXISTS tokens (
                    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    name                  TEXT NOT NULL,
                    role                  TEXT NOT NULL DEFAULT 'member',
                    token_hash            TEXT NOT NULL UNIQUE,
                    token_prefix          TEXT NOT NULL,
                    allowed_phones_json   TEXT NOT NULL DEFAULT '["*"]',
                    sender_allowlist_json TEXT NOT NULL DEFAULT '[]',
                    enabled               INTEGER NOT NULL DEFAULT 1,
                    created_at            REAL NOT NULL,
                    last_used_at          REAL
                );

                CREATE TABLE IF NOT EXISTS notifiers (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    name          TEXT NOT NULL,
                    channel       TEXT NOT NULL,
                    webhook_url   TEXT NOT NULL,
                    secret        TEXT NOT NULL DEFAULT '',
                    phones_json   TEXT NOT NULL DEFAULT '["*"]',
                    sender_filter TEXT NOT NULL DEFAULT '',
                    mask_phone    INTEGER NOT NULL DEFAULT 0,
                    enabled       INTEGER NOT NULL DEFAULT 1,
                    last_status   TEXT NOT NULL DEFAULT '',
                    last_error    TEXT NOT NULL DEFAULT '',
                    last_sent_at  REAL,
                    created_at    REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          REAL NOT NULL,
                    actor_name  TEXT NOT NULL,
                    actor_role  TEXT NOT NULL,
                    action      TEXT NOT NULL,
                    phone       TEXT NOT NULL DEFAULT '',
                    detail      TEXT NOT NULL DEFAULT '',
                    remote_ip   TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts
                    ON audit_logs(id DESC);
                """
            )
            self._conn.commit()

    def _import_legacy_jsonl_if_needed(self) -> None:
        """从旧版 v0.2 的 phones.json / messages.jsonl 无缝导入（仅当 DB 为空时）。"""
        with self._lock:
            phones_count = self._conn.execute("SELECT COUNT(*) FROM phones").fetchone()[0]
            msgs_count = self._conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]

        legacy_phones = self.data_dir / "phones.json"
        if phones_count == 0 and legacy_phones.exists():
            try:
                rows = json.loads(legacy_phones.read_text("utf-8"))
                if isinstance(rows, list):
                    for row in rows:
                        if isinstance(row, dict) and row.get("phone"):
                            self.register_phone(row)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        legacy_msgs = self.data_dir / "messages.jsonl"
        if msgs_count == 0 and legacy_msgs.exists():
            for line in legacy_msgs.read_text("utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ph = rec.get("phone") or rec.get("local_number")
                if ph and rec.get("content"):
                    try:
                        self.ingest_message(ph, rec)
                    except ValueError:
                        pass

    # ------------------------------------------------------------------ 号码管理

    def resolve_local_key(self, phone: str) -> str:
        """Normalize '+15550105678' / '15550105678' / '5550105678' to the same key."""
        key = normalize_phone_key(phone)
        with self._lock:
            row = self._conn.execute(
                "SELECT local_number FROM phones WHERE local_number = ?", (key,)
            ).fetchone()
            if row:
                return row["local_number"]
            raw_d = digits_only(phone)
            if raw_d:
                for r in self._conn.execute("SELECT local_number, phone FROM phones"):
                    if raw_d == r["local_number"] or raw_d == digits_only(r["phone"]):
                        return r["local_number"]
        return key

    def register_phone(self, entry: dict[str, Any]) -> dict[str, Any]:
        raw_phone = str(entry.get("phone") or "").strip()
        if not raw_phone:
            raise ValueError("phone 不能为空")
        key = self.resolve_local_key(raw_phone)
        display = normalize_e164(raw_phone)
        now = time.time()
        with self._lock:
            existing = self.get_phone(key) or {}
            final_phone = display if display.startswith("+") else existing.get("phone", display)
            provider = str(entry.get("provider") or existing.get("provider") or "push").lower()
            country = entry.get("country") if entry.get("country") is not None else existing.get("country", "")
            label = entry.get("label") if entry.get("label") is not None else existing.get("label", "")
            expires_at = (
                entry.get("expires_at")
                if entry.get("expires_at") is not None
                else existing.get("expires_at", "")
            )
            meta = {**(existing.get("meta") or {}), **(entry.get("meta") or {})}
            created_at = existing.get("created_at") or now
            last_seen_at = existing.get("last_seen_at")

            self._conn.execute(
                """
                INSERT INTO phones
                    (local_number, phone, provider, country, label, expires_at, meta_json, last_seen_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(local_number) DO UPDATE SET
                    phone=excluded.phone,
                    provider=excluded.provider,
                    country=excluded.country,
                    label=excluded.label,
                    expires_at=excluded.expires_at,
                    meta_json=excluded.meta_json
                """,
                (
                    key,
                    final_phone,
                    provider,
                    str(country),
                    str(label),
                    str(expires_at),
                    json.dumps(meta, ensure_ascii=False),
                    last_seen_at,
                    created_at,
                ),
            )
            self._conn.commit()
            return self.get_phone(key) or {}

    def delete_phone(self, phone: str) -> bool:
        key = self.resolve_local_key(phone)
        with self._lock:
            cur = self._conn.execute("DELETE FROM phones WHERE local_number = ?", (key,))
            self._conn.commit()
            return cur.rowcount > 0

    def get_phone(self, phone: str) -> dict[str, Any] | None:
        key = self.resolve_local_key(phone)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM phones WHERE local_number = ?", (key,)
            ).fetchone()
            if not row:
                return None
            return self._phone_row_to_dict(row)

    def list_phones(self, principal: AuthPrincipal | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.*,
                       COUNT(m.id) AS cached_messages,
                       MAX(m.received_at) AS last_message_at
                FROM phones p
                LEFT JOIN messages m ON m.local_number = p.local_number
                GROUP BY p.local_number
                ORDER BY p.created_at ASC
                """
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._phone_row_to_dict(r)
            item["cached_messages"] = int(r["cached_messages"] or 0)
            item["last_message_at"] = r["last_message_at"]
            if principal is None or principal.can_access_phone(item["phone"], item["local_number"]):
                out.append(item)
        return out

    @staticmethod
    def _phone_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        try:
            meta = json.loads(row["meta_json"] or "{}")
        except json.JSONDecodeError:
            meta = {}
        return {
            "phone": row["phone"],
            "local_number": row["local_number"],
            "provider": row["provider"],
            "country": row["country"],
            "label": row["label"],
            "expires_at": row["expires_at"],
            "meta": meta,
            "last_seen_at": row["last_seen_at"],
            "created_at": row["created_at"],
        }

    def touch_phone_heartbeat(self, phone: str) -> None:
        key = self.resolve_local_key(phone)
        with self._lock:
            self._conn.execute(
                "UPDATE phones SET last_seen_at = ? WHERE local_number = ?",
                (time.time(), key),
            )
            self._conn.commit()

    # ------------------------------------------------------------------ 短信收件箱

    def ingest_message(self, phone: str, payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """写入一条短信，返回 (record, is_new)。若最近 30 条中已存在完全相同的消息则去重。"""
        display_phone = normalize_e164(phone)
        sender = str(payload.get("sender") or payload.get("from") or "unknown").strip()
        content = str(payload.get("content") or payload.get("message") or "").strip()
        msg_time = str(payload.get("time") or payload.get("msg_time") or payload.get("date") or "").strip()
        code = payload.get("code") or extract_code(content)
        upstream_id = str(payload.get("upstream_id") or payload.get("id") or payload.get("row_id") or "")
        transport = str(payload.get("transport") or payload.get("source") or "push")
        now = float(payload.get("received_at") or time.time())

        with self._cond:
            key = self.resolve_local_key(phone)
            reg = self.get_phone(key)
            if not reg:
                reg = self.register_phone(
                    {
                        "phone": display_phone,
                        "provider": str(payload.get("provider") or "push").lower(),
                    }
                )
            provider = str(payload.get("provider") or reg.get("provider") or "push").lower()

            # 去重检查（最近 30 条）
            recent = self._conn.execute(
                """
                SELECT * FROM messages
                WHERE local_number = ?
                ORDER BY id DESC LIMIT 30
                """,
                (key,),
            ).fetchall()
            for r in recent:
                if (
                    r["sender"] == sender
                    and r["msg_time"] == msg_time
                    and r["content"] == content
                ):
                    self._conn.execute(
                        "UPDATE phones SET last_seen_at = ? WHERE local_number = ?", (now, key)
                    )
                    self._conn.commit()
                    return self._msg_row_to_dict(r), False

            cur = self._conn.execute(
                """
                INSERT INTO messages
                    (local_number, phone, provider, transport, sender, content, code, msg_time, upstream_id, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    reg["phone"],
                    provider,
                    transport,
                    sender,
                    content,
                    code,
                    msg_time,
                    upstream_id,
                    now,
                ),
            )
            self._conn.execute(
                "UPDATE phones SET last_seen_at = ? WHERE local_number = ?", (now, key)
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM messages WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            rec = self._msg_row_to_dict(row)
            self._cond.notify_all()
            return rec, True

    def latest_seq(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM messages").fetchone()
            return int(row["m"])

    def list_messages(
        self,
        phone: str | None = None,
        limit: int = 20,
        sender: str | None = None,
        principal: AuthPrincipal | None = None,
    ) -> list[dict[str, Any]]:
        fetch_cap = max(limit * 4, 100)
        with self._lock:
            if phone:
                key = self.resolve_local_key(phone)
                rows = self._conn.execute(
                    "SELECT * FROM messages WHERE local_number = ? ORDER BY id DESC LIMIT ?",
                    (key, fetch_cap),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM messages ORDER BY id DESC LIMIT ?", (fetch_cap,)
                ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._msg_row_to_dict(r)
            if principal is not None:
                if not principal.can_access_phone(item["phone"], item["local_number"]):
                    continue
                if not principal.can_view_sender(item["sender"], item["content"]):
                    continue
            if sender and not sender_match(sender, item["sender"], item["content"]):
                continue
            out.append(item)
            if len(out) >= limit:
                break
        return out

    def wait_pushed(
        self,
        phone: str,
        timeout: float = 60.0,
        sender: str | None = None,
        pattern: str | None = None,
        include_existing: bool = False,
        principal: AuthPrincipal | None = None,
    ) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.5, min(timeout, 280.0))
        with self._cond:
            key = self.resolve_local_key(phone)
            if include_existing:
                for item in self.list_messages(phone=key, limit=20, sender=sender, principal=principal):
                    return self._format_match(item, pattern)
            baseline = self.latest_seq()
            while True:
                rows = self._conn.execute(
                    "SELECT * FROM messages WHERE local_number = ? AND id > ? ORDER BY id ASC",
                    (key, baseline),
                ).fetchall()
                for r in rows:
                    item = self._msg_row_to_dict(r)
                    if principal is not None and not principal.can_view_sender(
                        item["sender"], item["content"]
                    ):
                        continue
                    if sender and not sender_match(sender, item["sender"], item["content"]):
                        continue
                    return self._format_match(item, pattern)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=min(remaining, 2.0))

    @staticmethod
    def _format_match(item: dict[str, Any], pattern: str | None) -> dict[str, Any]:
        out = dict(item)
        if pattern:
            out["code"] = extract_code(out.get("content", ""), pattern)
        return out

    @staticmethod
    def _msg_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "seq": int(row["id"]),
            "phone": row["phone"],
            "local_number": row["local_number"],
            "provider": row["provider"],
            "transport": row["transport"],
            "sender": row["sender"],
            "content": row["content"],
            "code": row["code"],
            "time": row["msg_time"],
            "upstream_id": row["upstream_id"],
            "received_at": row["received_at"],
        }

    # ------------------------------------------------------------------ 多租户 RBAC 令牌

    def create_token(
        self,
        name: str,
        role: str = "member",
        allowed_phones: list[str] | None = None,
        sender_allowlist: list[str] | None = None,
    ) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"role 只能是 {', '.join(VALID_ROLES)}")
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("name 不能为空")

        phones = allowed_phones if allowed_phones else ["*"]
        senders = [s.strip() for s in (sender_allowlist or []) if s and s.strip()]
        raw_token = f"smsh_{secrets.token_urlsafe(28)}"
        token_hash = hash_token(raw_token)
        prefix = raw_token[:12] + "..."
        now = time.time()

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO tokens
                    (name, role, token_hash, token_prefix, allowed_phones_json, sender_allowlist_json, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    clean_name,
                    role,
                    token_hash,
                    prefix,
                    json.dumps(phones, ensure_ascii=False),
                    json.dumps(senders, ensure_ascii=False),
                    now,
                ),
            )
            self._conn.commit()
            tid = int(cur.lastrowid)

        return {
            "id": tid,
            "name": clean_name,
            "role": role,
            "token": raw_token,  # 仅创建时返回一次明文
            "token_prefix": prefix,
            "allowed_phones": phones,
            "sender_allowlist": senders,
            "enabled": True,
            "created_at": now,
        }

    def list_tokens(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tokens ORDER BY id DESC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "id": int(r["id"]),
                    "name": r["name"],
                    "role": r["role"],
                    "token_prefix": r["token_prefix"],
                    "allowed_phones": json.loads(r["allowed_phones_json"] or '["*"]'),
                    "sender_allowlist": json.loads(r["sender_allowlist_json"] or "[]"),
                    "enabled": bool(r["enabled"]),
                    "created_at": r["created_at"],
                    "last_used_at": r["last_used_at"],
                }
            )
        return out

    def revoke_token(self, token_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM tokens WHERE id = ?", (int(token_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def authenticate_token(
        self, raw_token: str, root_admin_token: str = ""
    ) -> AuthPrincipal | None:
        if not raw_token:
            return None
        if root_admin_token and hmac.compare_digest(raw_token, root_admin_token):
            return AuthPrincipal(
                token_id=None,
                name="root-admin",
                role="admin",
                allowed_phones=["*"],
                sender_allowlist=[],
            )
        th = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND enabled = 1", (th,)
            ).fetchone()
            if not row:
                return None
            self._conn.execute(
                "UPDATE tokens SET last_used_at = ? WHERE id = ?", (time.time(), row["id"])
            )
            self._conn.commit()
            return AuthPrincipal(
                token_id=int(row["id"]),
                name=row["name"],
                role=row["role"],
                allowed_phones=json.loads(row["allowed_phones_json"] or '["*"]'),
                sender_allowlist=json.loads(row["sender_allowlist_json"] or "[]"),
            )

    # ------------------------------------------------------------------ 机器人推送规则

    def create_notifier(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()
        channel = str(payload.get("channel") or "").strip().lower()
        webhook_url = str(payload.get("webhook_url") or "").strip()
        if not name:
            raise ValueError("name 不能为空")
        if channel not in ("feishu", "dingtalk", "wecom", "telegram", "slack", "discord", "webhook"):
            raise ValueError(
                "channel must be one of feishu / dingtalk / wecom / telegram / slack / discord / webhook"
            )
        if not webhook_url:
            raise ValueError("webhook_url 不能为空（Telegram 可填 bot_token 或完整 sendMessage URL）")

        secret = str(payload.get("secret") or "").strip()
        phones = payload.get("phones") or ["*"]
        if isinstance(phones, str):
            phones = [p.strip() for p in phones.split(",") if p.strip()] or ["*"]
        sender_filter = str(payload.get("sender_filter") or "").strip()
        mask = 1 if payload.get("mask_phone") else 0
        enabled = 0 if payload.get("enabled") is False else 1
        now = time.time()

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO notifiers
                    (name, channel, webhook_url, secret, phones_json, sender_filter, mask_phone, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    channel,
                    webhook_url,
                    secret,
                    json.dumps(phones, ensure_ascii=False),
                    sender_filter,
                    mask,
                    enabled,
                    now,
                ),
            )
            self._conn.commit()
            return self.get_notifier(int(cur.lastrowid), include_secret=False) or {}

    def get_notifier(
        self, notifier_id: int, *, include_secret: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM notifiers WHERE id = ?", (int(notifier_id),)
            ).fetchone()
            if not row:
                return None
            return self._notifier_row_to_dict(row, include_secret=include_secret)

    def list_notifiers(self, *, include_secret: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM notifiers ORDER BY id DESC").fetchall()
        return [self._notifier_row_to_dict(r, include_secret=include_secret) for r in rows]

    def delete_notifier(self, notifier_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM notifiers WHERE id = ?", (int(notifier_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def update_notifier_status(self, notifier_id: int, status: str, error: str = "") -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE notifiers
                SET last_status = ?, last_error = ?, last_sent_at = ?
                WHERE id = ?
                """,
                (status, error[:300], time.time(), int(notifier_id)),
            )
            self._conn.commit()

    @staticmethod
    def _notifier_row_to_dict(row: sqlite3.Row, *, include_secret: bool) -> dict[str, Any]:
        url = row["webhook_url"]
        redacted_url = url if include_secret else (url[:36] + "..." if len(url) > 40 else url)
        out = {
            "id": int(row["id"]),
            "name": row["name"],
            "channel": row["channel"],
            "webhook_url": redacted_url,
            "has_secret": bool(row["secret"]),
            "phones": json.loads(row["phones_json"] or '["*"]'),
            "sender_filter": row["sender_filter"],
            "mask_phone": bool(row["mask_phone"]),
            "enabled": bool(row["enabled"]),
            "last_status": row["last_status"],
            "last_error": row["last_error"],
            "last_sent_at": row["last_sent_at"],
            "created_at": row["created_at"],
        }
        if include_secret:
            out["secret"] = row["secret"]
        return out

    # ------------------------------------------------------------------ 审计日志

    def record_audit(
        self,
        actor_name: str,
        actor_role: str,
        action: str,
        phone: str = "",
        detail: str = "",
        remote_ip: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (ts, actor_name, actor_role, action, phone, detail, remote_ip)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), actor_name, actor_role, action, phone, detail[:300], remote_ip),
            )
            self._conn.commit()

    def list_audit_logs(self, limit: int = 100, phone: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if phone:
                key = self.resolve_local_key(phone)
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs WHERE phone LIKE ? ORDER BY id DESC LIMIT ?",
                    (f"%{key}%", limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "ts": r["ts"],
                "actor_name": r["actor_name"],
                "actor_role": r["actor_role"],
                "action": r["action"],
                "phone": r["phone"],
                "detail": r["detail"],
                "remote_ip": r["remote_ip"],
            }
            for r in rows
        ]
