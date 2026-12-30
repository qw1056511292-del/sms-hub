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
    classify_sms,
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

                CREATE TABLE IF NOT EXISTS share_links (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    slug          TEXT NOT NULL UNIQUE,
                    local_number  TEXT NOT NULL,
                    phone         TEXT NOT NULL,
                    sender_filter TEXT NOT NULL DEFAULT '',
                    label         TEXT NOT NULL DEFAULT '',
                    created_by    TEXT NOT NULL DEFAULT '',
                    max_views     INTEGER NOT NULL DEFAULT 1,
                    view_count    INTEGER NOT NULL DEFAULT 0,
                    expires_at    REAL NOT NULL,
                    created_at    REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_share_slug
                    ON share_links(slug);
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
        q: str | None = None,
        principal: AuthPrincipal | None = None,
    ) -> list[dict[str, Any]]:
        fetch_cap = max(limit * 4, 200 if q else 100)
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

        q_low = (q or "").strip().lower()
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
            if q_low:
                haystack = " ".join(
                    (
                        item.get("sender") or "",
                        item.get("content") or "",
                        item.get("code") or "",
                        item.get("phone") or "",
                    )
                ).lower()
                if q_low not in haystack:
                    continue
            out.append(item)
            if len(out) >= limit:
                break
        return out

    def wait_after_seq(
        self, after_seq: int, timeout: float = 15.0
    ) -> list[dict[str, Any]]:
        """Block up to timeout seconds until messages with id > after_seq arrive (for SSE)."""
        deadline = time.monotonic() + max(0.2, min(timeout, 30.0))
        with self._cond:
            while True:
                rows = self._conn.execute(
                    "SELECT * FROM messages WHERE id > ? ORDER BY id ASC LIMIT 50",
                    (int(after_seq),),
                ).fetchall()
                if rows:
                    return [self._msg_row_to_dict(r) for r in rows]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(timeout=min(remaining, 2.0))

    def delete_message(self, seq: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM messages WHERE id = ?", (int(seq),))
            self._conn.commit()
            return cur.rowcount > 0

    def purge_messages(self, older_than_days: float) -> int:
        days = float(older_than_days)
        if days < 0:
            raise ValueError("older_than_days must be >= 0")
        cutoff = time.time() - days * 86400.0
        with self._lock:
            cur = self._conn.execute("DELETE FROM messages WHERE received_at < ?", (cutoff,))
            self._conn.commit()
            return int(cur.rowcount or 0)

    def wait_pushed(
        self,
        phone: str,
        timeout: float = 60.0,
        sender: str | None = None,
        pattern: str | None = None,
        include_existing: bool = False,
        after_seq: int | None = None,
        extract_mode: str = "any",
        principal: AuthPrincipal | None = None,
    ) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.5, min(timeout, 280.0))
        with self._cond:
            key = self.resolve_local_key(phone)
            if include_existing and after_seq is None:
                for item in self.list_messages(phone=key, limit=20, sender=sender, principal=principal):
                    formatted = self._format_match(item, pattern)
                    if self._matches_extract_mode(formatted, extract_mode):
                        return formatted
            baseline = int(after_seq) if after_seq is not None else self.latest_seq()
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
                    formatted = self._format_match(item, pattern)
                    if self._matches_extract_mode(formatted, extract_mode):
                        return formatted
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=min(remaining, 2.0))

    @staticmethod
    def _matches_extract_mode(item: dict[str, Any], extract_mode: str) -> bool:
        mode = (extract_mode or "any").lower()
        if mode == "code":
            return bool(item.get("code"))
        if mode == "link":
            return bool(item.get("links"))
        return True

    @staticmethod
    def _format_match(item: dict[str, Any], pattern: str | None) -> dict[str, Any]:
        out = dict(item)
        if pattern:
            out["code"] = extract_code(out.get("content", ""), pattern)
        return out

    @staticmethod
    def _msg_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        meta = classify_sms(row["sender"], row["content"], code=row["code"])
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
            **meta,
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

    # ------------------------------------------------------------------ 临时分享链接（阅后即焚 / 定时过期）

    def create_share_link(
        self,
        phone: str,
        created_by: str,
        ttl_seconds: int = 600,
        max_views: int = 1,
        sender_filter: str = "",
        label: str = "",
    ) -> dict[str, Any]:
        raw_phone = str(phone or "").strip()
        if not raw_phone:
            raise ValueError("phone 不能为空")
        ttl = max(30, min(int(ttl_seconds), 7 * 86400))
        views_limit = max(0, min(int(max_views), 1000))
        key = self.resolve_local_key(raw_phone)
        reg = self.get_phone(key)
        display_phone = reg["phone"] if reg else normalize_e164(raw_phone)
        slug = secrets.token_urlsafe(12)
        now = time.time()
        expires_at = now + ttl
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO share_links
                    (slug, local_number, phone, sender_filter, label, created_by, max_views, view_count, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    slug,
                    key,
                    display_phone,
                    str(sender_filter or "").strip(),
                    str(label or "").strip()[:80],
                    str(created_by or ""),
                    views_limit,
                    expires_at,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM share_links WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            return self._share_row_to_dict(row)

    def list_share_links(self, principal: AuthPrincipal | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM share_links ORDER BY id DESC LIMIT 200"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._share_row_to_dict(r)
            if principal is None or principal.is_admin or principal.can_access_phone(
                item["phone"], item["local_number"]
            ):
                out.append(item)
        return out

    def revoke_share_link(
        self, share_id: int, principal: AuthPrincipal | None = None
    ) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM share_links WHERE id = ?", (int(share_id),)
            ).fetchone()
            if not row:
                return False
            if principal is not None and not principal.is_admin:
                if not principal.can_access_phone(row["phone"], row["local_number"]):
                    return False
            cur = self._conn.execute("DELETE FROM share_links WHERE id = ?", (int(share_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def consume_share_link(self, slug: str) -> tuple[dict[str, Any] | None, str]:
        """原子校验并计次访问分享链接。返回 (share_dict | None, status)。"""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM share_links WHERE slug = ?", (str(slug).strip(),)
            ).fetchone()
            if not row:
                return None, "not_found"
            if float(row["expires_at"]) <= now:
                return self._share_row_to_dict(row), "expired"
            max_v = int(row["max_views"])
            cur_v = int(row["view_count"])
            if max_v > 0 and cur_v >= max_v:
                return self._share_row_to_dict(row), "exhausted"
            self._conn.execute(
                "UPDATE share_links SET view_count = view_count + 1 WHERE id = ?",
                (row["id"],),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM share_links WHERE id = ?", (row["id"],)
            ).fetchone()
            return self._share_row_to_dict(updated), "ok"

    @staticmethod
    def _share_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        now = time.time()
        max_v = int(row["max_views"])
        cur_v = int(row["view_count"])
        exp = float(row["expires_at"])
        if exp <= now:
            status = "expired"
        elif max_v > 0 and cur_v >= max_v:
            status = "exhausted"
        else:
            status = "active"
        return {
            "id": int(row["id"]),
            "slug": row["slug"],
            "phone": row["phone"],
            "local_number": row["local_number"],
            "sender_filter": row["sender_filter"],
            "label": row["label"],
            "created_by": row["created_by"],
            "max_views": max_v,
            "view_count": cur_v,
            "remaining_views": max(0, max_v - cur_v) if max_v > 0 else None,
            "expires_at": exp,
            "remaining_seconds": max(0, int(exp - now)),
            "status": status,
            "created_at": float(row["created_at"]),
        }

    # ------------------------------------------------------------------ 统计分析

    def get_stats(self, principal: AuthPrincipal | None = None) -> dict[str, Any]:
        now = time.time()
        cutoff_24h = now - 86400.0
        cutoff_7d = now - 7 * 86400.0

        with self._lock:
            rows = self._conn.execute(
                "SELECT local_number, phone, sender, content, code, received_at FROM messages"
            ).fetchall()
            tokens_count = int(self._conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0])
            notifiers_count = int(self._conn.execute("SELECT COUNT(*) FROM notifiers").fetchone()[0])
            share_rows = self._conn.execute("SELECT * FROM share_links").fetchall()

        total = 0
        otp_hits = 0
        last_24h = 0
        last_7d = 0
        by_phone: dict[str, int] = {}
        by_sender: dict[str, int] = {}
        hourly: list[int] = [0] * 24  # index 0 = 23h ago, index 23 = current hour

        for r in rows:
            if principal is not None:
                if not principal.can_access_phone(r["phone"], r["local_number"]):
                    continue
                if not principal.can_view_sender(r["sender"], r["content"]):
                    continue
            total += 1
            if r["code"]:
                otp_hits += 1
            ts = float(r["received_at"] or 0)
            if ts >= cutoff_7d:
                last_7d += 1
            if ts >= cutoff_24h:
                last_24h += 1
                age_h = int((now - ts) // 3600)
                if 0 <= age_h < 24:
                    hourly[23 - age_h] += 1
            ph = r["phone"]
            by_phone[ph] = by_phone.get(ph, 0) + 1
            snd = (r["sender"] or "unknown").strip() or "unknown"
            by_sender[snd] = by_sender.get(snd, 0) + 1

        active_shares = 0
        for sr in share_rows:
            if principal is not None and not principal.is_admin:
                if not principal.can_access_phone(sr["phone"], sr["local_number"]):
                    continue
            if self._share_row_to_dict(sr)["status"] == "active":
                active_shares += 1

        top_senders = [
            {"sender": k, "count": v}
            for k, v in sorted(by_sender.items(), key=lambda x: (-x[1], x[0]))[:10]
        ]
        phone_breakdown = [
            {"phone": k, "count": v}
            for k, v in sorted(by_phone.items(), key=lambda x: (-x[1], x[0]))
        ]
        cur_hour_start = int(now // 3600) * 3600
        hourly_series = [
            {"hour_ts": cur_hour_start - (23 - i) * 3600, "count": hourly[i]}
            for i in range(24)
        ]

        out: dict[str, Any] = {
            "total_messages": total,
            "last_24h": last_24h,
            "last_7d": last_7d,
            "otp_hits": otp_hits,
            "otp_rate": round(otp_hits / total, 4) if total else 0.0,
            "active_shares": active_shares,
            "by_phone": phone_breakdown,
            "top_senders": top_senders,
            "hourly_24h": hourly_series,
        }
        if principal is None or principal.is_admin:
            out["tokens_count"] = tokens_count
            out["notifiers_count"] = notifiers_count
        return out
