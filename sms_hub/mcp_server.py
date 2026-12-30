"""SMS Hub 标准 MCP Server（JSON-RPC 2.0 over stdio，零第三方依赖）。

直接接入 Claude Code / Cursor / Antigravity / OpenClaw 等 AI Agent：
    SMS_HUB_URL="https://sms.example.com" \
    SMS_HUB_TOKEN="<YOUR_TOKEN>" \
    python3 -m sms_hub mcp

若未显式设置环境变量，自动尝试读取 ~/.sms-hub/config.json 或 ~/.storytrain/cloud_api.json。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .extract import ssl_context

PROTOCOL_VERSION = "2024-11-05"
_DEFAULT_CONFS = (
    Path.home() / ".sms-hub" / "config.json",
    Path.home() / ".storytrain" / "cloud_api.json",
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_phones",
        "description": "List all phone numbers authorized for the current SMS Hub token (across all channels).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "title": "List Authorized Phone Numbers",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_latest_messages",
        "description": "Fetch recent full SMS messages for a specific phone number (or across all authorized phones if omitted). Supports optional sender filter and full-text query `q` across sender, body, and OTP code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "phone": {"type": "string", "description": "Phone number in E.164 or local format (e.g. +15550101234)."},
                "sender": {"type": "string", "description": "Optional sender or keyword filter (e.g. OpenAI, Google)."},
                "q": {"type": "string", "description": "Optional case-insensitive search term matching sender, body, OTP code, or phone."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Latest SMS Messages",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_latest_code",
        "description": "Extract only the most recent OTP verification code already received for a phone number (non-blocking). Use `wait_for_code` instead when waiting for a new incoming SMS, or `get_latest_messages` to read full SMS text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "phone": {"type": "string", "description": "Target phone number in E.164 or local format (optional; searches all authorized phones if omitted)."},
                "sender": {"type": "string", "description": "Optional sender name or keyword filter (e.g. OpenAI, Google)."},
                "pattern": {"type": "string", "description": "Optional custom regex pattern where the first capture group is returned as the code."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Latest OTP Code",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_inbox_cursor",
        "description": "Snapshot the current latest SMS sequence cursor (`seq`). Call this BEFORE clicking 'Send Code' in a browser/app, then pass `after_seq` to `wait_for_code` so fast-arriving OTPs are never missed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "phone": {"type": "string", "description": "Optional phone number to scope the check."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Inbox Cursor (Zero-Race)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "wait_for_code",
        "description": "Block and wait for a NEW incoming SMS verification code or magic link on a phone number. Pass `after_seq` from `get_inbox_cursor` to avoid race conditions when SMS arrives quickly.",
        "inputSchema": {
            "type": "object",
            "required": ["phone"],
            "properties": {
                "phone": {"type": "string", "description": "Target phone number (e.g. +15550105678 or +15550101234)."},
                "timeout": {"type": "number", "minimum": 1, "maximum": 240, "default": 60, "description": "Max seconds to wait."},
                "sender": {"type": "string", "description": "Optional sender or keyword filter (e.g. OpenAI)."},
                "pattern": {"type": "string", "description": "Optional custom regex pattern."},
                "include_existing": {"type": "boolean", "default": False, "description": "Return immediately if a matching cached SMS already exists."},
                "after_seq": {"type": "integer", "minimum": 0, "description": "Zero-race sequence cursor returned by `get_inbox_cursor` before triggering OTP send."},
                "extract": {"type": "string", "enum": ["any", "code", "link"], "default": "any", "description": "Wait for any matching SMS, only SMS containing an OTP code, or only SMS containing a magic link."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Wait for Incoming OTP Code",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "create_share_link",
        "description": "Create a temporary, burn-after-reading share link (/s/{slug}) for the latest OTP on an authorized phone number, so a human teammate can view one verification code without exposing any API token.",
        "inputSchema": {
            "type": "object",
            "required": ["phone"],
            "properties": {
                "phone": {"type": "string", "description": "Authorized phone number to share the latest OTP from."},
                "ttl_seconds": {"type": "integer", "minimum": 30, "maximum": 604800, "default": 600, "description": "Expiration time in seconds (default 600 = 10 min)."},
                "max_views": {"type": "integer", "minimum": 0, "maximum": 1000, "default": 1, "description": "Maximum allowed views (1 = burn after reading, 0 = unlimited until TTL)."},
                "sender_filter": {"type": "string", "description": "Optional sender or keyword filter."},
                "label": {"type": "string", "description": "Short human-readable label for the share page."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Create One-Time OTP Share Link",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ingest_sms",
        "description": "Push an SMS message into a phone number's inbox (requires admin or ingest role token).",
        "inputSchema": {
            "type": "object",
            "required": ["phone", "content"],
            "properties": {
                "phone": {"type": "string", "description": "Target phone number."},
                "content": {"type": "string", "description": "Full SMS body text."},
                "sender": {"type": "string", "default": "agent", "description": "Sender label/number."},
                "provider": {"type": "string", "default": "push", "description": "Provider tag."},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Ingest SMS Message",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
]


class SmsHubApiClient:
    def __init__(self, base_url: str, token: str = "", timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        url = self.base_url + path
        if query:
            clean = {k: v for k, v in query.items() if v is not None and v != ""}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)
        headers = {"Accept": "application/json", "User-Agent": f"sms-hub-mcp/{__version__}"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout, context=ssl_context()) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                err_obj = json.loads(raw)
                msg = err_obj.get("error") or raw[:200]
            except json.JSONDecodeError:
                msg = raw[:200]
            raise RuntimeError(f"HTTP {exc.code}: {msg}") from None
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Network error: {exc.reason}") from None


class McpServer:
    """无状态 JSON-RPC 2.0 MCP 消息处理器（纯逻辑与 stdio I/O 解耦，方便单测）。"""

    def __init__(self, client: SmsHubApiClient) -> None:
        self.client = client

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # Notification（无 id）无需响应
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sms-hub-mcp", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                payload = self._call_tool(str(name), arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}
                        ],
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "list_phones":
            return self.client.request("GET", "/api/v1/phones")

        if name == "get_latest_messages":
            phone = (args.get("phone") or "").strip()
            query = {"limit": args.get("limit", 10), "sender": args.get("sender"), "q": args.get("q")}
            if phone:
                enc = urllib.parse.quote(phone, safe="+")
                return self.client.request("GET", f"/api/v1/phones/{enc}/messages", query=query)
            return self.client.request("GET", "/api/v1/messages", query=query)

        if name == "get_latest_code":
            phone = (args.get("phone") or "").strip()
            query = {"sender": args.get("sender"), "pattern": args.get("pattern")}
            if phone:
                enc = urllib.parse.quote(phone, safe="+")
                return self.client.request("GET", f"/api/v1/phones/{enc}/code", query=query)
            return self.client.request("GET", "/api/v1/code", query=query)

        if name == "get_inbox_cursor":
            phone = (args.get("phone") or "").strip()
            if phone:
                enc = urllib.parse.quote(phone, safe="+")
                return self.client.request("GET", f"/api/v1/phones/{enc}/cursor")
            return self.client.request("GET", "/api/v1/cursor")

        if name == "wait_for_code":
            phone = str(args.get("phone") or "").strip()
            if not phone:
                raise ValueError("phone is required")
            timeout = float(args.get("timeout", 60))
            enc = urllib.parse.quote(phone, safe="+")
            query: dict[str, Any] = {
                "timeout": timeout,
                "sender": args.get("sender"),
                "pattern": args.get("pattern"),
                "include_existing": "1" if args.get("include_existing") else "0",
                "extract": args.get("extract") or "any",
            }
            if args.get("after_seq") is not None:
                query["after_seq"] = int(args["after_seq"])
            return self.client.request(
                "GET", f"/api/v1/phones/{enc}/wait", query=query, timeout=timeout + 15.0
            )

        if name == "create_share_link":
            phone = str(args.get("phone") or "").strip()
            if not phone:
                raise ValueError("phone is required")
            res = self.client.request(
                "POST",
                "/api/v1/shares",
                body={
                    "phone": phone,
                    "ttl_seconds": int(args.get("ttl_seconds", 600)),
                    "max_views": int(args.get("max_views", 1)),
                    "sender_filter": str(args.get("sender_filter") or ""),
                    "label": str(args.get("label") or ""),
                },
            )
            share = res.get("share") or {}
            if share.get("slug"):
                res["share_url"] = f"{self.client.base_url}/s/{share['slug']}"
            return res

        if name == "ingest_sms":
            phone = str(args.get("phone") or "").strip()
            content = str(args.get("content") or "").strip()
            if not phone or not content:
                raise ValueError("phone and content are required")
            enc = urllib.parse.quote(phone, safe="+")
            return self.client.request(
                "POST",
                f"/api/v1/phones/{enc}/ingest",
                body={
                    "sender": args.get("sender") or "agent",
                    "content": content,
                    "provider": args.get("provider") or "push",
                },
            )

        raise ValueError(f"Unknown tool: {name}")


def _load_conf() -> dict[str, Any]:
    for p in _DEFAULT_CONFS:
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sms-hub-mcp", description="SMS Hub MCP Server (stdio)")
    parser.add_argument("--url", help="SMS Hub Base URL（默认 $SMS_HUB_URL 或本地配置）")
    parser.add_argument("--token", help="SMS Hub API Token（默认 $SMS_HUB_TOKEN 或本地配置）")
    args = parser.parse_args(argv)

    conf = _load_conf()
    base_url = args.url or os.environ.get("SMS_HUB_URL") or os.environ.get("SMS_API_URL") or conf.get("api_url", "")
    token = args.token or os.environ.get("SMS_HUB_TOKEN") or os.environ.get("SMS_API_TOKEN") or conf.get("api_token", "")
    if not base_url:
        print("Error: SMS_HUB_URL is not configured", file=sys.stderr)
        return 2

    srv = McpServer(SmsHubApiClient(base_url, token))

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = srv.handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
