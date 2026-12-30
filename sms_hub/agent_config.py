"""One-click AI Agent MCP & automation config generator (zero secret hardcoding)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

DEFAULT_URL = "https://sms.example.com"
TOKEN_PLACEHOLDER = "<YOUR_SMS_HUB_TOKEN>"


def build_agent_configs(base_url: str = DEFAULT_URL) -> dict[str, Any]:
    """Return ready-to-copy MCP snippets for popular AI coding agents (no raw secrets)."""
    url = (base_url or DEFAULT_URL).rstrip("/")
    mcp_entry = {
        "command": "python3",
        "args": ["-m", "sms_hub", "mcp"],
        "env": {
            "SMS_HUB_URL": url,
            "SMS_HUB_TOKEN": "${SMS_HUB_TOKEN}",
        },
    }
    return {
        "url": url,
        "claude_desktop": {"mcpServers": {"sms-hub": mcp_entry}},
        "cursor": {"mcpServers": {"sms-hub": mcp_entry}},
        "gemini": {"mcpServers": {"sms-hub": mcp_entry}},
        "claude_code_cli": (
            f'claude mcp add sms-hub -e SMS_HUB_URL="{url}" '
            f'-e SMS_HUB_TOKEN="$SMS_HUB_TOKEN" -- python3 -m sms_hub mcp'
        ),
        "codex_toml": (
            "[mcp_servers.sms-hub]\n"
            'command = "python3"\n'
            'args = ["-m", "sms_hub", "mcp"]\n'
            f'env = {{ SMS_HUB_URL = "{url}", SMS_HUB_TOKEN = "${{SMS_HUB_TOKEN}}" }}\n'
        ),
        "curl_zero_race": (
            f'# 1. Snapshot cursor before clicking "Send Code"\n'
            f'SEQ=$(curl -sf -H "Authorization: Bearer $SMS_HUB_TOKEN" '
            f'"{url}/api/v1/phones/+15550101234/cursor" | python3 -c "import sys,json;print(json.load(sys.stdin)[\'seq\'])")\n'
            f'# 2. Trigger your app to send the OTP, then block with after_seq=$SEQ\n'
            f'curl -sf -H "Authorization: Bearer $SMS_HUB_TOKEN" '
            f'"{url}/api/v1/phones/+15550101234/wait?after_seq=$SEQ&timeout=60"'
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sms-hub agent-config",
        description="Generate ready-to-copy MCP / Agent configs (zero hardcoded tokens).",
    )
    parser.add_argument("--url", default=DEFAULT_URL, help="Your SMS Hub base URL")
    parser.add_argument(
        "--format",
        choices=("all", "claude-desktop", "claude-code", "cursor", "codex", "gemini", "curl"),
        default="all",
        help="Target agent format",
    )
    args = parser.parse_args(argv)
    configs = build_agent_configs(args.url)

    fmt = args.format
    if fmt == "all":
        print(json.dumps(configs, ensure_ascii=False, indent=2))
    elif fmt == "claude-desktop":
        print(json.dumps(configs["claude_desktop"], ensure_ascii=False, indent=2))
    elif fmt == "cursor":
        print(json.dumps(configs["cursor"], ensure_ascii=False, indent=2))
    elif fmt == "gemini":
        print(json.dumps(configs["gemini"], ensure_ascii=False, indent=2))
    elif fmt == "claude-code":
        print(configs["claude_code_cli"])
    elif fmt == "codex":
        print(configs["codex_toml"], end="")
    elif fmt == "curl":
        print(configs["curl_zero_race"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
