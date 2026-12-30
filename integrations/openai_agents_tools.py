"""Zero-dependency function-calling tool schemas & dispatcher for OpenAI, Anthropic, LangChain, or custom agents.

Usage:
    from integrations.openai_agents_tools import OPENAI_TOOLS, dispatch_tool_call

    result = dispatch_tool_call(
        name="wait_for_code",
        arguments={"phone": "+15550101234", "after_seq": 12, "extract": "code"},
        base_url=os.environ["SMS_HUB_URL"],
        token=os.environ["SMS_HUB_TOKEN"],
    )
"""

from __future__ import annotations

import json
from typing import Any

from sms_hub.mcp_server import TOOLS as MCP_TOOLS, McpServer, SmsHubApiClient

OPENAI_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": tool["name"],
            "description": tool["description"],
            "parameters": tool["inputSchema"],
        },
    }
    for tool in MCP_TOOLS
]

ANTHROPIC_TOOLS: list[dict[str, Any]] = [
    {
        "name": tool["name"],
        "description": tool["description"],
        "input_schema": tool["inputSchema"],
    }
    for tool in MCP_TOOLS
]


def dispatch_tool_call(
    name: str,
    arguments: dict[str, Any],
    *,
    base_url: str,
    token: str,
) -> dict[str, Any]:
    """Execute any SMS Hub MCP tool directly in Python without spawning a stdio subprocess."""
    server = McpServer(SmsHubApiClient(base_url, token))
    resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert resp is not None
    result = resp["result"]
    text = result["content"][0]["text"]
    if result.get("isError"):
        raise RuntimeError(text)
    return json.loads(text)
