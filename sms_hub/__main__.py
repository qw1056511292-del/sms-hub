"""统一入口：python3 -m sms_hub [serve|mcp|agent-config|roamless] ..."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args or args[0] == "serve":
        from . import server

        return server.main(args[1:] if args and args[0] == "serve" else args)
    if args[0] == "mcp":
        from . import mcp_server

        return mcp_server.main(args[1:])
    if args[0] == "agent-config":
        from . import agent_config

        return agent_config.main(args[1:])
    if args[0] == "roamless":
        from .providers import roamless

        return roamless.main(args[1:])

    print("用法: python3 -m sms_hub <serve|mcp|agent-config|roamless> [参数...]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
