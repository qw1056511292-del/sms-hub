# 📡 SMS Hub

**Self-Hosted Multi-Channel SMS & Team 2FA Hub — Zero-Dependency Python REST API, RBAC, Bot Forwarding, Web Console, and Built-in MCP Server for AI Agents & Playwright QA.**

[![CI](https://github.com/qw1056511292-del/sms-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/qw1056511292-del/sms-hub/actions/workflows/ci.yml)
[![Glama MCP Server](https://glama.ai/mcp/servers/qw1056511292-del/sms-hub/badge)](https://glama.ai/mcp/servers/qw1056511292-del/sms-hub)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-qw1056511292-del-sms-hub-260a349c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-qw1056511292-del-sms-hub-260a349c)
[![M8ven Score](https://m8ven.ai/badge/mcp/qw1056511292-del-sms-hub-acw3mw?v=5f5f39a912cd17f97121bc0ee7ddb8cd)](https://m8ven.ai/mcp/qw1056511292-del-sms-hub-acw3mw?s=readme)


English | [简体中文](README.zh-CN.md)

---

## Why SMS Hub?

Stop paying per-message Twilio bills or juggling fragile personal SMS forwarders across spare phones. **SMS Hub** routes every inbound SMS **by phone number** (not by vendor/channel) into one self-hosted SQLite inbox with **multi-tenant RBAC**, **audit logs**, **team chat bots**, **blocking `/wait` OTP polling**, and a **native stdio MCP Server**.

| Pain Point | Closed Cloud Relays / Basic Forwarders | SMS Hub v1.0 |
|---|---|---|
| **Privacy & Trust** | Plaintext OTPs pass through third-party servers | **100% Self-Hosted** (`docker compose up -d`, SQLite on your disk, zero third-party deps) |
| **Team 2FA Sharing** | One person holds the phone; no permissions or trail | **RBAC Tokens** (`admin` / `member` / `ingest`), per-phone & sender allowlists, full **Audit Log** |
| **Missed Webhooks** | Push fails = OTP lost forever | **Persistent SQLite Inbox** fallback + async push to **Slack, Discord, Telegram (`copy_text` button), Feishu, DingTalk, WeCom, HMAC Webhooks** |
| **Android Friction** | Sideloading APKs or background kills | Drop-in **`SmsForwarder`** webhook compatibility **AND** zero-APK **ADB bridge** (reads notifications/UI directly) |
| **Playwright / AI Agents / n8n** | One-way push only; awkward glue code | Blocking **`GET /api/v1/phones/{phone}/wait`** + **stdio MCP Server** (`sms-hub-mcp` with full boolean tool annotations) + **n8n template** |

## What's New in v1.2 — Zero-Race SMS ↔ AI Agent Bridge

- **🎯 Zero-Race Cursor + `after_seq` (`GET /api/v1/phones/{phone}/cursor`, `/wait?after_seq=...`)** — Eliminates the #1 agent OTP race condition: snapshot `seq` *before* clicking "Send Code", then wait with `after_seq` so even sub-second SMS arrivals are never missed.
- **🧠 Structured Agent-Ready SMS Enrichment** — Zero-dependency `category` (`otp` / `magic_link` / `security_alert` / `delivery` / `billing` / `general`), extracted `links`, `expires_hint`, and `service_guess` on every message payload (plus `extract=code|link|any` on `/wait`).
- **🔌 Expanded MCP Server (7 Fully Annotated Tools)** — Added **`get_inbox_cursor`** and **`create_share_link`** (hand teammates a burn-after-reading OTP URL right in chat without exposing tokens).
- **⚙️ One-Click Agent Config Generator** — Run `python3 -m sms_hub agent-config --url https://sms.example.com` or open the **`AI Agent 接入`** tab in `/ui` for ready-to-copy configs for Claude Code, Claude Desktop, Cursor, Codex, and Gemini CLI.
- **📦 Drop-In Integrations (`integrations/`)** — Added [Agent Skill](integrations/agent-skill/SKILL.md), Playwright [Python](integrations/playwright/sms_hub_otp.py) & [TypeScript](integrations/playwright/smsHubOtp.ts) zero-race helpers, [OpenAI/Anthropic Function-Calling Wrapper](integrations/openai_agents_tools.py), and [GitHub Actions E2E example](integrations/github-actions/e2e-otp-example.yml).

## What's New in v1.1

- **⚡ Real-Time SSE Live Stream (`GET /api/v1/stream`)** — Zero-polling instant push into the Web Console (with RBAC phone & sender isolation and automatic polling fallback).
- **🔥 Burn-After-Reading Share Links (`POST /api/v1/shares`, `GET /s/{slug}`)** — Share a single latest OTP code with a teammate via a temporary expiring / view-limited link (`max_views=1`, masked phone number) without ever exposing an API token.
- **📊 Stats Dashboard & 24h Activity Chart (`GET /api/v1/stats`)** — Zero-CDN analytics in `/ui` showing total/24h/7d volume, OTP hit rate, top senders, and per-phone breakdown.
- **🔎 Full-Text Search (`?q=`) & MCP Query Support** — Search across sender, message body, and extracted OTP code via REST and the `get_latest_messages` MCP tool.
- **🧹 Privacy Retention & Message Deletion (`DELETE /api/v1/messages/{seq}`, `POST /api/v1/admin/messages/purge`, `SMS_RETENTION_DAYS`)** — Delete individual sensitive OTPs or auto-purge messages older than N days.

> **Compliance Notice:** SMS Hub is designed strictly for managing **your own legally registered SIMs/numbers**, internal team 2FA collaboration, personal backup-phone aggregation, and authorized QA / E2E automation testing. It is not intended for bulk account registration, bypassing platform anti-fraud controls, or reading third-party messages.

---

## Quick Start

### Option 1: Docker Compose (Recommended)

```bash
git clone https://github.com/qw1056511292-del/sms-hub.git
cd sms-hub
cp .env.example .env
# Edit .env to set SMS_API_TOKEN and your initial SMS_PHONES_JSON
docker compose up -d
```

Open **`http://127.0.0.1:8080/ui`** in your browser and sign in with your `SMS_API_TOKEN`.

### Option 2: Plain Python 3.10+ (Zero `pip install`)

```bash
export SMS_API_TOKEN="replace-with-strong-secret"
export SMS_DATA_DIR="./data"
python3 -m sms_hub serve --host 0.0.0.0 --port 8080
```

---

## Architecture: Phone-Centric Routing

Callers never need to know which underlying carrier, app, or bridge owns a phone number. Every API path addresses `{phone}` (supporting `+15550101234`, `15550101234`, or `5550101234` interchangeably):

```text
  Spare Android (SmsForwarder) ──► POST /webhook/smsforwarder/{phone} ──┐
  VoIP App via ADB (Roamless)  ──► POST /api/v1/phones/{phone}/ingest ──┼──► SQLite + RBAC + Audit
  Cloud SMS (Storytrain)       ──► API Poll / POST /webhook/storytrain ─┘        │
                                                                                 ├──► Web Console (/ui)
                                                                                 ├──► Slack / Discord / Telegram / Feishu / DingTalk / WeCom / HMAC Webhook
                                                                                 ├──► Playwright / n8n (GET /api/v1/phones/{phone}/wait)
                                                                                 └──► Claude / Cursor / AI Agents (stdio MCP Server)
```

---

## Integrations

### 1. AI Agents — Standard stdio MCP Server (`Claude Code`, `Cursor`, `Antigravity`, `OpenClaw`)

No extra packages required. Add this to your MCP config (issue a least-privilege `member` token scoped only to your QA test numbers via `/ui`):

```json
{
  "mcpServers": {
    "sms-hub": {
      "command": "python3",
      "args": ["-m", "sms_hub", "mcp"],
      "cwd": "/path/to/sms-hub",
      "env": {
        "SMS_HUB_URL": "https://sms.example.com",
        "SMS_HUB_TOKEN": "<YOUR_ADMIN_OR_SCOPED_MEMBER_TOKEN>"
      }
    }
  }
}
```

Exposes 5 atomic tools: `list_phones`, `get_latest_messages`, `get_latest_code`, `wait_for_code`, and `ingest_sms`.

#### Glama MCP Server Listing
You can browse the tools and quality checks for SMS Hub on [Glama](https://glama.ai/mcp/servers/qw1056511292-del/sms-hub), or test it online using [MCP Inspector](https://glama.ai/mcp/inspector).

### 2. Playwright / E2E QA Automation

```python
import urllib.request, json

req = urllib.request.Request(
    "https://sms.example.com/api/v1/phones/+15550101234/wait?timeout=90&sender=Acme",
    headers={"Authorization": "Bearer <SCOPED_MEMBER_TOKEN>"},
)
with urllib.request.urlopen(req, timeout=100) as resp:
    otp = json.loads(resp.read())["code"]
```

### 3. n8n Workflow Template

Import [`integrations/n8n-wait-otp-workflow.json`](integrations/n8n-wait-otp-workflow.json) directly into n8n and set `SMS_HUB_URL`, `SMS_HUB_TOKEN`, and `SMS_TARGET_PHONE`.

### 4. Drop-In `SmsForwarder` Webhook (Zero Android App Change)

Point [`pppscn/SmsForwarder`](https://github.com/pppscn/SmsForwarder) to:

```text
https://sms.example.com/webhook/smsforwarder/+15550101234?token=<INGEST_ONLY_TOKEN>
```

Automatically handles `from`/`content`/`msg`/`sim_info` fields and both 10-digit second and 13-digit millisecond timestamps.

### 5. Zero-APK Android ADB Bridge (Roamless / Notification Reader)

Forward incoming notifications or UI messages from a wirelessly/USB debugged Android phone without installing any custom APK:

```bash
python3 -m sms_hub roamless bridge \
  --phone +15550105678 \
  --api-url https://sms.example.com \
  --token <INGEST_ONLY_TOKEN> \
  --mode notification
```

---

## Documentation & Tests

- Full REST API & RBAC reference: **[API.md](API.md)**
- Run the full offline test suite (zero network required):
  ```bash
  python3 -m unittest discover -s tests -v
  ```

---

## Enterprise / Managed Setup

Need a turnkey private-cloud deployment, custom carrier/provider adapters, or team 2FA onboarding? Open a GitHub Issue or Discussion on this repository.

## License

MIT © 2026 SMS Hub Contributors
