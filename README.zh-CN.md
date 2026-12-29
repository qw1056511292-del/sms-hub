# 📡 SMS Hub — 自托管多渠道按号码统一接码 & 团队 2FA 中枢

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-qw1056511292-del-sms-hub-260a349c/badge.svg)](https://www.tensorblock.co/mcp/servers/github-qw1056511292-del-sms-hub-260a349c)
[![M8ven Score](https://m8ven.ai/badge/mcp/qw1056511292-del-sms-hub-acw3mw?v=5f5f39a912cd17f97121bc0ee7ddb8cd)](https://m8ven.ai/mcp/qw1056511292-del-sms-hub-acw3mw?s=readme)

[English](README.md) | 简体中文

> **零第三方运行依赖 · SQLite 持久化 · 多租户按号码分权 · Slack/Discord/Telegram/飞书/钉钉/企微推送 · 原生 MCP Server · 内置单页 Web 控制台**

把分散在 **闲置安卓机（`SmsForwarder` / ADB 零侵入）**、**海外 VoIP App（如 Roamless）**、**云短信私有号（Storytrain）** 与 **自定义 Webhook** 的自有号码收件箱，聚合为一个**按号码寻址**的自托管中枢——供团队共享 2FA、QA/Playwright/n8n 自动化测试与 AI Agent（MCP）安全调用。

> **合规声明**：本项目仅用于管理**自有合法手机卡/号码**的短信通知、企业团队内部 2FA 权限协同、个人备用机聚合与自有业务自动化测试。不支持任何批量注册第三方平台账号、绕过风控或读取他人短信的行为。

---

## 快速启动

### Docker Compose（推荐）

```bash
cp .env.example .env
docker compose up -d
```

浏览器打开 `http://127.0.0.1:8080/ui`，输入 `SMS_API_TOKEN` 即可进入 Web 控制台。

### Python 3.10+ 直接运行（零依赖）

```bash
export SMS_API_TOKEN="your-strong-secret"
export SMS_DATA_DIR="./data"
python3 -m sms_hub serve --host 0.0.0.0 --port 8080
```

---

## v1.1 新增亮点

- **⚡ 实时 SSE 短信流（`GET /api/v1/stream`）**：Web 控制台支持 `🟢 Live` 毫秒级实时推送（严格按 RBAC 隔离号码与发件方），断线自动回退轮询。
- **🔥 阅后即焚 / 定时过期取码链接（`POST /api/v1/shares`、`GET /s/{slug}`）**：给同事临时分享一次验证码，无需暴露 API Token，支持限定发送方、过期时间与查看次数上限（默认 1 次阅后即焚，自动脱敏号码）。
- **📊 数据统计面板（`GET /api/v1/stats`）**：零外链纯 CSS 呈现总短信量、24h/7d 趋势、验证码提取率、24 小时柱状分布、Top 发送方与各号码占比。
- **🔎 全文检索（`?q=`）与 MCP 搜索**：REST 接口与 MCP `get_latest_messages` 工具均支持按发送方、正文或验证码关键词模糊检索。
- **🧹 隐私清理（单条删除 + `SMS_RETENTION_DAYS` 自动过期）**：支持管理员删除单条敏感短信或批量清理 N 天前历史记录（`POST /api/v1/admin/messages/purge`）。

---

## 核心接入方式

1. **兼容 `SmsForwarder`**：Webhook 填 `https://sms.example.com/webhook/smsforwarder/+15550101234?token=<INGEST_TOKEN>`（自动兼容 10/13 位时间戳与 `sim_info`）。
2. **ADB 零侵入桥接**：`python3 -m sms_hub roamless bridge --phone +15550105678 --api-url https://sms.example.com --token <TOKEN> --mode notification`。
3. **AI Agent（MCP Server）**：运行 `python3 -m sms_hub mcp`，提供 `list_phones`、`get_latest_messages`、`get_latest_code`、`wait_for_code`、`ingest_sms`。
4. **n8n 工作流**：直接导入 [integrations/n8n-wait-otp-workflow.json](integrations/n8n-wait-otp-workflow.json)。

详细接口文档见 [API.md](API.md)，运行全部离线单元测试：

```bash
python3 -m unittest discover -s tests -v
```
