"""SMS Hub — 自托管多渠道按号码统一接码与团队 2FA 中枢（零第三方运行依赖）。

核心能力：
- 按号码统一路由：屏蔽 Storytrain、Roamless ADB、SmsForwarder、通用 Webhook 等底层渠道差异
- 多租户 RBAC 分权：支持 admin / member / ingest 角色与按号码授权、完整取码审计日志
- 即时机器人推送：飞书、钉钉、企业微信、Telegram（带一键复制验证码按钮）、自定义签名 Webhook
- AI Agent & 自动化：原生 /wait 阻塞等码 + 标准 stdio MCP Server + n8n 工作流模板
- 内置单页 Web 控制台：零构建、零外链 CDN，开箱即用
"""

__version__ = "1.0.0"
