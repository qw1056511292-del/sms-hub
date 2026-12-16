# SMS Hub v1.0 REST API Reference

- **Base URL**: `https://sms.example.com` (or `http://127.0.0.1:8080` locally)
- **Web Console**: `GET /ui` (auto-adapts to subpath deployments such as `/sms/ui`)
- **Phone Normalization**: `{phone}` accepts `+15550101234`, `15550101234`, or `5550101234` interchangeably.

---

## 1. Authentication & Multi-Tenant RBAC

All endpoints except `GET /health` and `GET /ui` require a token via one of:
- `Authorization: Bearer <TOKEN>` (recommended)
- `X-API-Key: <TOKEN>`
- `?token=<TOKEN>` (for Webhook callbacks)

### Roles
| Role | Permissions | Intended For |
|---|---|---|
| `admin` | Full read/write across all phones, token issuance/revocation, notifier management, audit logs | Admins / Owners |
| `member` | Read/wait only on `allowed_phones` (optionally restricted by `sender_allowlist`) | Team operators, Playwright QA, MCP AI Agents |
| `ingest` | **Write-only** inbound push (`ingest` / `webhook`) for `allowed_phones`; cannot read any SMS | Spare Android phones, `SmsForwarder`, ADB bridges |

---

## 2. Endpoints

### Core & Identity
| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Health check & registered phone count |
| `GET` | `/ui` | Public | Built-in single-page Web Console |
| `GET` | `/api/v1/whoami` | Any | Current token identity, role, and authorized phones |

### Phone-Centric SMS & OTP
| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/phones` | `admin`/`member` | List phones authorized for the current token |
| `POST` | `/api/v1/phones` | `admin` | Register/update phone: `{"phone":"+15550101234","provider":"smsforwarder\|roamless\|storytrain\|push","country":"","label":"","expires_at":""}` |
| `DELETE` | `/api/v1/phones/{phone}` | `admin` | Remove phone from routing table |
| `GET` | `/api/v1/phones/{phone}` | `admin`/`member` | Phone metadata (`?live=1` enriches upstream status) |
| `GET` | `/api/v1/phones/{phone}/messages` | `admin`/`member` | List messages (`?limit=20&sender=&sync=1`) |
| `GET` | `/api/v1/phones/{phone}/code` | `admin`/`member` | Extract latest OTP code (`?sender=&pattern=`) |
| `GET` | `/api/v1/phones/{phone}/wait` | `admin`/`member` | Block until a NEW SMS arrives (`?timeout=60&sender=&pattern=&include_existing=0`; `408` on timeout) |
| `GET` | `/api/v1/messages` | `admin`/`member` | Cross-phone inbox (`?phone=&limit=20&sender=&sync=1`) |
| `GET` | `/api/v1/code` | `admin`/`member` | Latest matching OTP across authorized phones (`?phone=&sender=&pattern=`) |

### Inbound Push & Webhooks
| Method | Path | Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/phones/{phone}/ingest` | `admin`/`ingest` | Universal push: `{"sender":"","content":"...","time":"","provider":"roamless"}` |
| `POST` | `/webhook/smsforwarder` | Webhook/`ingest` | Drop-in `SmsForwarder` endpoint (detects phone from `phone`/`sim_info`, handles 10/13-digit timestamps) |
| `POST` | `/webhook/smsforwarder/{phone}` | Webhook/`ingest` | Drop-in `SmsForwarder` endpoint with explicit target phone |
| `POST` | `/webhook/storytrain` | Webhook/`ingest` | Storytrain webhook callback (`from`=your virtual number, `to`=real sender) |

### Governance, Notifiers & Audit (`admin` only)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/tokens` | List issued tokens (masked prefix only) |
| `POST` | `/api/v1/tokens` | Issue token: `{"name":"qa-bot","role":"member","allowed_phones":["+15550101234"],"sender_allowlist":["Acme"]}` |
| `DELETE` | `/api/v1/tokens/{id}` | Immediately revoke token |
| `GET` | `/api/v1/notifiers` | List bot forwarding rules & last delivery status |
| `POST` | `/api/v1/notifiers` | Add notifier: `channel` in `slack\|discord\|telegram\|feishu\|dingtalk\|wecom\|webhook`, optional `secret`, `phones`, `sender_filter`, `mask_phone` |
| `POST` | `/api/v1/notifiers/{id}/test` | Dispatch a test OTP notification |
| `DELETE` | `/api/v1/notifiers/{id}` | Delete notifier |
| `GET` | `/api/v1/audit` | Query OTP access, ingest, and notifier delivery audit logs (`?limit=100&phone=`) |
