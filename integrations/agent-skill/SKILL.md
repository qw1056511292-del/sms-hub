---
name: sms-hub-otp
description: Receive SMS verification codes (OTPs) and magic links reliably from a self-hosted SMS Hub instance without race conditions, or hand a teammate a burn-after-reading share link. Use for authorized QA/E2E testing and internal team 2FA workflows on self-owned numbers.
---

# SMS Hub Zero-Race OTP Protocol

When interacting with SMS Hub via MCP (`sms-hub-mcp`) or REST API, **always follow the 3-step zero-race cursor pattern** so fast-arriving SMS messages are never missed:

1. **Snapshot cursor BEFORE triggering the OTP send**
   - MCP: call `get_inbox_cursor(phone="<E.164>")` → save `seq`.
   - REST: `GET /api/v1/phones/<E.164>/cursor` → save `seq`.
2. **Trigger the app / browser action** (e.g., click "Send verification code" in Playwright).
3. **Wait using `after_seq`**
   - MCP: call `wait_for_code(phone="<E.164>", after_seq=<seq>, sender="<optional>", extract="code", timeout=60)`.
   - REST: `GET /api/v1/phones/<E.164>/wait?after_seq=<seq>&sender=<optional>&extract=code&timeout=60`.
   - For magic-link SMS instead of numeric codes, pass `extract="link"` and read the `links` array in the response.

## Handing an OTP to a Human Teammate Safely

Never paste your `SMS_HUB_TOKEN` into chat. Instead:
- Call MCP `create_share_link(phone="<E.164>", ttl_seconds=600, max_views=1, sender_filter="<optional>", label="Login OTP")`.
- Send the returned `share_url` (`/s/{slug}`) to the teammate (masked phone, burns after 1 view).

## Compliance & Scope

Only use SMS Hub for **self-owned, legally registered phone numbers**, internal team 2FA collaboration, and authorized QA/E2E testing. Never use it for bulk third-party account registration or bypassing platform protections.
