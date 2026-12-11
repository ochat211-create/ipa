# AURORA IOS Application Integration Contract

This document defines the exact integration contract for connecting the AURORA IOS C# IFix menu patch to **AURORA IOS Manager** once your domain and HTTPS certificate are configured.

## 1. Key Format
- Mandatory format: `^[A-Z0-9]{17}$` (17 uppercase English letters and digits `0-9`, no hyphens, no prefixes, no spaces).
- Plan duration (`1day` = 24h, `7day` = 168h, `31day` = 744h) is stored server-side and returned in `data.plan`, `data.expires_at`, and `data.remaining_seconds`.

## 2. Client Flow
1. On menu startup (when `MzRequireLoginKey = true`):
   - Call `POST https://<your-domain>/api/v1/license/activate` with `{ "key", "hwid", "version", "platform": "ios" }`.
   - Persist `session_token` in memory (never log raw tokens or raw keys).
2. Periodically (every 10–15 minutes):
   - Call `POST https://<your-domain>/api/v1/license/heartbeat` with `Authorization: Bearer <session_token>` and `{ "hwid" }`.
   - If `SESSION_EXPIRED`, re-authenticate via `POST /api/v1/license/validate`.
   - If `KEY_EXPIRED`, `KEY_BANNED`, `KEY_PAUSED`, `KEY_DELETED`, or `HWID_MISMATCH`, immediately lock menu features.
3. On user logout:
   - Call `POST https://<your-domain>/api/v1/license/logout`.

## 3. Maintenance Behavior
- When License API maintenance is enabled, `/api/v1/license/{activate,validate,heartbeat}` return HTTP `503` with `code: "MAINTENANCE"`.
- Existing license records remain untouched. Active license countdown continues by default unless the Developer executes the built-in **Downtime Compensation** tool (`/api/v1/maintenance/compensate`) to extend all active keys.
