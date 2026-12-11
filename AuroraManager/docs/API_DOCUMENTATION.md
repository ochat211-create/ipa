# AURORA IOS Manager — REST API Documentation

Base URL (VPS IP): `http://43.156.44.219/api/v1` (or `http://43.156.44.219:8080/api/v1`)

## 1. Public Health & Status

### `GET /api/v1/health`
Verifies server and PostgreSQL availability.

### `GET /api/v1/status`
Returns website status, API maintenance status, required key format (`^[A-Z0-9]{17}$`), minimum app version, and UTC server time.

## 2. License Authentication REST API (Client App Integration)

### `POST /api/v1/license/activate`
Activates an `unused` key (starting its duration countdown and binding `hwid`), or re-validates an already `active` key bound to the same `hwid` (or re-binds after an HWID reset). Returns a short-lived `session_token`.

Request:
```json
{
  "key": "ABC123XYZ789DEF45",
  "hwid": "DEVICE_IDENTIFIER",
  "version": "1.0.0",
  "platform": "ios"
}
```

Success (`200 OK`):
```json
{
  "success": true,
  "code": "LICENSE_VALID",
  "message": "License activated and validated successfully",
  "data": {
    "status": "active",
    "plan": "7day",
    "expires_at": "2026-12-06T03:00:00.000Z",
    "remaining_seconds": 604800,
    "session_token": "<64-hex-token>",
    "session_expires_at": "2026-11-29T03:30:00.000Z"
  }
}
```

### `POST /api/v1/license/validate`
Validates an active key + HWID pair and issues a fresh short-lived `session_token`.

### `POST /api/v1/license/heartbeat`
Refreshes an active `session_token` (passed via `Authorization: Bearer <token>` or JSON body `session_token`) and re-verifies key status (`active`, not expired/banned/paused/deleted, HWID matches).

### `POST /api/v1/license/logout`
Revokes the client's active `session_token`.

### Error Codes
- `INVALID_KEY` (401)
- `INVALID_KEY_FORMAT` (400)
- `KEY_EXPIRED` (403)
- `KEY_BANNED` (403)
- `KEY_PAUSED` (403)
- `KEY_DELETED` (403)
- `HWID_MISMATCH` (403)
- `MAINTENANCE` (503)
- `VERSION_UNSUPPORTED` (426)
- `INVALID_SESSION` (401)
- `SESSION_EXPIRED` (401)
- `RATE_LIMITED` (429)
- `INVALID_REQUEST` (400)
- `SERVER_ERROR` (500)

## 3. Management API (Session Cookie + `X-CSRF-Token`)

All management endpoints require a valid HTTP-only `aurora_sid` cookie. All state-changing methods (`POST`, `PATCH`, `DELETE`) require the `X-CSRF-Token` header returned by `/api/v1/auth/login` and `/api/v1/auth/me`.

- **Auth**: `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`, `GET /auth/sessions`, `DELETE /auth/sessions/:id`, `PATCH /auth/preferences`, `POST /auth/2fa/{setup,enable,disable}`
- **Dashboard**: `GET /dashboard/stats`, `GET /dashboard/activity`, `GET /dashboard/charts?range=daily|weekly|monthly`
- **Accounts**: `GET /accounts`, `POST /accounts`, `GET /accounts/:id`, `PATCH /accounts/:id`, `DELETE /accounts/:id`, `POST /accounts/:id/{suspend,unsuspend,ban,unban,reset-password,revoke-sessions}`
- **Credit**: `GET /credit/balance`, `GET /credit/transactions`, `POST /credit/{add,remove,set,refund}`
- **Keys**: `GET /keys`, `GET /keys/export?format=txt|csv`, `POST /keys/generate`, `GET /keys/:id`, `DELETE /keys/:id`, `POST /keys/:id/{ban,unban,pause,resume,extend,reduce,reset-hwid}`, `POST /keys/bulk/{ban,unban,delete,pause,resume,extend,reset-hwid}`
- **Pricing**: `GET /pricing`, `PATCH /pricing/:plan`, `POST /pricing/reseller`, `DELETE /pricing/reseller/:resellerId/:plan`
- **Maintenance**: `GET /maintenance`, `POST /maintenance/{website,license-api,compensate}`
- **Announcements**: `GET /announcements`, `POST /announcements`, `PATCH /announcements/:id`, `DELETE /announcements/:id`
- **System (Developer)**: `GET /system/{health,logs,audit,settings}`, `POST /system/{settings,backup,revoke-all-sessions}`
