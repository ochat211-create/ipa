# Managed IPA 1.1 / build 45

The developer sidebar **Ipa Manage** uses `GET/POST /api/v1/ipa/releases`
and `PATCH /api/v1/ipa/releases/:id`. Authentication, developer role and CSRF
are enforced by the server. Admins and resellers cannot read or change the registry.

Release 1.1 has compiled identity `9c3df896-5f13-43ea-a135-1f9e53a7bf92`,
generated once using Python `uuid.uuid4` on 2026-12-10 and registered by migration
`004_ipa_releases.sql`. It is public metadata, not a secret.

The native app and VPN extension use `/api/v1/ipa/license/{activate,validate,heartbeat,logout}`.
Activate/validate require the registered identity and exact version. Each new
session stores the release foreign key. Heartbeats authorize that stored release
even when sent through the legacy endpoint. The response contains the server-derived
release identity/version, which the native client checks before accepting a session.
Generic legacy sessions have no IPA receipt and cannot authorize this native build.

Disabling a release blocks new sessions and subsequent heartbeats with HTTP 426
`UPDATE_REQUIRED`. Running app / VPN checks occur at most about 30 seconds apart
plus network processing; foreground and protected actions also check. Background
app suspension delays host UI refresh; the independently running VPN checks its own
authorization. An unavailable server fails closed. Keys remain saved during
maintenance or a required update. Key expiry/ban/deletion still forget the key.

`GET /api/v1/ipa/status?release_id=...` is public and uncached. It returns only
active announcements and the effective maintenance state. Either existing website
or API maintenance blocks IPA use; timed maintenance expires normally. The API
maintenance message takes priority when both are enabled. Announcements display
as plain native text, without account names or inactive drafts.

Changing `CFBundleShortVersionString` from 1.1 to 1.2 does not change the compiled
identity or database session binding. This does **not** establish authentic-binary
attestation: a fully modified executable can replace client checks or copy another
enabled release's public identity. No App Attest verifier or production signing
material was supplied, and this implementation makes no claim of preventing that.
Legacy clients that predate this integration retain their legacy API compatibility.

## Deployment

Source changes alone do not run SQL migrations or reload an existing PM2 process.
On the actual AuroraManager host, after installing the reviewed source revision:

```bash
cd /root/AuroraManager
bash scripts/apply-ipa-management.sh
```

The script backs up the existing database, applies additive migrations, restarts
the existing PM2 service, and verifies the live endpoint. It does not seed/reset
accounts, change credentials, or alter Nginx. Keep the backup and previous source
revision for recovery. The migration is compatible with the old licensing API;
rolling back server code leaves the new native IPA unable to authorize until the
managed endpoints are restored.

Check the public HTTPS status endpoint after deployment and before distributing
the IPA. In **Ipa Manage**, set the 1.1 update URL to an actual HTTPS distribution
page before disabling it. The IPA shows an update instruction without a download
button when no URL is configured.

For the next version, register it first (disabled by default), compile the returned
UUID and version into `AuroraIPARelease`, update both target versions/build numbers,
build/test the IPA, then enable that release when ready. Never reuse the 1.1 ID.

## Verification

`tests/ipa-management.test.js` runs actual HTTP and PostgreSQL authorization tests
only with `TEST_ISOLATED_DB=true` and a disposable database named `aurora_ipa_ci`.
It creates synthetic accounts/keys, changes maintenance and release states and
must never run against production. GitHub Actions provisions that isolated database.
