Managed IPA version **1.1**, build **45**. Server deployment and release control contract: [AuroraManager/docs/IPA_MANAGEMENT.md](AuroraManager/docs/IPA_MANAGEMENT.md).

# AURORA

Native iOS application with a white/black interface, an AURORA key login and two tabs: **Menu** and **Settings**. Product: `Aurora.app`; bundle identifier: `com.aurora.ios`. Version 3.2.11 (38).

Choose English, Bahasa Indonesia, Português, Tiếng Việt, Türkçe, العربية, हिन्दी, ไทย, ភាសាខ្មែរ or Bahasa Melayu before login. Arabic uses right-to-left layout. Device model and iOS compatibility are shown below the key field. The green badge reflects the minimum iOS version for the app and directory picker; it does not certify access to game folders or hardware attestation.

| Game | Bundle identifier | Payload destinations |
|---|---|---|
| Free Fire Global | `com.dts.freefireth` | `Documents/Assembly-CSharp-patch.bytes`, `Documents/localConfig.json` |
| Free Fire India | `com.garena.game.ffi` | Same relative paths |
| Free Fire VN | `com.garena.ffvn` | Same relative paths |

Close the selected game, sign in with a valid key, select the game, and tap **Inject**. AURORA resolves that game's data container by bundle identifier through the active container backend — the kernel sandbox escape on iOS 17/18, `bad_query` on 26.0-26.6.1, or `worse_query` on 26.7-27.2 — grants its `Documents` directory, writes the payloads, and asks iOS to open the game. When container access is not active yet, Inject runs the kernel chain first (10-30 s, the device may briefly freeze). The game must be installed; no Files picker is used. `worse_query` uses an App Group when the signer provides one; a re-signed build without it falls back to the older MCM grant (`bad_query`) instead of failing on the version check. The bundle identifier selects both the container and the launch target.

Every installation revalidates the license with the server before modifying files. Ordinary file operations are restricted to the two specified basenames in the granted folder. A journal and original-file backups are kept in AURORA's own application support directory. Each write is checked by SHA-256; failed multi-file writes are rolled back. Atomicity is per file, not across both files. A failed rollback retains recovery data. Only after both writes succeed does the app request the selected game to open. Settings and the login recovery section can restore originals after the user selects the same folder again. Files modified after patching are preserved by refusing restoration; backups remain available. Restore before switching to a different payload version. At most eight closed backup transactions per game are retained.

Container access uses the same grant layer as the rest of the app (`SandboxAccess`), followed by the ordinary file transaction. The two Documents paths are fixed basenames; the container is never browsed beyond that directory.

India/VN currently have region badges. Their supplied images can be added later as `freefire-india` and `freefire-vn` image assets.

## License API

Endpoint: `https://43-156-44-219.sslip.io/api/v1/license/{activate,validate,heartbeat,logout}`. Request/response fields match the supplied AuroraManager integration contract and backend implementation, inspected 2026-12-10. No admin API key or server secret is embedded. License keys and session tokens stay in memory. The VPN extension shares a Keychain group with the host; if a signer strips that entitlement, the short-lived grant is carried in the provider configuration for the start and the extension still runs. A random application-scoped UUID in Keychain supplies `hwid`; it is not a hardware identifier or platform attestation.

Heartbeat runs at most every ten minutes, before session expiry, on foreground entry, and before injection. Expired sessions use `/validate`; rejected, expired, banned, paused, deleted or mismatched licenses lock access. TLS certificate verification remains enabled and credential redirects are refused. Successful live activation requires an actual valid key and reachable server; fixture tests do not establish production acceptance.

## Payload updates

```bash
python3 scripts/update_aurora_payloads.py /root/file
```

Commit the updated `file/` directory and rebuild. Payload filenames and SHA-256 digests are checked during the build and again before patching. A matching hash proves byte integrity, not compatibility with a particular game build.

## Build and verification

```bash
bash Tests/run_policy_tests.sh
bash Tests/run_aurora_tests.sh
xcodebuild -project ThreeOneOSSix.xcodeproj -scheme Aurora -configuration Release \
  -sdk iphoneos CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" -derivedDataPath /tmp/aurora-dd build
```

GitHub Actions packages `Payload/Aurora.app` as `Aurora-3.2.11-unsigned.ipa`, checks all ten language tables, the embedded build revision, the active API URL in the executable and both packaged payload hashes, and uploads the artifact. Device signing, folder availability, game compatibility and real license acceptance require separate runtime verification. The app deployment target is iOS 16.0. Folder availability depends on the game and Files provider; building an IPA does not establish access to a particular game folder.

Original licenses and attribution are preserved in `LICENSE` and `NOTICE.md`, also bundled under `Legal/`.
