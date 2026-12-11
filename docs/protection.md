# Protection map

35 requested protections, where each one lives, and what still needs a server.
Offline items are implemented in `ThreeOneOSSix/Protection/` and `scripts/`.
Server items are implemented as client contracts against
`/api/v1/ipa/v2/protection/*`; the backend half is listed in §4.

Binary-level detail and the 25-item map: `docs/binary-protection.md`.

Guiding rule: **nothing here may kill a working app.** Every offline probe
records a signal. Only `AuroraPremiumGate` refuses premium work, and only when
the binary itself is altered or the server says so.

| # | Protection | Where | Status |
|---|---|---|---|
| 1 | VM obfuscation | `AuroraVerdictVM` bytecode interpreter | verdict policy is bytecode; whole-binary VM not claimed |
| 2 | Control-flow flattening | `AuroraPremiumGate.authorize` state machine + `-fla` for C/ObjC | Swift path live, toolchain opt-in |
| 3 | Opaque predicates | `AuroraBuildDiversification.opaqueTrue()` | runtime helper |
| 4 | Instruction substitution | `-sub` for C/ObjC | toolchain pass |
| 5 | MBA obfuscation | `AuroraBuildDiversification.mbaAdd()`, used by the VM loop; `-sub` | live in Swift, toolchain for C |
| 6 | Indirect call obfuscation | `AuroraBuildDiversification.indirect()` | dispatch table |
| 7 | Function splitting/merging | toolchain (`-split`, `-merge`) | toolchain pass |
| 8 | Name obfuscation | `strip -x`, `GCC_SYMBOLS_PRIVATE_EXTERN`, `obfuscate_llvm.sh --swift` | present for symbols; Swift rename is toolchain |
| 9 | String encryption | `seal_assets.py` for files; server for secrets | partial by design |
| 10 | Numeric constant encoding | MBA/seed helpers | helper |
| 11 | Debug symbol stripping | Release `STRIP_STYLE=all`, `harden_ipa.sh` | done |
| 12 | Restricted exports | `strip -x`, private extern, `__RESTRICT` | done |
| 13 | Runtime metadata trimming | Release strip; Swift sections kept | done, conservative |
| 14 | Per-build diversification | `AuroraBuildDiversification.seed`, `AuroraBuildSalt` | done |
| 15 | Mach-O integrity | `AuroraProtection` (`AuroraTextSHA256`) | done |
| 16 | Signer verification | `AuroraProtection` certificate/Team ID pin | done when `--team-id`/`--cert` passed |
| 17 | Asset manifest | `AuroraAssetIntegrity` | done |
| 18 | Asset encryption | `seal_assets.py` + `AuroraSealedAsset` | done, opt-in `--seal-assets`, files under `Config/sealed/` |
| 19 | Anti-debugging | `aurora_protection_is_debugged` | done, passive |
| 20 | Hook/instrumentation detection | injected-image scan | done, passive |
| 21 | Jailbreak detection | `AuroraProtection`, `JailbreakDetector` | done, passive |
| 21b | Signature validity | `aurora_protection_signature_valid` | done, passive |
| 24b | Image integrity | `image-manifest.json`, `AuroraImageIntegrity` | done, packaging-generated |
| 22 | Debug entitlement removal | `harden_ipa.sh` deletes `get-task-allow` | done |
| 23 | Debug log removal | Release `check_release_security.py` | done |
| 24 | Per-copy watermark | `AuroraWatermark` | done |
| 25 | App Attest | `AuroraAttestation` | client done, server verify needed |
| 26 | Server licence per operation | `AuroraPremiumGate.authorize()` | client done, server needed |
| 27 | Signed expiring licence tokens | `AuroraLicenseToken` | done |
| 28 | Secure Enclave binding | `AuroraDeviceKey` | done |
| 29 | ThisDeviceOnly Keychain | `AuroraDeviceKey`, attestation key ID | done |
| 30 | Single-use nonces | `auroraNonce()`, server store | client done, server store needed |
| 31 | Revocation | `AuroraPremiumGate.refreshLease` | server needed |
| 32 | Device limit | lease response | server needed |
| 33 | StoreKit 2 verification | `AuroraStoreKit` | client done, server re-verify needed |
| 34 | Version floor | `enforceVersionFloor` | client done, server sets floor |
| 35 | Server-side proprietary work | `/protection/execute` | server needed |

## 1. Offline layer

Files:

- `ProtectionConfig.h` — compile-time values, all optional.
- `AuroraProtection.{h,m}` — probes and digests.
- `AuroraProtectionCenter.swift` — verdict, severity, launch hook.
- `AuroraAssetIntegrity.swift` — manifest check.
- `AuroraSealedAsset.swift` — sealed-file loader.
- `AuroraBuildDiversification.swift` — seed, opaque predicate, MBA, indirect dispatch.

Verdict mapping: `__text` mismatch and a foreign signer are **compromised**;
debugger, jailbreak, injected image, missing `__RESTRICT` and a debug
entitlement are **degraded**. A clean development build has no baseline and no
pin, so every probe fails open and the verdict stays clean.

### Packaging

```bash
# 1. Build Release as usual (CI already does this unsigned).
# 2. Sign and harden:
bash scripts/harden_ipa.sh --ipa Aurora-1.1-unsigned.ipa --out Aurora-1.1.ipa \
  --identity "Apple Distribution: Example (TEAMID1234)" \
  --team-id TEAMID1234 --min-version 1.1
# 3. Optional asset sealing (`Config/sealed/` is copied into the bundle):
bash scripts/harden_ipa.sh --app Payload/Aurora.app --seal-assets \
  --identity "..." --team-id TEAMID1234
```

`harden_ipa.sh` deletes `get-task-allow`, strips leftovers, writes the
watermark and build salt, hashes `__TEXT,__text`, signs nested code first and
verifies the result. `Codesign` runs after the hash so the section range stays
stable.

### What can still break the app

- Removing `get-task-allow` stops Xcode debugging of that copy. Keep a Debug
  build for development.
- A certificate rotation invalidates the pin. Pass the new `--cert` and rebuild;
  list several hashes to allow an overlap.
- App Attest needs the entitlement in the provisioning profile. If a signer
  strips it, `DCAppAttestService.isSupported` is false and the gate falls back
  to the device key.
- Secure Enclave keys survive reinstall only while the Keychain item does; a
  full device restore drops the binding and forces re-activation.

## 2. App Attest flow (25, 28)

1. `POST /protection/lease` with `hwid`, `nonce`, `device_key`, `build`,
   `watermark`, bearer session.
2. Server returns a challenge; client calls `generateKey` → `attestKey` and
   `POST /protection/attest` with `key_id`, `attestation`.
3. Server verifies the attestation with Apple (`appattest` for production,
   `appattestdevelop` for sandbox) and stores the counter.
4. Subsequent premium calls carry an assertion over the canonical body; the
   server rejects a non-monotonic counter.

## 3. Server contract

Required endpoints under `/api/v1/ipa/v2/protection`:

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | `/attest` | `key_id`, `attestation` | `{ok}` |
| POST | `/lease` | `hwid`, `nonce`, `device_key`, `build`, `watermark`, `attest_key` | `{token, minimum_version, expires_in}` |
| POST | `/revoke` | `hwid` or `session` | `{ok}` |
| POST | `/execute` | `op`, `input`, assertion | `{output}` |

Rules the backend must enforce:

- `nonce` is stored once with a 60 s TTL and deleted on use.
- `device_key` is bound to `hwid` at activation; a different key is refused.
- `build` must be in an allow-list of release digests.
- At most N active devices per key (`N` is a licence property).
- `minimum_version` is compared server-side as well; a stale client is refused
  premium operations.
- StoreKit JWS is re-verified with Apple before an App Store entitlement counts.
- Revocation deletes the lease; the next operation is refused.

Token claims are the `AuroraLicenseToken.Claims` shape, signed Ed25519 with the
key already published in `Config/license-public-key.json`, TTL 15 minutes.

## 4. What is not proven here

- `swiftc` and `xcodebuild` do not run in this container; compilation happens
  on macOS/CI.
- Toolchain passes for C/ObjC (1 partially, 2 partially, 4, 7, 8) need an
  obfuscator-llvm build: `scripts/build_obfuscated.sh --toolchain PATH`. No toolchain
  is downloaded; the stock Apple clang build stays Swift-only for those passes.
- App Attest acceptance, Secure Enclave behaviour and the server endpoints
  require a signed device plus the backend.
- Any Mach-O protection falls to a determined patch; the layer raises cost and
  makes tampering visible, not impossible.
