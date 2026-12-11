# Binary protection map

The 25 items applied to the Mach-O that leaves CI, and where the remaining ones
have to run. Two paths exist:

- **Live** — compiled into the Release binary and active on every launch.
- **Toolchain** — needs `scripts/build_obfuscated.sh` with an OLLVM fork; no
  stock Apple clang.
- **Packaging** — `scripts/harden_ipa.sh` after the build, before signing.

Nothing here claims a patched binary is impossible. The goal is cost and
visibility: raising both, and leaving a trace when the binary changes.

| # | Protection | Path | Implementation |
|---|---|---|---|
| 1 | Selective code virtualization | Live (Swift) / toolchain (C) | `AuroraVerdictVM` bytecode interpreter for the verdict policy; OLLVM has no true VM, `-fla` gives the dispatch shape for C/ObjC |
| 2 | Control-flow flattening | Live (Swift) / toolchain (C) | `AuroraPremiumGate.authorize` state machine; `-fla` |
| 3 | Opaque predicates | Live | `AuroraBuildDiversification.opaqueTrue()` |
| 4 | Bogus control flow | Toolchain | `-bcf` |
| 5 | Instruction substitution | Toolchain | `-sub` |
| 6 | MBA | Live | `mbaAdd` on every VM program-counter step |
| 7 | Indirect call obfuscation | Live | `AuroraBuildDiversification.indirect` dispatch table |
| 8 | Function splitting | Toolchain | `-split` |
| 9 | Function merging | Toolchain | `-merge` |
| 10 | String literal encryption | Live (sensitive) | `AuroraSealedAsset` for files; `AuroraObfuscatedConstants` for compiled secrets. General literals stay plaintext so Foundation/ObjC can read them |
| 11 | Numeric constant encoding | Live | MBA and build-seeded constants |
| 12 | Data layout obfuscation | Toolchain | `scripts/link_order.py` shuffles native symbol order per build |
| 13 | Per-build code layout randomisation | Toolchain | same order file, fresh random seed each packaging run |
| 14 | Internal renaming | Toolchain | SwiftShield for Swift; `strip -x` hides local names regardless |
| 15 | Local symbol stripping | Packaging | `strip -x`, Release `STRIP_STYLE=all` |
| 16 | Export allowlisting | Packaging | private extern + `strip -x`; dylib export lists when a dylib is added |
| 17 | Unused ObjC metadata removal | Toolchain | needs `objc_metadata_hider`; not bundled, safe default keeps all |
| 18 | Swift reflection trimming | Toolchain (opt-in) | `-Xfrontend -disable-reflection-metadata`; test `Mirror` first |
| 19 | Private dSYM separation | Packaging | `DEBUG_INFORMATION_FORMAT=dwarf-with-dsym`, no dSYM in IPA |
| 20 | Diagnostic string removal | Packaging | `check_release_security.py` rejects engine diagnostics in Release |
| 21 | Code signature verification | Live | `aurora_protection_signature_valid` (`SecCodeCheckValidity`) |
| 22 | Re-sign detection | Live | Team ID and certificate SHA-256 pin |
| 23 | Code-section integrity | Live | `__TEXT,__text` SHA-256 baseline |
| 24 | Dylib/framework integrity | Live | `image-manifest.json` vs loaded bundle images |
| 25 | Per-build watermark | Packaging | `AuroraWatermark` written per copy |

## Frida, proxy, MITM

| Signal | Implementation |
|---|---|
| Frida image / gadget | names in the loaded image list |
| frida-server | loopback connect on 27042 and 27043 |
| Frida environment | `FRIDA`, `FRIDA_SERVER`, `DYLD_INSERT_LIBRARIES` containing frida |
| System proxy | `CFNetworkCopySystemProxySettings` plus proxy env vars |
| MITM | TLS leaf-key pin; TOFU per host in ThisDeviceOnly Keychain |

| Frida thread names | `task_threads` + `THREAD_EXTENDED_INFO`: `gum-js-loop`, `gmain`, `gdbus`, `pool-spawner` |
| Inline hooks | 16-byte prologue snapshot of every guard function, re-compared on each probe |
| Frida symbols | `dlsym(RTLD_DEFAULT, "frida_agent_main")` |
| DYLD injection | `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH` |

### Guard core

Everything above that can be reached from Swift is also implemented in C under
`ThreeOneOSSix/Protection/Guard/`, because a Swift method can be swizzled and an
Objective-C class replaced, while a static C function addressed through a
function pointer cannot be stubbed without patching its code. The Swift layer
stays as the readable copy and for the evidence report it already produced.

| File | Job |
|---|---|
| `ZGGuard.c` | install, probe, prologue snapshot, watchdog thread |
| `ZGProbe.c` | the probes themselves, one function each |
| `ZGEvidence.c` | the `.vlizer` writer, five locations, HMAC seal |
| `ZGUtil.c` | SHA-256, HMAC, the encrypted marker table, time and JSON helpers |

Rules the core follows:

- **No probe exits the process.** Every check returns a bit. A wrong answer costs
  a score, never a launch.
- **Two bits to escalate.** One instrumentation bit is a developer's machine;
  two at once set `AuroraThreatHostile`, which is the only route to
  `compromised` that does not mean the binary was altered. `compromised` refuses
  premium work, it does not crash.
- **The watchdog is a pthread, not a dispatch timer.** A frida script that parks
  the main run loop must not also stop the probe. Interval is seed-derived, 6–14s.
- **Release denies attach.** `ptrace(PT_DENY_ATTACH)` in Release only; the Debug
  configuration defines `ZG_GUARD_ALLOW_DEBUGGER` so Xcode and Instruments keep
  working.
- **Never points at a legitimate build.** The guard never touches signature,
  team ID or certificate pins; a re-signed sideload is expected and stays
  `clean` unless something is actually instrumenting it.

### Threat bits added by the core

| Bit | Value | Meaning |
|---|---|---|
| `AuroraThreatFrida` | `1 << 9` | any Frida signal: image, thread, port, env, symbol |
| `AuroraThreatHook` | `1 << 10` | a guarded function's prologue no longer matches its snapshot |
| `AuroraThreatProxy` | `1 << 11` | system proxy configured, scoped or global |
| `AuroraThreatEnvInjection` | `1 << 12` | a `DYLD_*` injection variable is set |
| `AuroraThreatHostile` | `1 << 13` | two or more instrumentation bits at once |

Bits 9–13 are above the byte that `AuroraVerdictVM` pushes as its hard mask, so
the VM program is untouched and the escalation lives in `classify`.

### Evidence file

One probe run that trips anything writes the same document to five container
locations, so clearing the visible folder in Files.app does not clear the trail:

```
Documents/                         <- shows up immediately in Files.app
Documents/VLIZER/                  <- main trail
Library/Caches/VLIZER/
Library/Application Support/VLIZER/
tmp/VLIZER/
```

Name: `ZG-<UTC>-<watermark>-<sequence>.vlizer`. Forty newest per directory.

Body (counts, not names — the attacker can read this file, and a document that
names the probe that fired is a map to the patch):

```json
{"schema":"vlizer/4","at":"2026-12-11T07:12:01Z","reason":"probe",
 "signals":"0x0000002a","bits":3,"hostile":true,
 "c0":0,"c1":1,"c2":0,"c3":2,"c4":0,"watermark":"...",
 "seed":"...","app":"...","os":"ios 17.2","model":"iPhone15,2","pid":1234,
 "seal":"<hmac>"}
```

`seal` is HMAC-SHA256 over the body with key `<watermark>|<buildSalt>|<seed>`, so
a hand-edited copy, or two builds mixed together, is detectable. Both values are
printed by `scripts/harden_ipa.sh` at packaging time — keep that output with the
release, it is the only way to verify a seal later.

Rate limit: one write per 1.2 s, so a watchdog tick cannot fill the container.
`zg_guard_note_evidence()` forces a write; call it from a crash handler if one is
ever added.

Any signal writes `.vlizer` evidence. A detected Frida or proxy moves the verdict
to `degraded`; the app keeps running. Two independent signals move it to
`compromised` and premium work is refused.

## Build chain

```bash
# Native pass (C/ObjC) with layout randomisation and reflection trimming:
OLLVM_TOOLCHAIN=/path/OLLVM.xctoolchain bash scripts/build_obfuscated.sh -- \
  -project ThreeOneOSSix.xcodeproj -scheme Aurora -configuration Release \
  -sdk iphoneos CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build

# Packaging pass:
bash scripts/harden_ipa.sh --app Payload/Aurora.app \
  --identity "Apple Distribution: ..." --team-id TEAMID
```

`harden_ipa.sh` strips, writes the watermark and salt, hashes `__TEXT,__text`,
writes `image-manifest.json`, removes `get-task-allow`, signs nested code first
and verifies.

### Resealing the marker table

The strings the probes look for are stored XOR-encrypted in `ZGUtil.c` so
`strings` and a decompiler's literal pane show nothing greppable. To add or
remove a marker:

```bash
python3 scripts/seal_markers.py --verify          # decode and list what is there
python3 scripts/seal_markers.py --set "frida,gadget,my-marker"
```

`--set` rewrites the byte array in place. The order must match the `ZGStringID`
enum in `ZGInternal.h`; the script prints the enum lines to paste.

## Honest limits

- Swift never goes through OLLVM. Items 1–9 on Swift are the interpreter,
  state machine and MBA helpers above — selective, not whole-binary.
- `-disable-reflection-metadata` is opt-in because `Utils.swift` uses `Mirror`;
  re-enable it if the device identifier breaks.
- ObjC metadata removal is not automated here. Removing `__objc_methname` breaks
  `NSClassFromString` selectors; default keeps it.
- Order-file randomisation changes layout, not control flow.
- Signature and image checks are observation-only; a determined patch can also
  patch the check.
- The prologue snapshot catches a hook installed **after** install returns. A
  Frida gate that hooks during `dyld` before `start()` runs is caught by the
  thread, port and image probes instead, not by the snapshot.
- Frida can patch the guard's own compare, or hide its threads. Each of those is
  a patch per release because the offsets and the seed change; it is not
  impossible, it is work. Nothing client-side is impossible — see
  `docs/THREAT-MODEL.md`.
- Thread-name probes are cheap and reliable but not free of false negatives: a
  Frida script can rename its threads. That is why it is one of seven legs and
  why escalation needs two.
- `ptrace(PT_DENY_ATTACH)` is a real defence, not a deterrent: it stops `attach`
  entirely. Debug builds are exempted via `ZG_GUARD_ALLOW_DEBUGGER` because
  otherwise the first thing a developer loses is their debugger.
- `cryptid` is deliberately not checked. Every build from CI is unsigned and
  unencrypted, so `cryptid == 0` is true of a legitimate sideload build and of a
  dumped binary alike; a check that cannot tell them apart would flag your own
  releases. The `__text` hash and the signer pin cover the same ground without
  that ambiguity.
- The evidence writer uses `HOME` and `TMPDIR`. Both are set inside an iOS app
  container; if Apple ever changes that, the writer silently writes nothing and
  the probes still work.

# Authoritative gate (1.2)

While the premium decision lived in Swift, `allowsPremiumWork` was one method
reachable through Swift metadata: stub it to `true` and every probe in the guard
keeps running for nothing. The decision now lives in `ZGGate.c`.

- `zg_gate_open(op)` runs the cheap probes, folds the hard bits and the prologue
  snapshot into a verdict, and returns a 64-bit token:
  `HMAC-SHA256(per-process random key, op ‖ 45 s window ‖ build seed)`.
- `zg_gate_check(op, token)` recomputes and compares in constant time over the
  current and the previous window. A caller that returns `true` without a token
  verifies nothing, and a token minted for one operation fails for another.
- Signals latch for the process lifetime. `zg_guard_probe` used to overwrite the
  mask, so a Frida hit seen by one watchdog tick disappeared at the next cheap
  foreground probe.
- `ZGSignalDebugger` is not in the deny set: the exception-port probe cannot tell
  Xcode apart from an attach, and locking out legitimate builds is the worse bug.
  A debugger that patches code trips the prologue snapshot, which is in the set.

# Code digest and memory checks (1.2)

- `__TEXT,__text` is hashed in C and compared against a 64-character slot in
  `kTextHashSlot`. `scripts/zg_embed_text_hash.py` fills it after `strip` and
  before signing. Signing rewrites the Mach-O header but never section contents,
  so the baseline survives codesign, `install_name_tool` and a re-sign with
  somebody else's certificate. An unpatched slot reports "unknown" and stays
  silent rather than failing a local build.
- `mach_vm_region` walks every mapping looking for executable+writable pages
  above 64 KB; `__TEXT` itself must never be writable. A dumped or hooked process
  usually has one, a hardened one does not. The size floor keeps JIT pages out.
- Each guard function is resolved with `dladdr` and its image base compared to
  the main executable. A guard function that resolves into a library has been
  replaced.

# Endpoints and pinning (1.2)

- Licence and status endpoints are XOR-sealed in `ZGGate.c` and decoded at first
  use, so `strings` on the image does not name the licence host. The table is
  owned by `scripts/seal_runtime_strings.py`; `scripts/check_sealed_endpoints.py`
  fails the build if a plaintext copy survives.
- `scripts/pin_certificates.py --host HOST --plist Info.plist` writes
  `AuroraPinHost` and `AuroraPinSHA256` for every certificate in the live chain.
  `AuroraNetworkGuard` accepts a connection when any presented certificate
  matches any pin and cancels it when none do. Pinning the whole chain means a
  leaf rotation inside the same CA keeps working. Without pins, the previous
  trust-on-first-use behaviour stays.

# Evidence visibility (1.7)

`.vlizer` files are written to all five locations, `Documents` and
`Documents/VLIZER` included. `UIFileSharingEnabled` is on for the file browser,
so the trail is browsable in Files.app — that is the requirement here: the
evidence has to be collectable from the device itself, without a host tool, and
clearing one folder does not clear the other four. What stays hidden is *what
fired*: the body carries `c0`–`c4` counters instead of probe names, so a copy
lifted from the device says a burst happened, not which probe to patch.

# Session seal — every paid path asks C (1.8)

Until 1.8 the guard was authoritative about the *binary* and advisory about the
*licence*: `AuroraPremiumGate`, `AuroraLicenseGate`, Ed25519 and the VM program
were all present, but the app itself decided "licensed?" with
`session.isAuthenticated`. One `@Published` property, one line to patch, and the
paid surface opened for an attacker who had changed nothing else.

The seal closes that by making the server's answer something C has to hold:

```
AuroraSessionStore.login / authorize ──► zg_access_stamp(token, hwid, build, expiry)
                                              │
                                              ▼
                                    HMAC-SHA256(process key,
                                      token ⧺ hwid ⧺ build ⧺ expiry ⧺ epoch ⧺ seed)
                                              │
VPN connect ─┐                                ▼
Injection ───┼──► zg_access_allow(op) ◄── seal live? unexpired? fresh for op?
Tools ───────┘                                │
                                              ▼
                              token = HMAC(process key, op ⧺ window ⧺ epoch ⧺ seal)
```

Properties that matter:

- **No stamp, no token.** A patched Swift caller that returns `true` does not
  produce a stamp, and the token cannot be computed outside the process because
  the key is `arc4random_buf` per launch.
- **Bound.** The token covers the operation, the 45-second window and the seal
  epoch. Re-stamping (every heartbeat, ≤30s) rotates the epoch, so a token
  captured earlier stops verifying. Cross-operation reuse fails.
- **Expiry is decided in C.** `zg_access_stamp` refuses an already-expired
  session, so a seal can never outlive the grant, and `zg_access_state` reports
  `stale` once the expiry passes.
- **Two freshness classes.** Paid operations require a seal refreshed inside
  300s, because both call sites run straight after `authorize()`. Tools accept a
  live seal for an hour, because they are opened from the UI at arbitrary times
  and a user must not be refused between 30s heartbeats.
- **The guard verdict still comes first.** `zg_access_open` runs
  `zg_gate_current()` before looking at the seal: an instrumented or modified
  process mints nothing, whatever the session says.

Where it is enforced:

| Call site | Operation | On refusal |
| --- | --- | --- |
| `AuroraVPNManager.performConnect` | `VPN` | tunnel never starts, card shows the session message |
| `AuroraInjectionGate` | `premium` | patch never runs, existing error row |
| `KernelExploit.runReportingVerdict` | `tools` | returns nil, log line, no crash |
| `MobileGestaltService` apply/restore | `tools` | throws `LICENSE_REQUIRED`, existing error row |
| `FileReplacementService.replace` | `tools` | throws, existing error row |
| `ContentView` root | state | sign-in screen, not a dump |

Refusal is a state, not an error dialog and not a crash: the app opens, the
sign-out button works, and re-entering a key re-seals the session.

Honest limit: this is still client-side. Someone who patches `ZGAccess.c`
itself, or dumps the per-process key out of memory and mints their own token,
gets through — the same walls that stop that (Frida detection, prologue
snapshot, text digest) run in front of the seal rather than after it. What this
removes is the one-property bypass, which is the one that actually gets used.
