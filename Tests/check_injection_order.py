#!/usr/bin/env python3
"""Rejects an inject transaction that resolves the container before access.

Why this exists: on iOS 17/18 every container map (lsd's CSStore,
containermanagerd, the MCM metadata plists) is outside the app sandbox, so the
"which container does this game live in" question cannot be answered until the
kernel chain has escaped it. `install()` used to resolve first and prove access
second. The resolve therefore failed, and the failure was reported as
`appNotInstalled` — the user's Inject tap showed

    The selected game is not installed or its data is inaccessible.

on a device where the game was installed. iOS 26 never showed it because both
26 backends grant access without a kernel escape, so resolving first worked
there and hid the ordering bug.

The second half of the bug is the cache, and it is the half that survives a
successful Unlock: a failed store lookup is remembered for 24h in
UserDefaults (`browser.launchServicesStoreMissedAt`) and the in-memory miss for
an hour. Recording a miss before the escape landed says nothing about the
device, yet it kept resolution failing for a day after access was already live.

This gate is a source-shape check: it needs no toolchain and no device, and it
fails in a second on the Linux job instead of after a device round trip.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESOLVER = ROOT / "ThreeOneOSSix/helpers/GameContainerResolver.swift"
STORE = ROOT / "ThreeOneOSSix/helpers/ContainerStore.swift"
APP = ROOT / "ThreeOneOSSix/App.swift"
GATE = ROOT / "ThreeOneOSSix/Protection/AuroraLicenseGate.swift"

failures: list[str] = []


def read(path: Path) -> str:
    if not path.is_file():
        failures.append(f"{path.relative_to(ROOT)}: missing")
        return ""
    return path.read_text(encoding="utf-8")


def body_of(text: str, signature: str) -> str:
    """Text from `signature` to the end of its brace block."""
    start = text.find(signature)
    if start < 0:
        failures.append(f"{signature}: not found")
        return ""
    depth = 0
    index = start
    while index < len(text):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:index]
        index += 1
    failures.append(f"{signature}: unbalanced braces")
    return ""


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


resolver = read(RESOLVER)
if resolver:
    install = body_of(resolver, "static func install(")
    require(install != "", "GameContainerResolver: install() body not found")
    if install:
        escape = install.find("ensureKernelAccess()")
        resolve = install.find("resolveContainer(for:")
        require(
            escape >= 0,
            "GameContainerResolver: install() must establish kernel access "
            "(ensureKernelAccess) — 17/18 resolves nothing before the escape.",
        )
        require(
            resolve >= 0,
            "GameContainerResolver: install() must resolve through "
            "resolveContainer(for:) so 'no access' and 'not installed' stay apart.",
        )
        if escape >= 0 and resolve >= 0:
            require(
                escape < resolve,
                "GameContainerResolver: kernel access must be established "
                "BEFORE the container resolve (found the resolve first).",
            )
        require(
            "resetLaunchServicesMissState()" in install,
            "GameContainerResolver: install() must drop the stale LaunchServices "
            "miss after the escape, or a pre-escape attempt keeps 17/18 failing "
            "for 24h.",
        )
        require(
            "let container = try container(for: game)" not in install,
            "GameContainerResolver: install() still resolves directly instead of "
            "through resolveContainer(for:) — the 17/18 error would be reported "
            "as 'not installed' again.",
        )
        require(
            "throw ResolveError.accessDenied" in install,
            "GameContainerResolver: a refused kernel chain must surface as "
            "accessDenied, not as a missing game.",
        )
    require(
        "private static func ensureKernelAccess(" in resolver,
        "GameContainerResolver: ensureKernelAccess() is missing — the resolver "
        "has to run the chain itself instead of trusting launch-time auto-run.",
    )

store = read(STORE)
if store:
    require(
        "static func resetLaunchServicesMissState()" in store,
        "ContainerStore: resetLaunchServicesMissState() is missing.",
    )
    require(
        "private static var launchServicesMissIsMeaningful" in store,
        "ContainerStore: launchServicesMissIsMeaningful is missing — a miss "
        "recorded before the escape would be treated as evidence again.",
    )
    snapshot = body_of(store, "static func launchServicesSnapshot()")
    require(
        "launchServicesMissIsMeaningful" in snapshot,
        "ContainerStore: launchServicesSnapshot() must gate the miss backoff on "
        "launchServicesMissIsMeaningful.",
    )
    candidates = body_of(store, "private static func launchServicesStoreCandidates()")
    require(
        "launchServicesMissIsMeaningful" in candidates,
        "ContainerStore: launchServicesStoreCandidates() must not honour a miss "
        "recorded without container access.",
    )
    require(
        "} else if launchServicesMissIsMeaningful {" in store,
        "ContainerStore: the persisted store miss must only be written when it "
        "is meaningful (else + meaningful guard).",
    )
    scan = body_of(store, "static func resolveAppContainerPathByMetadataScan(")
    require(
        "guard KernelExploit.hasSandboxAccess()" in scan,
        "ContainerStore: the metadata scan must ask the active backend for "
        "access instead of relying on requiresSandboxEscape",
    )
    require(
        "KernelExploit.requiresSandboxEscape, !KernelExploit.hasSandboxAccess()" not in store,
        "ContainerStore: the old requiresSandboxEscape guard is back — it is "
        "false on the kernel backend, so the scan runs without access.",
    )

app = read(APP)
if app:
    auto = body_of(app, "private func autoRunKernelExploitIfNeeded()")
    require(
        "AuroraAccess.allows" in auto,
        "App.swift: the launch auto-run must defer when no licence seal is live, "
        "otherwise it spends the single attempt on a refusal and settles the UI "
        "on 'failed' before login.",
    )
    require(
        "auroraSealLive" in app,
        "App.swift: nothing re-runs the deferred chain after the seal appears.",
    )

gate = read(GATE)
if gate:
    require(
        "static let auroraSealLive" in gate,
        "AuroraLicenseGate.swift: auroraSealLive notification is not defined.",
    )
    require(
        "NotificationCenter.default.post(name: .auroraSealLive" in gate,
        "AuroraLicenseGate.swift: stamp() must post auroraSealLive so the "
        "deferred auto-run happens right after login.",
    )

if failures:
    print("INJECTION_ORDER_FAIL")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)

print("INJECTION_ORDER_PASS")
print("  access before resolve (17/18), stale LaunchServices miss dropped")
