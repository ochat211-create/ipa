#!/usr/bin/env python3
"""
check_toolchain_portability.py — keeps build helpers host-neutral.

The CI runs the same test scripts on two very different hosts: ubuntu-latest
(GNU toolchain) and a macOS runner (Apple clang + ld64). Three separate red
builds came from helpers that only worked on one of them:

  * v6 — `command -v swiftc` passed on Linux, then `import Darwin` failed.
  * v11 — `-Wl,--gc-sections` is a GNU ld flag; ld64 rejects it outright, so the
    seal suite compiled on Linux and died on macOS in the same commit.

Both were invisible locally because the Linux host was the only place they ran.
This gate is name-based on purpose: it needs no Apple toolchain, so it runs on
the Linux job and fails in seconds instead of waiting for a macOS runner.

Run: python3 Tests/check_toolchain_portability.py
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Paths whose contents are executed on both hosts.
SCAN_ROOTS = ["Tests", "scripts", ".github"]
SCAN_SUFFIXES = (".py", ".sh", ".yml", ".yaml")

# GNU ld options that ld64 does not implement. Passing any of these to a macOS
# link is a hard error ("ld: unknown options: ..."), not a warning.
GNU_ONLY_LINK_FLAGS = [
    "--gc-sections",
    "--no-undefined",
    "--as-needed",
    "--start-group",
    "--end-group",
    "--whole-archive",
    "--no-whole-archive",
    "--export-dynamic",
    "--build-id",
    "--sort-section",
    "--print-gc-sections",
]

# Section splitting only pays off with --gc-sections. On Mach-O the linker works
# on atoms instead, so the pair is either pointless or, on ld64, misleading.
SECTION_FLAGS = ["-ffunction-sections", "-fdata-sections"]

# Detection of a compiler by name only — the v6 bug. The shared probe in
# Tests/lib/swift_toolchain.sh is the supported way to ask.
SWIFTC_PRESENCE = re.compile(r"command\s+-v\s+swiftc")
SWIFTC_WHICH = re.compile(r"\bwhich\s+swiftc\b")

# The one place allowed to look for swiftc by name: the shared probe that every
# suite sources. It checks `uname -s` first and then compiles a real program, so
# the name check is only the cheap pre-filter, never the answer.
PROBE = os.path.join("Tests", "lib", "swift_toolchain.sh")


def iter_sources():
    for base in SCAN_ROOTS:
        directory = os.path.join(ROOT, base)
        if not os.path.isdir(directory):
            continue
        for dirpath, dirnames, filenames in os.walk(directory):
            dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
            for name in filenames:
                if name.endswith(SCAN_SUFFIXES):
                    path = os.path.join(dirpath, name)
                    rel = os.path.relpath(path, ROOT)
                    if rel == os.path.relpath(os.path.abspath(__file__), ROOT):
                        continue  # this file names the flags it forbids
                    yield path, rel


def main():
    violations = []

    for path, rel in iter_sources():
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.readlines()
        except OSError as error:
            violations.append(f"{rel}: unreadable ({error})")
            continue

        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue  # comments may quote a flag while explaining it

            for flag in GNU_ONLY_LINK_FLAGS:
                if flag in line:
                    violations.append(
                        f"{rel}:{number}: '{flag}' is a GNU ld option, ld64 rejects it"
                    )
            for flag in SECTION_FLAGS:
                if flag in line:
                    violations.append(
                        f"{rel}:{number}: '{flag}' pairs with --gc-sections; "
                        f"Mach-O links do not use it"
                    )
            if rel != PROBE and (SWIFTC_PRESENCE.search(line) or SWIFTC_WHICH.search(line)):
                violations.append(
                    f"{rel}:{number}: detecting swiftc by name passes on Linux; "
                    f"source Tests/lib/swift_toolchain.sh instead"
                )

    if violations:
        print(f"FAIL: {len(violations)} host-specific helper(s)")
        for violation in violations:
            print(f"  {violation}")
        return 1

    scanned = sum(1 for _ in iter_sources())
    print(f"PASS: {scanned} build helpers are host-neutral")
    return 0


if __name__ == "__main__":
    sys.exit(main())
