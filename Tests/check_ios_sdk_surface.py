#!/usr/bin/env python3
"""Rejects headers and Mach VM calls that exist on macOS but not in the iOS SDK.

Why this exists: the guard layer is written on Linux, where a hand-made stub SDK
decides whether it compiles. A stub that declares `mach_vm_region` is a stub that
lies, and the lie only surfaces on the macOS runner minutes into a build:

    ZGTamper.c:299: error: call to undeclared function 'mach_vm_region'
    mach_vm.h:1:2: error: mach_vm.h unsupported.

Both are the same root cause. The iOS SDK ships <mach/mach_vm.h> as a stub whose
entire body is `#error mach_vm.h unsupported.`, and the mach_vm_* family is not
declared anywhere public. <mach/vm_map.h> is the iOS-safe equivalent
(vm_region_64 / vm_region_recurse_64), and it is present in every SDK.

This gate is a name check, not a compile: it has no toolchain dependency, it
cannot drift the way a stub can, and it fails in a second on the Linux job
instead of five minutes into the macOS job.

Code that is genuinely portable still passes: an include wrapped in
`#if __has_include(<header>)`, and any use inside a conditional on the macro that
guard defines, is compiled out on iOS and is not a violation.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Directory scoped on purpose: this is the layer maintained here. Third-party
# code vendored into the app (kexploit) declares its own Mach prototypes by hand
# and is not ours to police in this gate.
SCAN_DIRS = [ROOT / "ThreeOneOSSix" / "Protection"]

SOURCE_SUFFIXES = {".c", ".h", ".m", ".mm", ".cpp", ".swift"}

# Headers that do not exist in the iPhoneOS SDK, or exist only as an #error.
# mach/vm_map.h is deliberately absent: it is the replacement.
FORBIDDEN_HEADERS = {
    "mach/mach_vm.h": "iOS ships it as `#error mach_vm.h unsupported`; use <mach/vm_map.h>",
    "sys/proc.h": "macOS only; kinfo_proc/P_TRACED are not available on iOS",
    "sys/ptrace.h": "macOS only; declare ptrace() yourself, PT_DENY_ATTACH is still in the kernel",
    "sys/kdebug.h": "macOS only",
    "libproc.h": "macOS only",
    "sys/codesign.h": "macOS only; csops() needs a hand-declared prototype",
}

# The mach_vm_* family: no public iOS declarations. Each has a vm_* twin in
# <mach/vm_map.h> that the kernel does expose to applications.
FORBIDDEN_SYMBOLS = {
    "mach_vm_region": "use vm_region_64 (mach/vm_map.h)",
    "mach_vm_region_recurse": "use vm_region_recurse_64 (mach/vm_map.h)",
    "mach_vm_allocate": "use vm_allocate (mach/vm_map.h)",
    "mach_vm_deallocate": "use vm_deallocate (mach/vm_map.h)",
    "mach_vm_protect": "use vm_protect (mach/vm_map.h)",
    "mach_vm_map": "not public on iOS",
    "mach_vm_read": "not public on iOS",
    "mach_vm_write": "not public on iOS",
    "mach_vm_remap": "not public on iOS",
    "P_TRACED": "needs sys/proc.h; use task_get_exception_ports(EXC_MASK_BREAKPOINT)",
    "struct kinfo_proc": "needs sys/proc.h; not available on iOS",
}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
# A guard that makes a macOS-only header optional. The macro it defines is the
# name the guarded fallback branches on, so we follow that too.
PORTABILITY_GUARD_RE = re.compile(r"__has_include\s*\(\s*[<\"]([^>\"]+)[>\"]\s*\)")
HAS_MACRO_RE = re.compile(r"\b(AURORA_HAS_[A-Z0-9_]+|ZG_HAS_[A-Z0-9_]+)\b")
CONDITIONAL_START_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef)\b(.*)$")
CONDITIONAL_END_RE = re.compile(r"^\s*#\s*endif\b")


def strip_comments(text: str) -> str:
    """Blanks out comments so documentation that names a forbidden API passes."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def iter_sources():
    for directory in SCAN_DIRS:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if path.suffix.lower() in SOURCE_SUFFIXES and path.is_file():
                yield path


def main() -> int:
    failures: list[str] = []
    scanned = 0

    for path in iter_sources():
        scanned += 1
        body = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
        relative = path.relative_to(ROOT)

        # Stack of "this branch is a portability fallback" flags, one per open
        # conditional. Anything inside such a branch is absent on iOS.
        guard_stack: list[bool] = []

        for number, line in enumerate(body.splitlines(), start=1):
            start = CONDITIONAL_START_RE.match(line)
            if start:
                condition = start.group(2)
                portability = bool(PORTABILITY_GUARD_RE.search(condition)) or bool(
                    HAS_MACRO_RE.search(condition)
                )
                guard_stack.append(portability)
                continue
            if CONDITIONAL_END_RE.match(line):
                if guard_stack:
                    guard_stack.pop()
                continue
            if re.match(r"^\s*#\s*(else|elif)\b", line):
                if guard_stack and HAS_MACRO_RE.search(line):
                    guard_stack[-1] = True
                continue

            if any(guard_stack):
                continue

            include = INCLUDE_RE.match(line)
            if include:
                header = include.group(1).strip()
                if header in FORBIDDEN_HEADERS:
                    failures.append(
                        f"{relative}:{number}: #include <{header}> — {FORBIDDEN_HEADERS[header]}"
                    )
                continue

            for symbol, hint in FORBIDDEN_SYMBOLS.items():
                if not re.search(rf"\b{re.escape(symbol)}\b", line):
                    continue
                failures.append(f"{relative}:{number}: {symbol} is macOS-only — {hint}")
                break

    if not scanned:
        print("FAIL: no guard sources found; the scanner path is wrong", file=sys.stderr)
        return 1

    if failures:
        print("FAIL: iOS SDK surface violations", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1

    print(f"PASS: {scanned} files use only iOS SDK headers and Mach VM APIs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
