#!/usr/bin/env python3
"""Read and rewrite the sealed runtime string table in ZGGate.c.

The licence endpoints must not appear in `strings` output, so they are stored
XOR-sealed and decoded on first use. This script is the only supported way to
change them: hand-editing the byte array and the ZGSealedID order out of step
returns empty strings from zg_sealed(), and the app then has no endpoint at all.

    python3 scripts/seal_runtime_strings.py --verify
    python3 scripts/seal_runtime_strings.py --set "https://a/v2/license,https://a/status"

Order matters and must match ZGSealedID in ZGGuard.h:
    0 = ZGSealedLicenseURL, 1 = ZGSealedStatusURL
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "ThreeOneOSSix/Protection/Guard/ZGGate.c"
HEADER = ROOT / "ThreeOneOSSix/Protection/Guard/ZGGuard.h"

ARRAY_RE = re.compile(r"static const uint8_t kSealedRuntime\[\] = \{(?P<body>.*?)\};", re.DOTALL)
HEX_RE = re.compile(r"0x([0-9a-fA-F]{2})")
ENUM_RE = re.compile(r"typedef enum \{(?P<body>.*?)\} ZGSealedID;", re.DOTALL)


def key(index: int) -> int:
    return (0x27 + index * 11) & 0xFF


def decode(payload: bytes) -> list[str]:
    plain = bytes(byte ^ key(index) for index, byte in enumerate(payload))
    if not plain.endswith(b"\x00"):
        plain += b"\x00"
    return [word.decode("utf-8", "replace") for word in plain.split(b"\x00") if word]


def encode(words: list[str]) -> bytes:
    plain = b"\x00".join(word.encode() for word in words) + b"\x00"
    return bytes(byte ^ key(index) for index, byte in enumerate(plain))


def read_payload(text: str) -> tuple[re.Match, bytes]:
    match = ARRAY_RE.search(text)
    if not match:
        raise SystemExit(f"sealed runtime array not found in {SOURCE}")
    payload = bytes(int(value, 16) for value in HEX_RE.findall(match.group("body")))
    return match, payload


def enum_names() -> list[str]:
    match = ENUM_RE.search(HEADER.read_text())
    if not match:
        raise SystemExit(f"ZGSealedID not found in {HEADER}")
    names = []
    for line in match.group("body").splitlines():
        line = line.split("//")[0].strip().rstrip(",").strip()
        if not line:
            continue
        names.append(line.split("=")[0].strip())
    return names


def format_array(payload: bytes) -> str:
    lines = []
    for index in range(0, len(payload), 12):
        chunk = payload[index:index + 12]
        lines.append("    " + ", ".join(f"0x{byte:02x}" for byte in chunk) + ",")
    return "\n".join(lines)


def verify() -> int:
    _, payload = read_payload(SOURCE.read_text())
    words = decode(payload)
    names = enum_names()

    print(f"payload: {len(payload)} bytes, {len(words)} strings")
    for index, word in enumerate(words):
        hidden = word.split("://", 1)[-1].split("/")[0]
        print(f"  {index}  {hidden}  ->  {names[index] if index < len(names) else '(missing)'}")

    failures = []
    if len(words) != len(names) - 1:
        failures.append(f"string count {len(words)} != enum entries {len(names) - 1}")
    if any(not word.strip() for word in words):
        failures.append("empty string in table")
    for word in words:
        if not word.startswith("https://"):
            failures.append(f"non-https endpoint: {word}")

    if failures:
        for failure in failures:
            print("FAIL:", failure)
        return 1
    print("PASS: sealed runtime table matches ZGSealedID")
    return 0


def replace(words: list[str]) -> int:
    if not words:
        raise SystemExit("refusing to write an empty table")
    if any(not word or "," == word for word in words):
        raise SystemExit("strings must be non-empty and comma-free")

    payload = encode(words)
    text = SOURCE.read_text()
    match, _ = read_payload(text)
    replacement = "static const uint8_t kSealedRuntime[] = {\n" + f"{format_array(payload)}\n" + "};"
    text = text[:match.start()] + replacement + text[match.end():]
    SOURCE.write_text(text)
    print(f"wrote {len(words)} strings, {len(payload)} bytes into {SOURCE.name}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", action="store_true")
    group.add_argument("--set", metavar="LIST", help="comma-separated list, in ZGSealedID order")
    arguments = parser.parse_args()
    if arguments.verify:
        return verify()
    return replace([item.strip() for item in arguments.set.split(",") if item.strip()])


if __name__ == "__main__":
    sys.exit(main())
