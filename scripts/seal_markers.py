#!/usr/bin/env python3
"""Read and rewrite the encrypted marker table in the guard core.

The probes live in C and look for strings that must not appear in `strings`
output, so the table in ZGUtil.c is stored XOR-encrypted with a rolling key. This
script is the only supported way to change it: hand-editing the byte array and
the ZGStringID enum out of step returns empty strings from zg_str(), and every
probe then silently reports "marker absent".

    python3 scripts/seal_markers.py --verify
    python3 scripts/seal_markers.py --set "frida,gadget,my-marker"

Run it from the repository root, or anywhere — paths are relative to this file.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "ThreeOneOSSix/Protection/Guard/ZGUtil.c"
HEADER = ROOT / "ThreeOneOSSix/Protection/Guard/ZGInternal.h"

ARRAY_RE = re.compile(
    r"static const uint8_t kSealedMarkers\[\] = \{(?P<body>.*?)\};", re.DOTALL
)
HEX_RE = re.compile(r"0x([0-9a-fA-F]{2})")
ENUM_RE = re.compile(r"typedef enum \{(?P<body>.*?)\} ZGStringID;", re.DOTALL)


def key(index: int) -> int:
    return (0x5A + index * 7) & 0xFF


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
        raise SystemExit(f"marker array not found in {SOURCE}")
    payload = bytes(int(value, 16) for value in HEX_RE.findall(match.group("body")))
    return match, payload


def enum_names(text: str) -> list[str]:
    match = ENUM_RE.search(text)
    if not match:
        raise SystemExit(f"ZGStringID not found in {HEADER}")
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
    text = SOURCE.read_text()
    _, payload = read_payload(text)
    words = decode(payload)
    names = enum_names(HEADER.read_text())

    print(f"payload: {len(payload)} bytes, {len(words)} markers")
    for index, word in enumerate(words):
        expected = names[index] if index < len(names) else "(missing in enum)"
        print(f"  {index:2d}  {word:<26} -> {expected}")

    failures = []
    if len(words) != len(names) - 1:  # ZGStrCount is the sentinel, not a marker
        failures.append(f"marker count {len(words)} != enum entries {len(names) - 1}")
    if any(not word.strip() for word in words):
        failures.append("empty marker in table")
    plain = bytes(byte ^ key(index) for index, byte in enumerate(payload))
    if not plain.endswith(b"\x00"):
        failures.append("payload does not end with a NUL marker terminator")

    if failures:
        for failure in failures:
            print("FAIL:", failure)
        return 1
    print("PASS: marker table matches ZGStringID")
    return 0


def replace(words: list[str]) -> int:
    if not words:
        raise SystemExit("refusing to write an empty marker table")
    if any(not word or "," == word for word in words):
        raise SystemExit("markers must be non-empty and comma-free")

    payload = encode(words)
    text = SOURCE.read_text()
    match, _ = read_payload(text)
    replacement = "static const uint8_t kSealedMarkers[] = {\n" \
                  f"{format_array(payload)}\n" + "};"
    text = text[:match.start()] + replacement + text[match.end():]
    SOURCE.write_text(text)

    print(f"wrote {len(words)} markers, {len(payload)} bytes into {SOURCE.name}")
    print("Rebuild the enum in ZGInternal.h so the order matches:\n")
    print("typedef enum {")
    for index, word in enumerate(words):
        suffix = "," if index < len(words) - 1 else ","
        print(f"    ZGStr{word.title().replace('-', '').replace('_', '')} = {index}{suffix}")
    print("    ZGStrCount\n} ZGStringID;")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", action="store_true", help="decode and check the table")
    group.add_argument("--set", metavar="LIST", help="comma-separated marker list")
    arguments = parser.parse_args()

    if arguments.verify:
        return verify()
    return replace([item.strip() for item in arguments.set.split(",") if item.strip()])


if __name__ == "__main__":
    sys.exit(main())
