#!/usr/bin/env python3
"""Bake the `__TEXT,__text` digest into the guard's baseline slot.

The C guard hashes its own code section at runtime and compares the result
against a 64 character slot reserve in ZGTamper.c:

    static char kTextHashSlot[72] __attribute__((used)) =
        "ZGTX" + 64 hex digits

This script fills that slot after the binary is built. Ordering matters:

    build -> strip -> [this script] -> sign

Signing rewrites the Mach-O header and appends a signature, but it does not
touch section contents, so the digest stays valid. Patching after signing would
invalidate the signature instead.

Because the slot lives in __DATA and only the code section is hashed, writing it
cannot change the value being written.

    python3 scripts/zg_embed_text_hash.py Aurora.app/Aurora
    python3 scripts/zg_embed_text_hash.py --print Aurora.app/Aurora
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
SLOT_MAGIC = b"ZGTX"
SLOT_CHARS = 64


class Slice:
    def __init__(self, offset: int, size: int) -> None:
        self.offset = offset
        self.size = size


def slices(raw: bytes) -> list[Slice]:
    if len(raw) < 8:
        raise SystemExit("file too small to be a Mach-O image")
    magic = struct.unpack_from(">I", raw)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        count = struct.unpack_from(">I", raw, 4)[0]
        entries = []
        cursor = 8
        for _ in range(count):
            if magic == FAT_MAGIC_64:
                _cpu, _sub, offset, size = struct.unpack_from(">iiQQ", raw, cursor)
                cursor += 32
            else:
                _cpu, _sub, offset, size = struct.unpack_from(">iiII", raw, cursor)
                cursor += 20
            entries.append(Slice(offset, size))
        return entries
    return [Slice(0, len(raw))]


def text_section(raw: bytes, base: int) -> tuple[int, int]:
    magic = struct.unpack_from("<I", raw, base)[0]
    if magic != MAGIC_64:
        raise SystemExit(f"expected a 64-bit Mach-O slice at {base:#x}")
    command_count = struct.unpack_from("<I", raw, base + 16)[0]
    cursor = base + 32
    for _ in range(command_count):
        command, size = struct.unpack_from("<II", raw, cursor)
        if size < 8:
            raise SystemExit("malformed load command")
        if command == LC_SEGMENT_64:
            segment = raw[cursor + 8:cursor + 24].split(b"\0")[0]
            section_count = struct.unpack_from("<I", raw, cursor + 64)[0]
            section = cursor + 72
            for _ in range(section_count):
                name = raw[section:section + 16].split(b"\0")[0]
                if segment == b"__TEXT" and name == b"__text":
                    _addr, _size, offset = struct.unpack_from("<QQI", raw, section + 32)
                    file_size = struct.unpack_from("<Q", raw, section + 40)[0]
                    return offset, file_size
                section += 80
        cursor += size
    raise SystemExit("__TEXT,__text not found")


def find_slot(raw: bytes, start: int, end: int) -> int:
    cursor = start
    while True:
        index = raw.find(SLOT_MAGIC, cursor, end)
        if index < 0:
            return -1
        window = raw[index + 4:index + 4 + SLOT_CHARS]
        if len(window) == SLOT_CHARS and all(
            chr(byte) in "0123456789abcdefABCDEF" for byte in window
        ):
            return index + 4
        cursor = index + 4


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--print", dest="print_only", action="store_true",
                        help="report the digest without writing it")
    arguments = parser.parse_args()

    path: Path = arguments.binary
    raw = bytearray(path.read_bytes())
    entries = slices(bytes(raw))

    patched = 0
    for entry in entries:
        start = entry.offset
        end = entry.offset + entry.size
        text_offset, text_size = text_section(bytes(raw), start)
        digest = hashlib.sha256(bytes(raw[text_offset:text_offset + text_size])).hexdigest()
        print(f"slice {start:#x}: __text {text_size} bytes sha256 {digest}")

        if arguments.print_only:
            continue

        slot = find_slot(bytes(raw), start, end)
        if slot < 0:
            print("FAIL: baseline slot not found in this slice", file=sys.stderr)
            return 1
        raw[slot:slot + SLOT_CHARS] = digest.encode("ascii")
        patched += 1

    if arguments.print_only:
        return 0

    if patched == 0:
        print("FAIL: nothing patched", file=sys.stderr)
        return 1

    path.write_bytes(bytes(raw))
    print(f"PASS: baseline written into {patched} slice(s) of {path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
