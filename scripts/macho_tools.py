#!/usr/bin/env python3
"""Mach-O helpers for harden_ipa.sh. Stdlib only, thin 64-bit images.

Commands:
  text-range BIN      print "<offset> <size>" of __TEXT,__text
  restrict BIN        exit 0 when __RESTRICT,__restrict exists
  header-hash BIN     print SHA-256 of the load-command area (diagnostics)
"""
import hashlib
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def commands(raw):
    if struct.unpack_from("<I", raw)[0] != MH_MAGIC_64:
        raise SystemExit("not a thin 64-bit Mach-O")
    count = struct.unpack_from("<I", raw, 16)[0]
    cursor = 32
    for _ in range(count):
        command, size = struct.unpack_from("<II", raw, cursor)
        if size < 8 or cursor + size > len(raw):
            raise SystemExit("corrupt load command")
        yield cursor, command, size, raw[cursor:cursor + size]
        cursor += size


def text_range(path):
    raw = Path(path).read_bytes()
    for _, command, _, body in commands(raw):
        if command != LC_SEGMENT_64:
            continue
        segment = body[8:24].split(b"\0")[0]
        if segment != b"__TEXT":
            continue
        count = struct.unpack_from("<I", body, 64)[0]
        cursor = 72
        for _ in range(count):
            section = body[cursor:cursor + 80]
            name = section[0:16].split(b"\0")[0]
            if name == b"__text":
                # struct section_64: addr(u64 @32), size(u64 @40), offset(u32 @48).
                # Reading offset as a Q here folded `align` into the high word and
                # produced a byte offset in the billions, so harden_ipa.sh hashed
                # an empty range and baked a digest that could never match.
                size = struct.unpack_from("<Q", section, 40)[0]
                offset = struct.unpack_from("<I", section, 48)[0]
                return offset, size
            cursor += 80
    raise SystemExit("__TEXT,__text not found")


def has_restrict(path):
    raw = Path(path).read_bytes()
    for _, command, _, body in commands(raw):
        if command != LC_SEGMENT_64:
            continue
        segment = body[8:24].split(b"\0")[0]
        if segment != b"__RESTRICT":
            continue
        count = struct.unpack_from("<I", body, 64)[0]
        cursor = 72
        for _ in range(count):
            if body[cursor:cursor + 16].split(b"\0")[0] == b"__restrict":
                return True
            cursor += 80
    return False


def main():
    command, path = sys.argv[1], sys.argv[2]
    if command == "text-range":
        print(*text_range(path))
    elif command == "restrict":
        raise SystemExit(0 if has_restrict(path) else 1)
    elif command == "header-hash":
        raw = Path(path).read_bytes()
        end = 32
        for cursor, _, size, _ in commands(raw):
            end = cursor + size
        print(hashlib.sha256(raw[32:end]).hexdigest())
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
