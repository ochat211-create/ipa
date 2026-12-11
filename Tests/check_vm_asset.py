#!/usr/bin/env python3
"""
check_vm_asset.py — the built app must ship a program image that the compiled
interpreter can actually open.

Two different failures this catches, both of which ship a working-looking app
whose premium gate refuses everybody:

  * the asset was never added to the Resources phase, so `zg_vm_load_bundle`
    finds nothing and every grant is denied
  * the asset and zgvm_map.h were generated with different seeds, so the image
    authenticates as garbage and the VM traps on the first instruction

Usage: python3 Tests/check_vm_asset.py <path to Aurora.app>
"""
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "ThreeOneOSSix/Protection/Guard"
MAGIC = b"ZVMB"
HEADER = 32


def payload_key(code_key: bytes) -> int:
    value = 0
    for byte in code_key[:8]:
        value = ((value << 8) | byte) & 0xFFFFFFFFFFFFFFFF
    return value


def fnv1a64(data: bytes) -> int:
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def map_keys() -> bytes:
    source = (GUARD / "zgvm_map.h").read_text()
    match = re.search(r"kZGCodeKey\[\d+\]\s*=\s*\{([^}]*)\}", source)
    assert match, "zgvm_map.h has no code key"
    return bytes(int(token, 16) for token in
                 re.findall(r"0x([0-9a-fA-F]{2})", match.group(1)))


def inspect(path: Path, code_key: bytes) -> str:
    raw = path.read_bytes()
    assert len(raw) >= HEADER, f"{path.name} is truncated"
    assert raw[0:4] == MAGIC, f"{path.name} is not a VM image"
    assert raw[4] == 1, f"{path.name} has unsupported version {raw[4]}"

    entry, insns, data_len = struct.unpack_from("<HHH", raw, 6)
    tag, = struct.unpack_from("<Q", raw, 12)
    assert 0 < insns <= 4096, f"{path.name} instruction count {insns} out of range"
    assert data_len <= 8192, f"{path.name} constant pool {data_len} out of range"

    payload_len = insns * 8 + data_len
    assert len(raw) >= HEADER + payload_len, f"{path.name} payload truncated"
    payload = raw[HEADER:HEADER + payload_len]
    assert tag == fnv1a64(payload) ^ payload_key(code_key), (
        f"{path.name} was sealed with a different seed than zgvm_map.h")
    assert entry < insns, f"{path.name} entry {entry} outside the program"
    return f"{path.name}: {insns} instructions, {data_len}B pool, entry {entry}"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    app = Path(sys.argv[1])
    if not app.is_dir():
        print(f"VM_ASSET_FAIL  not an app bundle: {app}")
        return 1

    code_key = map_keys()
    shipped = GUARD / "Aurora.zvm"
    inside = app / "Aurora.zvm"

    try:
        print("repo   ", inspect(shipped, code_key))
        assert inside.is_file(), "Aurora.zvm is missing from the built app"
        print("bundle ", inspect(inside, code_key))
        assert inside.read_bytes() == shipped.read_bytes(), (
            "the bundled image differs from the one in the repo")
    except AssertionError as error:
        print(f"VM_ASSET_FAIL  {error}")
        return 1

    print("VM_ASSET_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
