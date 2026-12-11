#!/usr/bin/env python3
"""
isa.py — the VM instruction set definition and per-build opcode permutation.

Design
------
The canonical ISA is fixed. What changes *per build* is:

  * the byte value assigned to every opcode (a permutation of 1..255)
  * the decoy mapping for unused byte values
  * the bytecode keystream seed
  * the constant-pool keystream seed

So a cracker who reverses build 1.0.3 learns nothing about 1.0.4: same
assembly source, completely different byte encoding, different keys.

This module is imported by asm.py (assembler) and vmgen.py (C header
generator). Neither of them may disagree about the mapping or the build
will not run — so both take the same --seed.
"""

import random
import zlib
from typing import Dict, List, Tuple

# Canonical opcodes. THE ORDER IS THE ABI: ZGVM.c's switch uses these
# indices. Never reorder, only append.
OPS: List[str] = [
    "HALT",   # 0   stop, r0 is the result
    "NOP",    # 1
    "MOVI",   # 2   dst = imm
    "MOV",    # 3   dst = a
    "ADD",    # 4   dst = a + b
    "SUB",    # 5
    "MUL",    # 6
    "AND",    # 7
    "OR",     # 8
    "XOR",    # 9
    "SHL",    # 10  dst = a << imm
    "SHR",    # 11  dst = a >> imm
    "CMPEQ",  # 12  dst = (a == b)
    "CMPLT",  # 13  dst = (a <  b)
    "CMPGT",  # 14  dst = (a >  b)
    "JMP",    # 15  pc = imm
    "JZ",     # 16  if a == 0: pc = imm
    "JNZ",    # 17  if a != 0: pc = imm
    "LEA",    # 18  dst = a + b   (pointer arithmetic)
    "LD8",    # 19  dst = *(u8  *)a
    "LD16",   # 20
    "LD32",   # 21
    "LD64",   # 22
    "ST8",    # 23  *(u8  *)a = b
    "ST16",   # 24
    "ST32",   # 25
    "ST64",   # 26
    "LDC",    # 27  dst = &const_pool[imm]
    "HOST",   # 28  r0 = host[imm](r1..r7)
    "CALL",   # 29  push pc, pc = imm
    "RET",    # 30  pop
    "TRAP",   # 31  hard stop, returns 0
]

OP_INDEX: Dict[str, int] = {name: i for i, name in enumerate(OPS)}

# Operand shapes, used by the assembler for validation.
SIGNATURES: Dict[str, str] = {
    "HALT":  "",
    "NOP":   "",
    "MOVI":  "d,i",
    "MOV":   "d,a",
    "ADD":   "d,a,b",
    "SUB":   "d,a,b",
    "MUL":   "d,a,b",
    "AND":   "d,a,b",
    "OR":    "d,a,b",
    "XOR":   "d,a,b",
    "SHL":   "d,a,i",
    "SHR":   "d,a,i",
    "CMPEQ": "d,a,b",
    "CMPLT": "d,a,b",
    "CMPGT": "d,a,b",
    "JMP":   "t",
    "JZ":    "a,t",
    "JNZ":   "a,t",
    "LEA":   "d,a,b",
    "LD8":   "d,a",
    "LD16":  "d,a",
    "LD32":  "d,a",
    "LD64":  "d,a",
    "ST8":   "a,b",
    "ST16":  "a,b",
    "ST32":  "a,b",
    "ST64":  "a,b",
    "LDC":   "d,n",   # n = data label
    "HOST":  "i",
    "CALL":  "t",
    "RET":   "",
    "TRAP":  "",
}


def build_map(seed: int) -> Tuple[Dict[str, int], List[int]]:
    """Return (name -> encoded byte, 256-entry decode table).

    decode_table[encoded_byte] = canonical op index.
    Unused byte values map to decoys (valid but harmless ops), never to a
    slot outside the canonical range.
    """
    rnd = random.Random(seed)
    pool = list(range(1, 256))          # 0 is reserved: invalid instruction
    rnd.shuffle(pool)

    enc: Dict[str, int] = {}
    for name in OPS:
        enc[name] = pool.pop()

    decode = [OP_INDEX["TRAP"]] * 256
    for name, code in enc.items():
        decode[code] = OP_INDEX[name]

    # fill the unused slots with decoys so a static scan finds no gaps
    decoys = [OP_INDEX["NOP"], OP_INDEX["TRAP"], OP_INDEX["XOR"], OP_INDEX["HALT"]]
    for code in range(256):
        if code not in enc.values():
            decode[code] = rnd.choice(decoys)

    return enc, decode


def key_material(seed: int, salt: str = "zaka") -> Tuple[bytes, bytes]:
    """Two 16-byte keys, one for code, one for the constant pool."""
    # zlib.crc32 is deterministic across processes; builtin hash() is not.
    rnd = random.Random(seed ^ zlib.crc32(salt.encode()))
    code_key = bytes(rnd.getrandbits(8) for _ in range(16))
    data_key = bytes(rnd.getrandbits(8) for _ in range(16))
    return code_key, data_key


# ---- keystream: MUST stay bit-identical to zg_ks() in ZGVM.c ----------
def _xs32(x: int) -> int:
    x &= 0xFFFFFFFF
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF


def keystream(key: bytes, seed_const: int, index: int, nbytes: int = 8) -> bytes:
    k0 = int.from_bytes(key[0:4], "little")
    s = (k0 ^ ((index * seed_const) & 0xFFFFFFFF)) & 0xFFFFFFFF
    out = bytearray()
    while len(out) < nbytes:
        s = _xs32(s)
        out += s.to_bytes(4, "little")
    return bytes(out[:nbytes])


CODE_SEED = 0x9E3779B1
DATA_SEED = 0x85EBCA6B


def encrypt_code(raw: bytes, key: bytes) -> bytes:
    out = bytearray(raw)
    n = len(raw) // 8
    for i in range(n):
        ks = keystream(key, CODE_SEED, i, 8)
        for j in range(8):
            out[i * 8 + j] ^= ks[j]
    return bytes(out)


def encrypt_data(raw: bytes, key: bytes) -> bytes:
    if len(raw) % 8:
        raw = raw + b"\x00" * (8 - len(raw) % 8)
    out = bytearray(raw)
    n = len(raw) // 8
    for i in range(n):
        ks = keystream(key, DATA_SEED, i, 8)
        for j in range(8):
            out[i * 8 + j] ^= ks[j]
    return bytes(out)
