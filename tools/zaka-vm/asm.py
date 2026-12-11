#!/usr/bin/env python3
"""
asm.py — assembler for the guard VM (library, no CLI).

pack.py drives it:

    python3 tools/zaka-vm/pack.py --seed N \
        --map-out ThreeOneOSSix/Protection/Guard/zgvm_map.h \
        --image-out ThreeOneOSSix/Protection/Guard/Aurora.zvm

Source format
-------------
    ; comment
    .entry check            ; function to run first

    data SECRET "ZAKA-SECRET-42"     ; constant-pool entry

    check:                  ; label = instruction index
      movi r2, #0
      ldc  r3, SECRET
      host #1
      jz   r0, deny
      ...
      halt

Operands: r0..r31, #123 (decimal or 0x..), or a label / data name where the
opcode expects an address.

There is deliberately no "emit a C header" mode here any more: the program
image is a sealed container that ZGVM.c loads at runtime, and a header emitter
next to it is an invitation to ship two different copies of the policy.
"""

from typing import Dict, List, Tuple

import isa

REG_COUNT = 32


class AsmError(Exception):
    pass


def parse_int(tok: str) -> int:
    t = tok.strip().lstrip("#")
    neg = t.startswith("-")
    if neg:
        t = t[1:]
    v = int(t, 0)
    return -v if neg else v


def reg(tok: str) -> int:
    t = tok.strip().lower()
    if not t.startswith("r"):
        raise AsmError(f"expected register, got {tok!r}")
    n = int(t[1:], 0)
    if not 0 <= n < REG_COUNT:
        raise AsmError(f"register out of range: {tok}")
    return n


class Program:
    def __init__(self):
        self.insns: List[Tuple[str, int, int, int, int]] = []  # op, dst, a, b, imm
        self.labels: Dict[str, int] = {}
        self.data: bytearray = bytearray()
        self.data_labels: Dict[str, int] = {}
        self.entry: str = ""

    def emit(self, op, dst=0, a=0, b=0, imm=0):
        self.insns.append((op, dst, a, b, imm))


def strip_comment(line: str) -> str:
    out = []
    in_str = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_str = not in_str
        if ch == ";" and not in_str:
            break
        out.append(ch)
    return "".join(out).strip()


def assemble(path: str) -> Program:
    prog = Program()
    raw = open(path, "r", encoding="utf-8").read().splitlines()

    # pass 1: collect data + labels, count instructions
    pending: List[str] = []
    for lineno, line in enumerate(raw, 1):
        line = strip_comment(line)
        if not line:
            continue
        try:
            if line.startswith(".entry"):
                prog.entry = line.split(None, 1)[1].strip()
                continue
            if line.startswith("data "):
                rest = line[5:].strip()
                name, _, lit = rest.partition(" ")
                lit = lit.strip()
                if not (lit.startswith('"') and lit.endswith('"')):
                    raise AsmError("data payload must be a quoted string")
                body = lit[1:-1].encode("utf-8") + b"\x00"
                if name in prog.data_labels:
                    raise AsmError(f"duplicate data label {name}")
                prog.data_labels[name] = len(prog.data)
                prog.data += body
                continue
            if line.endswith(":"):
                name = line[:-1].strip()
                if name in prog.labels:
                    raise AsmError(f"duplicate label {name}")
                prog.labels[name] = len(prog.insns)
                continue
            pending.append(line)
            # placeholder — real encoding happens in pass 2
            mnem = line.split(None, 1)[0].upper()
            if mnem not in isa.SIGNATURES:
                raise AsmError(f"unknown mnemonic {mnem!r}")
            prog.emit(mnem)
        except AsmError as e:
            raise AsmError(f"{path}:{lineno}: {e}") from None

    # pass 2: encode operands now that every label is known
    prog.insns = []
    idx = 0
    for lineno, line in enumerate(raw, 1):
        line = strip_comment(line)
        if (not line or line.startswith(".entry") or line.startswith("data ")
                or line.endswith(":")):
            continue
        try:
            parts = line.split(None, 1)
            mnem = parts[0].upper()
            args = [a.strip() for a in parts[1].split(",")] if len(parts) > 1 else []
            sig = isa.SIGNATURES[mnem]
            shape = sig.split(",") if sig else []
            if len(args) != len(shape):
                raise AsmError(f"{mnem} expects {len(shape)} operand(s), got {len(args)}")

            dst = a = b = imm = 0
            for kind, tok in zip(shape, args):
                if kind == "d":
                    dst = reg(tok)
                elif kind == "a":
                    a = reg(tok)
                elif kind == "b":
                    b = reg(tok)
                elif kind == "i":
                    imm = parse_int(tok)
                elif kind == "t":
                    if tok not in prog.labels:
                        raise AsmError(f"unknown jump target {tok!r}")
                    imm = prog.labels[tok]
                elif kind == "n":
                    if tok not in prog.data_labels:
                        raise AsmError(f"unknown data label {tok!r}")
                    imm = prog.data_labels[tok]
            prog.emit(mnem, dst, a, b, imm)
            idx += 1
        except AsmError as e:
            raise AsmError(f"{path}:{lineno}: {e}") from None

    if not prog.entry:
        raise AsmError("missing .entry directive")
    if prog.entry not in prog.labels:
        raise AsmError(f"entry label {prog.entry!r} not defined")
    return prog


def encode(prog: Program, enc: Dict[str, int]) -> bytes:
    out = bytearray()
    for op, dst, a, b, imm in prog.insns:
        code = enc[op]
        out.append(code & 0xFF)
        out.append(dst & 0x1F)
        out.append(a & 0x1F)
        out.append(b & 0x1F)
        out += (imm & 0xFFFFFFFF).to_bytes(4, "little")
    if len(out) % 8:
        raise AsmError("internal: instruction stream not 8-byte aligned")
    return bytes(out)
