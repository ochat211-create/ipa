#!/usr/bin/env python3
"""Generate a randomised ld64 order file for native symbols.

Function order is a layout signal: the same source produces a different
__text layout per build. Only C/ObjC symbols are listed because Swift symbols
are mangled after parsing; Swift layout still shifts as a side effect of the
shuffled neighbours.

Usage: link_order.py OUT [SEED]
"""
import hashlib
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [ROOT / "ThreeOneOSSix" / "exploit", ROOT / "ThreeOneOSSix" / "kexploit",
           ROOT / "ThreeOneOSSix" / "helpers", ROOT / "ThreeOneOSSix" / "Protection"]
PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_ \*]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
SKIP = {"if", "for", "while", "switch", "return", "sizeof", "typedef"}


def main():
    out = Path(sys.argv[1])
    seed = sys.argv[2] if len(sys.argv) > 2 else hashlib.sha256(str(random.random()).encode()).hexdigest()
    names = set()
    for directory in SOURCES:
        for source in directory.rglob("*"):
            if source.suffix not in {".c", ".m", ".mm"}:
                continue
            for match in PATTERN.finditer(source.read_text(errors="ignore")):
                name = match.group(1)
                if name not in SKIP:
                    names.add("_" + name)
    ordered = sorted(names)
    random.Random(seed).shuffle(ordered)
    out.write_text("\n".join(ordered) + "\n")
    print(f"order file: {len(ordered)} symbols, seed {seed}")


if __name__ == "__main__":
    main()
