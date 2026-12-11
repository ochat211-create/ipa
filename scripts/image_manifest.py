#!/usr/bin/env python3
"""Write image-manifest.json for every framework binary and dylib in an app.

Paths are bundle-relative; the runtime loader compares them against the images
actually loaded. Signing happens after this file is written, so both are inside
one signature.
"""
import hashlib
import json
import plistlib
import sys
from pathlib import Path


def binaries(app: Path):
    frameworks = app / "Frameworks"
    if frameworks.is_dir():
        for bundle in sorted(frameworks.glob("*.framework")):
            plist = bundle / "Info.plist"
            if not plist.is_file():
                continue
            name = plistlib.loads(plist.read_bytes()).get("CFBundleExecutable")
            candidate = bundle / name if name else None
            if candidate and candidate.is_file():
                yield candidate
    for dylib in sorted(app.rglob("*.dylib")):
        if dylib.is_file():
            yield dylib


def main():
    app = Path(sys.argv[1]).resolve()
    entries = []
    for binary in binaries(app):
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        entries.append({"path": str(binary.relative_to(app)), "sha256": digest})
    target = app / "image-manifest.json"
    target.write_text(json.dumps({"version": 1, "images": entries}, indent=2))
    print(f"image manifest: {len(entries)} entr(ies)")


if __name__ == "__main__":
    main()
