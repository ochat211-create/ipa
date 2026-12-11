#!/usr/bin/env python3
"""Seal bundled asset files with AES-256-GCM.

The key is random per packaging run and stored in Info.plist as
AuroraAssetKey (base64). This hides resource contents from unzip/strings and
from casual replacement; it is not key management, since the key ships inside
the signed bundle.

Layout of a sealed file: b"AURSEAL1" + 12-byte nonce + ciphertext + 16-byte tag.
A sibling sealed-manifest.json records the plaintext SHA-256 so the loader can
reject a validly-sealed but wrong payload.

Usage: seal_assets.py APP_BUNDLE [RELATIVE_PATH ...]
Default targets: sealed/ (the bundle copy of Config/sealed)
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"AURSEAL1"


def seal_file(path: Path, key: bytes) -> dict:
    plaintext = path.read_bytes()
    nonce = os.urandom(12)
    # The original file name is the AAD on both sides.
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, path.name.encode())
    target = path.with_suffix(path.suffix + ".sealed")
    target.write_bytes(MAGIC + nonce + ciphertext)
    return {"plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
            "sealed": target.name, "size": len(ciphertext)}


def main():
    app = Path(sys.argv[1]).resolve()
    targets = sys.argv[2:] or ["sealed"]
    key = os.urandom(32)

    entries = []
    for relative in targets:
        root = app / relative
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
        for file in files:
            if file.suffix == ".sealed":
                continue
            entries.append({"path": str(file.relative_to(app)), **seal_file(file, key)})
            file.unlink()

    if not entries:
        print("nothing to seal")
        return

    manifest = app / "sealed-manifest.json"
    manifest.write_text(json.dumps({"version": 1, "entries": entries}, indent=2))

    plist = app / "Info.plist"
    text = plist.read_text()
    marker = "</dict>\n</plist>"
    if "AuroraAssetKey" not in text:
        addition = ("\t<key>AuroraAssetKey</key>\n\t<string>"
                    + base64.b64encode(key).decode() + "</string>\n")
        text = text.replace(marker, addition + marker)
        plist.write_text(text)
    print(f"sealed {len(entries)} file(s)")


if __name__ == "__main__":
    main()
