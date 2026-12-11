#!/usr/bin/env python3
"""Pin the TLS chain of the licence host into the app's Info.plist.

Trust-on-first-use, which is what the app had before, pins whatever certificate
the first connection presents — so the one connection an attacker needs is the
one that gets pinned. This script fetches the real chain at packaging time and
writes the SHA-256 of every certificate in it:

    AuroraPinHost    = "43-156-44-219.sslip.io"
    AuroraPinSHA256  = ["<leaf>", "<intermediate>", "<root>"]

At runtime AuroraNetworkGuard accepts a connection when any presented
certificate matches any pin, and cancels it when none do. Keeping the whole chain
means a leaf rotation inside the same CA keeps working; a MITM with a different
CA matches nothing.

    python3 scripts/pin_certificates.py --host example.com --plist Payload/App.app/Info.plist
    python3 scripts/pin_certificates.py --host example.com --print

Requires the `openssl` binary. Run it on the machine that packages the IPA.
"""
from __future__ import annotations

import argparse
import hashlib
import plistlib
import re
import subprocess
import sys
from pathlib import Path

PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----(?P<body>.*?)-----END CERTIFICATE-----", re.DOTALL
)


def fetch_chain(host: str, port: int) -> list[str]:
    command = [
        "openssl", "s_client", "-showcerts", "-servername", host,
        "-connect", f"{host}:{port}", "-verify_return_error",
    ]
    try:
        completed = subprocess.run(command, input=b"", capture_output=True, timeout=30)
    except FileNotFoundError:
        raise SystemExit("openssl not found")
    except subprocess.TimeoutExpired:
        raise SystemExit(f"timed out connecting to {host}:{port}")

    output = completed.stdout
    hashes = []
    for match in PEM_RE.finditer(output):
        import base64

        try:
            der = base64.b64decode(match.group("body"))
        except Exception:
            continue
        if not der:
            continue
        hashes.append(hashlib.sha256(der).hexdigest())

    if not hashes:
        raise SystemExit(f"no certificate returned by {host}:{port}")
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--plist", type=Path, help="Info.plist to update")
    parser.add_argument("--print", dest="print_only", action="store_true")
    arguments = parser.parse_args()

    hashes = fetch_chain(arguments.host, arguments.port)
    for index, digest in enumerate(hashes):
        print(f"  {index}: {digest}")

    if arguments.print_only:
        return 0

    if not arguments.plist:
        print("nothing to update; pass --plist or --print", file=sys.stderr)
        return 2

    data = plistlib.loads(arguments.plist.read_bytes())
    data["AuroraPinHost"] = arguments.host
    data["AuroraPinSHA256"] = hashes
    arguments.plist.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
    print(f"PASS: pinned {len(hashes)} certificate(s) for {arguments.host}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
