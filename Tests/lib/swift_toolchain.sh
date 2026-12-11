#!/bin/bash
# Shared answer to one question: can this host compile Swift that imports Apple
# modules (Darwin, UIKit, ...)?
#
# Why this exists: `command -v swiftc` answers "is there a file named swiftc on
# PATH?", not "can it compile an Apple module?". The ubuntu-latest runner image
# ships Swift for Linux, so that test passes and the suite then dies later on
# `import Darwin` with "no such module 'Darwin'" — a red job for a host that
# could never have run the stage. Same trap on a Mac with a broken Command Line
# Tools install: /usr/bin/swiftc answers, the compile still fails.
#
# Usage:
#   source Tests/lib/swift_toolchain.sh
#   if aurora_swift_apple_toolchain_available; then
#     swiftc ... ; "$TMP/tests"
#   else
#     echo "SKIP: ... ($AURORA_SWIFT_SKIP_REASON)" >&2
#   fi

AURORA_SWIFT_SKIP_REASON=""

aurora_swift_apple_toolchain_available() {
  AURORA_SWIFT_SKIP_REASON=""

  # Cheapest decisive test first: a Linux host has no Apple SDK no matter what
  # sits on PATH.
  if [ "$(uname -s)" != "Darwin" ]; then
    AURORA_SWIFT_SKIP_REASON="host is $(uname -s), no Apple SDK"
    return 1
  fi

  if ! command -v swiftc >/dev/null 2>&1; then
    AURORA_SWIFT_SKIP_REASON="swiftc is not installed"
    return 1
  fi

  # Last word goes to the compiler itself: a two-line program that imports
  # Darwin. This also catches the macOS case where swiftc resolves but the
  # Command Line Tools are missing ("unable to find utility swiftc").
  local probe_dir probe_file first_error
  if ! probe_dir="$(mktemp -d "${TMPDIR:-/tmp}/aurora-swift-probe.XXXXXX")"; then
    AURORA_SWIFT_SKIP_REASON="could not create a probe directory"
    return 1
  fi
  probe_file="$probe_dir/probe.swift"
  printf 'import Darwin\nprint(1)\n' >"$probe_file"

  if ! first_error="$(swiftc -o "$probe_dir/probe" "$probe_file" 2>&1)"; then
    rm -rf "$probe_dir"
    AURORA_SWIFT_SKIP_REASON="$(printf '%s\n' "$first_error" | head -n 1)"
    [ -n "$AURORA_SWIFT_SKIP_REASON" ] || AURORA_SWIFT_SKIP_REASON="Darwin import probe failed"
    return 1
  fi

  rm -rf "$probe_dir"
  return 0
}
