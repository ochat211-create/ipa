#!/usr/bin/env python3
"""Portable stand-in for the handful of PlistBuddy commands the build uses.

PlistBuddy lives at /usr/libexec/PlistBuddy on macOS only, so any script that
calls it directly dies on Linux (CI containers, dev boxes, WSL). Everything we
actually do to a plist - read one key, check a key exists, write a string,
delete a key, export a subtree as XML - is a two-line plistlib job, and
plistlib ships with CPython everywhere.

Commands mirror the PlistBuddy spellings so the shell callers stay readable:

  plist_tool.py get    FILE :Key:SubKey        # print the value
  plist_tool.py has    FILE :Key               # exit 0 if present, 1 if not
  plist_tool.py set    FILE :Key VALUE [TYPE]  # TYPE: string (default) | integer | bool | real
  plist_tool.py delete FILE :Key               # no-op when the key is absent
  plist_tool.py export FILE :Key OUTFILE       # write the subtree as an XML plist

Format (XML vs binary) is preserved on write. Unknown key paths are an error
for `get`/`export` and a silent success for `delete`, matching how the shell
scripts use `|| true` around PlistBuddy deletes.
"""

import json
import os
import plistlib
import sys


def die(msg, code=2):
    sys.stderr.write("plist_tool: %s\n" % msg)
    sys.exit(code)


def key_parts(raw):
    """':A:B' -> ['A', 'B']. A leading colon is optional, as in PlistBuddy."""
    raw = raw.strip()
    if raw.startswith(":"):
        raw = raw[1:]
    if not raw:
        die("empty key path")
    return raw.split(":")


def load(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        die("cannot read %s: %s" % (path, exc))
    try:
        return plistlib.loads(data), data
    except Exception as exc:  # noqa: BLE001 - plistlib raises several types
        die("cannot parse %s: %s" % (path, exc))


def dump(path, obj, original_bytes):
    fmt = plistlib.FMT_BINARY if original_bytes[:8] == b"bplist00" else plistlib.FMT_XML
    payload = plistlib.dumps(obj, fmt=fmt, sort_keys=False)
    tmp = path + ".tmp-plist-tool"
    with open(tmp, "wb") as fh:
        fh.write(payload)
    os.replace(tmp, path)


def walk(obj, parts, create=False):
    node = obj
    for part in parts[:-1]:
        if isinstance(node, dict):
            if part not in node:
                if not create:
                    return None
                node[part] = {}
            node = node[part]
        elif isinstance(node, list):
            try:
                node = node[int(part)]
            except (ValueError, IndexError):
                if not create:
                    return None
                die("list index %r out of range" % part)
        else:
            if not create:
                return None
            die("cannot descend into %r" % part)
    return node


def cmd_get(argv):
    if len(argv) != 2:
        die("usage: get FILE KEY")
    path, key = argv
    obj, _ = load(path)
    parts = key_parts(key)
    parent = walk(obj, parts)
    last = parts[-1]
    if parent is None or not isinstance(parent, dict) or last not in parent:
        die("key %s not found in %s" % (key, path), code=1)
    value = parent[last]
    if isinstance(value, bool):
        print("true" if value else "false")
    elif isinstance(value, (dict, list)):
        print(json.dumps(value, indent=2, sort_keys=True))
    else:
        print(value)
    return 0


def cmd_has(argv):
    if len(argv) != 2:
        die("usage: has FILE KEY")
    path, key = argv
    obj, _ = load(path)
    parts = key_parts(key)
    parent = walk(obj, parts)
    ok = parent is not None and isinstance(parent, dict) and parts[-1] in parent
    return 0 if ok else 1


def coerce(value, kind):
    kind = (kind or "string").lower()
    if kind == "string":
        return value
    if kind == "integer":
        return int(value, 0)
    if kind == "real":
        return float(value)
    if kind == "bool":
        return value.strip().lower() in ("1", "true", "yes", "y")
    die("unsupported type %r" % kind)


def cmd_set(argv):
    if len(argv) not in (3, 4):
        die("usage: set FILE KEY VALUE [string|integer|real|bool]")
    path, key, value = argv[:3]
    kind = argv[3] if len(argv) == 4 else "string"
    obj, original = load(path)
    parts = key_parts(key)
    parent = walk(obj, parts, create=True)
    if not isinstance(parent, dict):
        parent = obj
    parent[parts[-1]] = coerce(value, kind)
    dump(path, obj, original)
    return 0


def cmd_delete(argv):
    if len(argv) != 2:
        die("usage: delete FILE KEY")
    path, key = argv
    obj, original = load(path)
    parts = key_parts(key)
    parent = walk(obj, parts)
    if parent is not None and isinstance(parent, dict) and parts[-1] in parent:
        del parent[parts[-1]]
        dump(path, obj, original)
    return 0


def cmd_export(argv):
    if len(argv) != 3:
        die("usage: export FILE KEY OUTFILE")
    path, key, out = argv
    obj, _ = load(path)
    parts = key_parts(key)
    parent = walk(obj, parts)
    if parent is None or not isinstance(parent, dict) or parts[-1] not in parent:
        die("key %s not found in %s" % (key, path), code=1)
    with open(out, "wb") as fh:
        plistlib.dump(parent[parts[-1]], fh, fmt=plistlib.FMT_XML, sort_keys=False)
    return 0


COMMANDS = {
    "get": cmd_get,
    "has": cmd_has,
    "set": cmd_set,
    "delete": cmd_delete,
    "export": cmd_export,
}


def main(argv):
    if not argv or argv[0] not in COMMANDS:
        die("usage: plist_tool.py {%s} FILE KEY ..." % "|".join(sorted(COMMANDS)))
    return COMMANDS[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
