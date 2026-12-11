"""Verify release symbol removal without removing iOS runtime metadata.

Mach-O field definitions: Apple's cctools include/mach-o/{loader,nlist}.h.
This checks packaging, not resistance to Frida or decompilation.
"""
from pathlib import Path
import struct, sys

app = Path(sys.argv[1])
for path in app.rglob('*'):
    assert not path.name.endswith(('.dSYM', '.o', '.a')), 'Development artifact in IPA: '+str(path)

for binary in [app/'Aurora', app/'PlugIns/AuroraVPN.appex/AuroraVPN']:
    raw = binary.read_bytes()
    assert struct.unpack_from('<I', raw)[0] == 0xfeedfacf, 'Expected a thin 64-bit Mach-O binary'
    count = struct.unpack_from('<I', raw, 16)[0]
    cursor = 32
    symtab = None
    for _ in range(count):
        command, size = struct.unpack_from('<II', raw, cursor)
        assert size >= 8 and cursor + size <= len(raw)
        if command == 0x19:
            segment = raw[cursor+8:cursor+24].split(b'\0')[0]
            assert segment != b'__DWARF', 'Debug segment in packaged binary'
        elif command == 0x2:
            symtab = struct.unpack_from('<IIII', raw, cursor+8)
        cursor += size
    local_defined = 0
    debug = 0
    debug_entries = []
    compatibility_markers = 0
    if symtab:
        offset, symbols, strings, string_size = symtab
        assert offset + symbols * 16 <= len(raw) and strings + string_size <= len(raw)
        for index in range(symbols):
            symbol_type = raw[offset + index * 16 + 4]
            if symbol_type & 0xe0:
                string_index, kind, section, description, value = struct.unpack_from('<IBBHQ', raw, offset + index * 16)
                assert string_index < string_size
                name = raw[strings+string_index:strings+string_size].split(b'\0')[0].decode('utf8', errors='replace')
                # Apple cctools misc/strip.c, hack_5614542: retain a harmless
                # first local N_OPT entry when indirect symbol indexes exist.
                # It contains no source/debug map; reject every other STAB.
                if (kind, section, description, value, name) == (0x3c, 0, 0, 0x05614542, 'radr://5614542'):
                    compatibility_markers += 1
                    continue
                debug += 1
                debug_entries.append((hex(symbol_type), name))
            elif symbol_type & 0x0e == 0x0e and not symbol_type & 0x01:
                local_defined += 1
    if debug_entries: print('Remaining debug records:', binary.name, debug_entries, flush=True)
    assert debug == 0 and local_defined == 0, (binary.name, 'leftover symbols', debug, local_defined)
    assert compatibility_markers <= 1
    print('PASS:', binary.name, 'has no source debug records/local defined symbols; Apple compatibility markers:', compatibility_markers)
