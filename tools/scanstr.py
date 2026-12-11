#!/usr/bin/env python3
"""Scan a Mach-O for obfuscated static Swift [UInt16] string objects:
   16 zero bytes | count:u64 | capacity:u64 == 2*count | count * u16, byte = (e>>3)&0xFF
usage: scanstr.py BIN > out.tsv   (offset \t decoded)
"""
import struct, sys

d = open(sys.argv[1], 'rb').read()
n = len(d)
out = sys.stdout
found = 0
i = 0
Z = b'\0' * 16
while True:
    i = d.find(Z, i)
    if i < 0 or i + 0x20 > n:
        break
    if i % 8:
        i += 8 - (i % 8)
        continue
    cnt, cap = struct.unpack_from('<QQ', d, i + 0x10)
    if 0 < cnt <= 8192 and cap == cnt * 2 and i + 0x20 + cnt * 2 <= n:
        els = struct.unpack_from(f'<{cnt}H', d, i + 0x20)
        raw = bytes((e >> 3) & 0xFF for e in els)
        try:
            s = raw.decode('utf-8')
            ok = sum(c.isprintable() or c in '\n\t\r' for c in s) >= 0.9 * len(s)
        except UnicodeDecodeError:
            ok = False
        if ok:
            found += 1
            out.write(f'{i:#x}\t{s!r}\n')
            i += 0x20 + cnt * 2
            continue
    i += 8
print(f'# {found} strings', file=sys.stderr)
