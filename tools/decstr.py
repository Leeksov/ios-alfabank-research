#!/usr/bin/env python3
"""Decrypt obfuscated Swift strings: static [UInt16] objects passed through a decoder
where byte = (elem >> 3) & 0xFF.  Finds call sites `bl DECODER` preceded by an
adrp/add pair loading the static object (swift_initStaticObject arg x1).
usage: decstr.py BIN DECODER_ADDR DIS_FILE   (DIS_FILE produced by wt.py dis)
       decstr.py BIN obj ADDR
"""
import re, struct, sys

B = sys.argv[1]
d = open(B, 'rb').read()

def decode_obj(a):
    cnt = struct.unpack_from('<Q', d, a + 0x10)[0]
    if not (0 < cnt < 4096):
        return None
    els = struct.unpack_from(f'<{cnt}H', d, a + 0x20)
    raw = bytes((e >> 3) & 0xFF for e in els)
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('latin-1') + '  [!utf8]'

if sys.argv[2] == 'obj':
    print(decode_obj(int(sys.argv[3], 16)))
    sys.exit()

dec = int(sys.argv[2], 16)
lines = open(sys.argv[3]).read().splitlines()
pat_bl = re.compile(rf'^\s*([0-9a-f]+):\s+bl\s+0x{dec:x}\b')
seen = []
for i, l in enumerate(lines):
    m = pat_bl.match(l)
    if not m:
        continue
    obj = None
    for j in range(i - 1, max(0, i - 12), -1):
        mm = re.search(r'add\s+x1, x1, #0x[0-9a-f]+\s+; -> (0x[0-9a-f]+)', lines[j])
        if mm:
            obj = int(mm.group(1), 16)
            break
    s = decode_obj(obj) if obj else None
    print(f'{m.group(1)}  obj={obj and hex(obj)}  {s!r}')
