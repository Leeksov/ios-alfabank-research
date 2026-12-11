#!/usr/bin/env python3
"""Find BL/B call sites into [lo,hi) and function starts (LC_FUNCTION_STARTS) in an arm64 Mach-O.
usage: callers.py BIN LO HI           -> callsite -> target, with containing function start
       callers.py BIN --fn ADDR        -> containing function start/end
"""
import bisect, struct, subprocess, sys

B = sys.argv[1]
d = open(B, 'rb').read()
ol = subprocess.run(['otool', '-l', B], capture_output=True, text=True).stdout.splitlines()
tx = None; fs = None; base = 0
for i, l in enumerate(ol):
    if 'sectname __text' in l and tx is None:
        tx = (int(ol[i + 2].split()[1], 16), int(ol[i + 3].split()[1], 16), int(ol[i + 4].split()[1]))
    if 'LC_FUNCTION_STARTS' in l:
        fs = (int(ol[i + 2].split()[1]), int(ol[i + 3].split()[1]))
    if 'segname __TEXT' in l and not base:
        for k in range(i, i + 4):
            if 'vmaddr' in ol[k]:
                base = int(ol[k].split()[1], 16)
starts = []
o, n = fs
p = o; a = base
while p < o + n:
    v = 0; sh = 0
    while True:
        b = d[p]; p += 1
        v |= (b & 0x7F) << sh; sh += 7
        if not b & 0x80:
            break
    if v == 0:
        break
    a += v; starts.append(a)

def fn(x):
    i = bisect.bisect_right(starts, x) - 1
    return starts[i], (starts[i + 1] if i + 1 < len(starts) else None)

if sys.argv[2] == '--fn':
    s, e = fn(int(sys.argv[3], 16)); print(hex(s), hex(e)); sys.exit()
lo, hi = int(sys.argv[2], 16), int(sys.argv[3], 16)
addr, size, off = tx
words = struct.unpack_from(f'<{size // 4}I', d, off)
for k, w in enumerate(words):
    if (w & 0x7C000000) == 0x14000000:  # B / BL
        imm = w & 0x3FFFFFF
        if imm & (1 << 25): imm -= 1 << 26
        pc = addr + 4 * k; t = pc + imm * 4
        if lo <= t < hi and not (lo <= pc < hi):
            s, _ = fn(pc)
            print(f'{pc:#x} {"bl" if w >> 31 else "b "} {t:#x}  in fn {s:#x}')
