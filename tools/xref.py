#!/usr/bin/env python3
"""Find code references (ADRP + ADD/LDR) to target addresses in an arm64 Mach-O
Works for frameworks (VM == file offset) and the main executable (VM == 0x100000000 + offset).
usage: xref.py BIN TARGET[-END] [TARGET ...]   -> prints code_addr target
The index is built once and cached in $ARENA_CACHE (default: <repo>/.cache).
"""
import os, pickle, struct, subprocess, sys

B = sys.argv[1]
d = open(B, 'rb').read()

def text_range():
    out = subprocess.run(['otool', '-l', B], capture_output=True, text=True).stdout.splitlines()
    base = None
    for i, l in enumerate(out):
        if 'segname __TEXT' in l and base is None:
            for k in range(i, i + 4):
                if 'vmaddr' in out[k]:
                    base = int(out[k].split()[1], 16)
        if 'sectname __text' in l:
            addr = int(out[i + 2].split()[1], 16); size = int(out[i + 3].split()[1], 16)
            off = int(out[i + 4].split()[1])
            return addr, size, off, base
    raise SystemExit('no __text')

cache_dir = os.environ.get('ARENA_CACHE', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.cache'))
os.makedirs(cache_dir, exist_ok=True)
cache = os.path.join(cache_dir, os.path.basename(B) + '.xidx')
if os.path.exists(cache):
    idx, base = pickle.load(open(cache, 'rb'))
else:
    addr, size, off, base = text_range()
    words = struct.unpack_from(f'<{size // 4}I', d, off)
    idx = {}
    last = {}  # reg -> (page, at)
    for n, w in enumerate(words):
        pc = addr + n * 4
        if (w & 0x9F000000) == 0x90000000:  # ADRP
            rd = w & 31
            imm = ((w >> 29) & 3) | (((w >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20): imm -= 1 << 21
            last[rd] = ((pc & ~0xFFF) + (imm << 12), n)
            continue
        if (w & 0xFF800000) == 0x91000000:  # ADD imm 64
            rn = (w >> 5) & 31; sh = (w >> 22) & 1
            if rn in last and n - last[rn][1] < 24:
                t = last[rn][0] + (((w >> 10) & 0xFFF) << (12 if sh else 0))
                idx.setdefault(t, []).append(pc)
            continue
        if (w & 0xFFC00000) == 0xF9400000:  # LDR x, [xn, #imm]
            rn = (w >> 5) & 31
            if rn in last and n - last[rn][1] < 24:
                t = last[rn][0] + ((w >> 10) & 0xFFF) * 8
                idx.setdefault(t, []).append(pc)
    pickle.dump((idx, base), open(cache, 'wb'))

for arg in sys.argv[2:]:
    if '-' in arg:
        lo, hi = (int(x, 16) for x in arg.split('-'))
    else:
        lo = hi = int(arg, 16)
    for t in sorted(k for k in idx if lo <= k <= hi):
        for pc in idx[t]:
            print(f'{pc:#x} -> {t:#x}')
