#!/usr/bin/env python3
"""Annotated arm64 disassembly for Arena binaries (objdump-based).
Annotates: bl/b targets -> imported symbol (via stubs+GOT binds, demangled) or local fn,
           adrp+add/ldr -> decrypted obfuscated string / C string / GOT bind symbol.
usage: adis.py BIN START END [--calls]    (--calls: only print call/branch + annotated lines)
Symbol maps are cached in $ARENA_CACHE (default: <repo>/.cache).
Decrypted strings are read from $ARENA_STRINGS (default: <repo>/data/strings).
"""
import os, pickle, re, struct, subprocess, sys

B, start, end = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
only_calls = '--calls' in sys.argv
name = os.path.basename(B)
here = os.path.dirname(os.path.abspath(__file__))
repo = os.path.dirname(here)
cache_dir = os.environ.get('ARENA_CACHE', os.path.join(repo, '.cache'))
os.makedirs(cache_dir, exist_ok=True)
cache = os.path.join(cache_dir, name + '.syms')
d = open(B, 'rb').read()
BASE = 0x100000000 if b'__PAGEZERO' in d[:4096] else 0
dec_dir = os.environ.get('ARENA_STRINGS', os.path.join(repo, 'data', 'strings'))

def demangle(names):
    if not names:
        return []
    out = subprocess.run(['xcrun', 'swift-demangle', '--compact'], input='\n'.join(names),
                         capture_output=True, text=True).stdout.splitlines()
    return out if len(out) == len(names) else names

if os.path.exists(cache):
    stubs, got, decs = pickle.load(open(cache, 'rb'))
else:
    fx = subprocess.run(['xcrun', 'dyld_info', '-fixups', B], capture_output=True, text=True).stdout
    got = {}
    for l in fx.splitlines():
        m = re.search(r'(0x[0-9A-F]+)\s+bind\s+(\S+)', l)
        if m:
            got[int(m.group(1), 16)] = m.group(2)
    keys = list(got)
    dm = demangle([got[k] for k in keys])
    got = dict(zip(keys, dm))
    ol = subprocess.run(['otool', '-l', B], capture_output=True, text=True).stdout.splitlines()
    stubs = {}
    for i, l in enumerate(ol):
        if 'sectname __stubs' in l:
            sa = int(ol[i + 2].split()[1], 16); ss = int(ol[i + 3].split()[1], 16)
            so = int(ol[i + 4].split()[1])
            for a in range(sa, sa + ss, 12):
                o = so + (a - sa)
                i0, i1 = struct.unpack_from('<II', d, o)
                if (i0 & 0x9F000000) != 0x90000000:
                    continue
                imm = ((i0 >> 29) & 3) | (((i0 >> 5) & 0x7FFFF) << 2)
                if imm & (1 << 20): imm -= 1 << 21
                g = (a & ~0xFFF) + (imm << 12) + ((i1 >> 10) & 0xFFF) * 8
                stubs[a] = got.get(g, f'stub@{g:#x}')
    decs = {}
    p = os.path.join(dec_dir, name + '.tsv')
    if os.path.exists(p):
        for l in open(p):
            a, s = l.rstrip('\n').split('\t', 1)
            decs[int(a, 16)] = s
    pickle.dump((stubs, got, decs), open(cache, 'wb'))

def cstr(a):
    if not (0 < a < len(d)):
        return None
    e = d.find(b'\0', a, a + 200)
    if e - a < 3:
        return None
    try:
        t = d[a:e].decode()
    except UnicodeDecodeError:
        return None
    return t if t.isprintable() else None

def short(s, n=150):
    return s if len(s) <= n else s[:n] + '…'

out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', f'--start-address={start:#x}',
                      f'--stop-address={end:#x}', B], capture_output=True, text=True).stdout
regs = {}
for line in out.splitlines():
    m = re.match(r'\s*([0-9a-f]+):\s+(\S+)\s*(.*)', line)
    if not m:
        continue
    a, op, args = int(m.group(1), 16), m.group(2), m.group(3)
    args = re.sub(r'\s*<[^>]*>', '', args)
    note = ''
    if op == 'adrp':
        r = re.match(r'(x\d+), (0x[0-9a-f]+)', args)
        if r: regs[r.group(1)] = int(r.group(2), 16)
    elif op == 'add':
        r = re.match(r'(x\d+), (x\d+), #(0x[0-9a-f]+|\d+)$', args)
        if r and r.group(2) in regs:
            t = regs.pop(r.group(2)) + int(r.group(3), 0)
            t0 = t - BASE
            if t0 in decs:
                note = f'STR {short(decs[t0])}'
            elif cstr(t0 + 0x20):
                note = f'cstr+20 "{short(cstr(t0 + 0x20))}"'
            elif cstr(t0):
                note = f'cstr "{short(cstr(t0))}"'
            else:
                note = f'-> {t:#x}'
    elif op in ('ldr',):
        r = re.match(r'(x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]', args)
        if r and r.group(2) in regs:
            t = regs.pop(r.group(2)) + int(r.group(3), 0)
            note = f'GOT {short(got[t], 120)}' if t in got else f'[{t:#x}]'
    elif op in ('bl', 'b'):
        r = re.match(r'(0x[0-9a-f]+)', args)
        if r:
            t = int(r.group(1), 16)
            if t in stubs:
                note = 'CALL ' + short(stubs[t], 160)
            elif op == 'bl':
                note = f'call sub_{t:x}'
    if only_calls and not note:
        continue
    print(f'{a:x}: {op:6} {args}' + (f'   ; {note}' if note else ''))
