#!/usr/bin/env python3
"""Decode Swift witness tables / functions in a chained-fixup arm64 Mach-O where VM == file offset.
usage: wt.py BIN table ADDR [N]      -> print decoded pointers of a witness table
       wt.py BIN dis ADDR [LEN]      -> disassemble with string annotations
"""
import re, struct, subprocess, sys

BIN = sys.argv[1]
data = open(BIN, 'rb').read()

def ptr(v):
    if v >> 63:
        return ('bind', v & 0xFFFFFF)
    return ('rebase', v & 0xFFFFFFFFF)

def cstr(a, maxlen=200):
    if a <= 0 or a >= len(data):
        return None
    end = data.find(b'\0', a, a + maxlen)
    if end <= a:
        return None
    s = data[a:end]
    try:
        t = s.decode('utf-8')
    except UnicodeDecodeError:
        return None
    if all(c.isprintable() or c in '\n\t' for c in t) and len(t) >= 2:
        return t
    return None

def swstr(a):
    if a + 16 > len(data):
        return None
    lo, hi = struct.unpack_from('<QQ', data, a)
    if hi >> 63 and (hi & 0x7FFFFFFFFFFF):  # large immortal: hi = 0x8000.. | (addr-0x20)
        t = (hi & 0xFFFFFFFFFFF) + 0x20
        s = cstr(t, 400)
        if s:
            return 'sw:' + s
    b = data[a:a+16]
    n = b[15] & 0x0F if (b[15] & 0xE0) == 0xE0 else None
    if n is not None and 0 < n <= 15:
        try:
            t = b[:n].decode()
            if t.isprintable():
                return 'sw:' + t
        except UnicodeDecodeError:
            pass
    return None

def table(addr, n):
    for i in range(n):
        v = struct.unpack_from('<Q', data, addr + 8 * i)[0]
        k, t = ptr(v)
        print(f'[{i:2}] {addr+8*i:#x}: {k} {t:#x}')

def dis(addr, length):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', f'--start-address={addr:#x}',
                          f'--stop-address={addr+length:#x}', BIN], capture_output=True, text=True).stdout
    regs = {}
    imm = {}
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(\S+)\s*(.*)', line)
        if not m:
            continue
        a, op, args = int(m.group(1), 16), m.group(2), m.group(3)
        note = ''
        r = re.match(r'(x\d+), #?(-?0x[0-9a-f]+|-?\d+)', args)
        if op == 'adrp' and r:
            regs[r.group(1)] = int(r.group(2), 0)  # objdump prints page addr
        elif op == 'add':
            r2 = re.match(r'(x\d+), (x\d+), #(0x[0-9a-f]+|\d+)', args)
            if r2 and r2.group(2) in regs:
                t = regs[r2.group(2)] + int(r2.group(3), 0)
                regs[r2.group(1)] = t
                s = cstr(t) or cstr(t + 0x20) or swstr(t)
                note = f'  ; -> {t:#x}' + (f' "{s}"' if s else '')
        elif op == 'ldr':
            r2 = re.match(r'(x\d+), \[(x\d+), #(0x[0-9a-f]+|\d+)\]', args)
            if r2 and r2.group(2) in regs:
                t = regs[r2.group(2)] + int(r2.group(3), 0)
                note = f'  ; [{t:#x}]'
        if op in ('mov', 'movz'):
            r2 = re.match(r'(x\d+), #(0x[0-9a-f]+|\d+)$', args)
            if r2:
                imm[r2.group(1)] = int(r2.group(2), 0)
        elif op == 'movk':
            r2 = re.match(r'(x\d+), #(0x[0-9a-f]+|\d+), lsl #(\d+)', args)
            if r2:
                v = imm.get(r2.group(1), 0)
                sh = int(r2.group(3))
                v = (v & ~(0xFFFF << sh)) | (int(r2.group(2), 0) << sh)
                imm[r2.group(1)] = v
                b = v.to_bytes(8, 'little').rstrip(b'\0')
                b = b.rstrip(b'\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef')
                if b and all(32 <= c < 127 for c in b):
                    note = f'  ; imm "{b.decode()}"'
        print(f'{line.strip()}{note}')

if __name__ == '__main__':
    mode, addr = sys.argv[2], int(sys.argv[3], 0)
    n = int(sys.argv[4], 0) if len(sys.argv) > 4 else None
    if mode == 'table':
        table(addr, n or 12)
    else:
        dis(addr, n or 0x200)
