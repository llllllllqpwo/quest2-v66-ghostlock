import os
import struct, sys
from capstone import *

ELF = os.environ.get('VMLINUX_ELF', 'vmlinux.elf')
TEXT_BASE = 0xffffff8008080000

d = open(ELF, 'rb').read()
e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 0x3a)
secs = []
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', d, off)
    secs.append(dict(name=name, typ=typ, addr=addr, offset=offset, size=size, link=link))
shstr = secs[e_shstrndx]
def sname(n):
    end = d.index(b'\0', shstr['offset'] + n)
    return d[shstr['offset'] + n:end].decode('latin1')
for s in secs:
    s['nm'] = sname(s['name'])
ksec = next(s for s in secs if s['nm'] == '.kernel')
KBASE = ksec['addr']; KOFF = ksec['offset']; KSIZE = ksec['size']
symtab = next(s for s in secs if s['typ'] == 2)
strtab = secs[symtab['link']]
sy = {}
for i in range(symtab['size'] // 24):
    o = symtab['offset'] + i * 24
    name, info, other, shndx, val, size = struct.unpack_from('<IBBHQQ', d, o)
    end = d.index(b'\0', strtab['offset'] + name)
    nm = d[strtab['offset'] + name:end].decode('latin1')
    if nm not in sy:
        sy[nm] = val
addrs = sorted(set(v for v in sy.values() if KBASE <= v < KBASE + KSIZE))

def sym_at(addr):
    # nearest symbol <= addr
    lo, hi = 0, len(addrs) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if addrs[mid] <= addr:
            best = addrs[mid]; lo = mid + 1
        else:
            hi = mid - 1
    if best is None: return None, 0
    # find name
    for nm, v in sy.items():
        if v == best: return nm, best
    return '?', best

def dis(addr, nbytes, base_for_off=None):
    fo = KOFF + (addr - KBASE)
    code = d[fo:fo + nbytes]
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    for ins in md.disasm(code, addr):
        rel = ins.address - (base_for_off if base_for_off is not None else addr)
        grp = ''
        print(f'  +{rel:04x} {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}')
    return

if __name__ == '__main__':
    a = sys.argv[1]
    if a in sy:
        addr = sy[a]; label = a
    else:
        addr = int(a, 16); label, _ = sym_at(addr)
    nbytes = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x200
    print(f'=== {label} @ {addr:#x} (off {addr - TEXT_BASE:#x}) ===')
    dis(addr, nbytes, addr if a in sy else None)