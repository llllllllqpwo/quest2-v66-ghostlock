import sys, re
import v66dis as V
from capstone import *
addr = int(sys.argv[1],16); n = int(sys.argv[2],16); pat = sys.argv[3] if len(sys.argv)>3 else None
fo = V.KOFF + (addr - V.KBASE); code = V.d[fo:fo+n]
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
cnt=0
for ins in md.disasm(code, addr):
    s = f'+{ins.address-addr:04x} {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}'
    if pat is None or re.search(pat, s):
        print(s); cnt+=1
print('matched',cnt)