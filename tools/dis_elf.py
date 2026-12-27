import struct, sys
from capstone import *
p=sys.argv[1]; targets=sys.argv[2:]
d=open(p,'rb').read()
e_shoff=struct.unpack_from('<Q',d,0x28)[0]
e_shentsize,e_shnum,e_shstrndx=struct.unpack_from('<HHH',d,0x3a)
secs=[]
for i in range(e_shnum):
    off=e_shoff+i*e_shentsize
    name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',d,off)
    secs.append(dict(name=name,typ=typ,flags=flags,addr=addr,offset=offset,size=size,link=link))
shstr=secs[e_shstrndx]
def sname(n):
    end=d.index(b'\0',shstr['offset']+n); return d[shstr['offset']+n:end].decode('latin1')
for s in secs: s['nm']=sname(s['name'])
sy={}
for s in secs:
    if s['typ']==2:
        strtab=secs[s['link']]; n=s['size']//24
        for i in range(n):
            o=s['offset']+i*24
            name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',d,o)
            end=d.index(b'\0',strtab['offset']+name); nm=d[strtab['offset']+name:end].decode('latin1')
            sy[nm]=(val,size)
if not targets:
    # list all symbols from poc.c, i.e. between _start_main and 0x220000 roughly, excluding libc-known prefixes
    for nm,(val,size) in sorted(sy.items(), key=lambda kv: kv[1][0]):
        if 0x219000 <= val < 0x21c000:
            print(f'{val:#x} {size:#x} {nm}')
    sys.exit()
for t in targets:
    val,size = sy[t] if t in sy else (int(t,16), 0)
    if not size:
        # find next symbol to bound
        nxt=min([v for v,s in sy.values() if v>val] or [val+0x200])
        size=min(nxt-val,0x300)
    for s in secs:
        if s['addr']<=val<s['addr']+s['size'] and s['typ']==1:
            fo=s['offset']+(val-s['addr']); code=d[fo:fo+size]
            print(f'=== {t} @ {val:#x} size {size:#x}')
            md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
            for ins in md.disasm(code,val):
                print(f'{ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}')
            break