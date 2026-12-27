import struct, sys
from capstone import *
p=sys.argv[1]
d=open(p,'rb').read()
assert d[:4]==b'\x7fELF' and d[4]==2
e_shoff=struct.unpack_from('<Q',d,0x28)[0]
e_shentsize,e_shnum,e_shstrndx=struct.unpack_from('<HHH',d,0x3a)
secs=[]
for i in range(e_shnum):
    off=e_shoff+i*e_shentsize
    name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',d,off)
    secs.append(dict(name=name,typ=typ,flags=flags,addr=addr,offset=offset,size=size,link=link,entsize=entsize))
shstr=secs[e_shstrndx]
def sname(n):
    end=d.index(b'\0',shstr['offset']+n)
    return d[shstr['offset']+n:end].decode('latin1')
for s in secs: s['nm']=sname(s['name'])
sy=[]
for s in secs:
    if s['typ']==2: # SYMTAB
        strtab=secs[s['link']]
        n=s['size']//24
        for i in range(n):
            o=s['offset']+i*24
            name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',d,o)
            end=d.index(b'\0',strtab['offset']+name)
            nm=d[strtab['offset']+name:end].decode('latin1')
            sy.append((nm,val,size,info))
print('syms',len(sy))
keys=('main','poc','stage','stamp','edeadlk','chain','futex','pselect','waiter','stamp_route','stamp_')
for nm,val,size,info in sy:
    if any(k in nm.lower() for k in keys) and not nm.startswith(('__','_Z','pthread_','futex_wait','futex_lock','sys_','__arm')):
        print(f'{nm:50s} {val:#x} size={size:#x}')
# disassemble main if exists
main=[x for x in sy if x[0]=='main']
if main:
    val,size=main[0][1],main[0][2]
    # find section containing val
    for s in secs:
        if s['addr']<=val<s['addr']+s['size'] and s['typ']==1:
            fo=s['offset']+(val-s['addr']); code=d[fo:fo+min(size,0x800)]
            md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
            for ins in md.disasm(code,val):
                print(f'{ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}')
            break