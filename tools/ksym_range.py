import os
import struct, sys, re
p=os.environ.get('VMLINUX_ELF', 'vmlinux.elf')
d=open(p,'rb').read()
e_shoff=struct.unpack_from('<Q',d,0x28)[0]
e_shentsize,e_shnum,e_shstrndx=struct.unpack_from('<HHH',d,0x3a)
secs=[]
for i in range(e_shnum):
    off=e_shoff+i*e_shentsize
    name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',d,off)
    secs.append(dict(name=name,typ=typ,flags=flags,addr=addr,offset=offset,size=size,link=link))
symtab=next(s for s in secs if s['typ']==2); strtab=secs[symtab['link']]
lo=int(sys.argv[1],16); hi=int(sys.argv[2],16)
rows=[]
for i in range(symtab['size']//24):
    o=symtab['offset']+i*24
    name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',d,o)
    if lo<=val<hi:
        end=d.index(b'\0',strtab['offset']+name); nm=d[strtab['offset']+name:end].decode('latin1')
        rows.append((val,nm))
for v,n in sorted(rows): print(f'{v:#x} off={v-0xffffff8008080000:#x} {n}')