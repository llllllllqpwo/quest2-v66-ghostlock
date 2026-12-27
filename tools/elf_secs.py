import os
import struct
p=os.environ.get('VMLINUX_ELF', 'vmlinux.elf')
d=open(p,'rb').read()
e_shoff=struct.unpack_from('<Q',d,0x28)[0]
e_shentsize,e_shnum,e_shstrndx=struct.unpack_from('<HHH',d,0x3a)
shstr_off=struct.unpack_from('<Q',d,e_shoff+e_shstrndx*e_shentsize+0x18)[0]
for i in range(e_shnum):
    off=e_shoff+i*e_shentsize
    name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',d,off)
    end=d.index(b'\0',shstr_off+name)
    nm=d[shstr_off+name:end].decode('latin1')
    print(i,repr(nm),typ,flags,hex(addr),hex(offset),hex(size))