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
shstr=secs[e_shstrndx]
def sname(n):
    end=d.index(b'\0',shstr['offset']+n); return d[shstr['offset']+n:end].decode('latin1')
for s in secs: s['nm']=sname(s['name'])
print([ (s['nm'],s['typ'],s['size']) for s in secs if s['typ']==2 or s['nm'] in ('.text','.rodata')][:10])
sy={}
for s in secs:
    if s['typ']==2:
        strtab=secs[s['link']]; n=s['size']//24
        for i in range(n):
            o=s['offset']+i*24
            name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',d,o)
            end=d.index(b'\0',strtab['offset']+name); nm=d[strtab['offset']+name:end].decode('latin1')
            sy.setdefault(nm,(val,size))
print('nsym',len(sy))
for pat in sys.argv[1:]:
    r=re.compile(pat)
    for nm,(v,sz) in sorted(sy.items(), key=lambda kv: kv[1][0]):
        if r.search(nm): print(f'{nm:48s} {v:#x} size={sz:#x}')