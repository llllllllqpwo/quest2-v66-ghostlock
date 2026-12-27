import os
import struct
p=os.environ.get('VMLINUX_ELF', 'vmlinux.elf')
d=open(p,'rb').read(); KBASE=0xffffff8008080000; KOFF=0x1c0
def rd(va,n): return d[KOFF+(va-KBASE):KOFF+(va-KBASE)+n]
def u64(va): return struct.unpack('<Q',rd(va,8))[0]
it=0xffffff800953b300
print('init_task.stack(+0x60)=',hex(u64(it+0x60)))
print('init_task.real_cred(+0x7d8)=',hex(u64(it+0x7d8)))
print('init_task.cred(+0x7e0)=',hex(u64(it+0x7e0)))
print('init_task.comm(+0x7e8)=',rd(it+0x7e8,16))
print('init_cred uid/euid=',struct.unpack('<II',rd(0xffffff8009549c90+4,8)))
sec=0xffffff80097228f8
print('selinux_state first bytes:',rd(sec,16).hex())
print('kernel text base word? ',rd(KBASE,16).hex())