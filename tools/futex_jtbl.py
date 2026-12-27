import struct, sys
import v66dis as V
def rd32(addr):
    return struct.unpack_from('<i', V.d, V.KOFF + (addr - V.KBASE))[0]
def table(tbl, base, n):
    for i in range(n):
        off = rd32(tbl + 4*i)
        print(f'  [{i}] {base+off:#x}')
table(0xffffff8008ffb3d0, 0xffffff8008181ad4, 13)
print('--- second table 0x430 ---')
table(0xffffff8008ffb430, 0xffffff8008181b0c, 7)