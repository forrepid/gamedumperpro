#!/usr/bin/env python3
# ============================================================================
# graph_fixture.py - cagri grafigi / akis izi harness icin sentetik fixture
#
# Uretilen dosyalar (tests/ altina):
#   graph_test.dll       : sentetik PE32+ x64 - .pdata + IAT importlar (kernel32:
#                          GetSystemTimeAsFileTime/CreateFileW/ExitProcess) +
#                          .rdata'da "C:\Games\data.pak" dizesi + imul (compute)
#   graph_test.dll.layout: key=hex satirlari (harness dogrulama adresleri)
#   graph_test.so        : sentetik ELF64 x86-64 - .dynsym (func1/func2/exit UND)
#                          + .plt + .rela.plt (GOT 0x3000 -> "exit") + .init_array
#                          + .rodata dizesi
#   graph_test.so.layout : ayni desen
#
# Desen: cdo_fixture.py ile ayni (python fixture uretir, C++ harness okur).
# Kullanim:
#   python3 tests/graph_fixture.py
#   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o \
#       build/graph_harness tests/graph_harness.cpp src/graph/CallGraph.cpp \
#       src/core/PEFile.cpp src/file/UniFormat.cpp src/file/MachO.cpp \
#       src/file/PakLister.cpp src/utils/Logger.cpp src/utils/Progress.cpp
#   ./build/graph_harness tests/graph_test.dll tests/graph_test.dll.layout \
#       tests/graph_test.so tests/graph_test.so.layout /tmp/graphharness
# ============================================================================
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def u64(v): return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)
def i32(v): return struct.pack("<i", v)

# ---------------------------------------------------------------------------
# PE32+ x64 fixture
# ---------------------------------------------------------------------------
IMG_BASE = 0x180000000
SEC_ALIGN = 0x1000
FILE_ALIGN = 0x200

# fonksiyon adresleri (RVA)
RVA_ENTRY = 0x1000
RVA_FA    = 0x1050
RVA_FB    = 0x10A0
RVA_FC    = 0x1100
RVA_STR   = 0x2000          # "C:\Games\data.pak"
RVA_DESC  = 0x2020          # import descriptor
# 0x2034..0x2047: null descriptor (TAMAMEN sifir kalmali - dll adi SONRA)
RVA_DLLNM = 0x2048          # "kernel32.dll"
RVA_N1    = 0x2058          # hint+name GetSystemTimeAsFileTime (2+23+1=26 B)
RVA_N2    = 0x2072          # hint+name CreateFileW (2+11+1=14 B)
RVA_N3    = 0x2080          # hint+name ExitProcess (2+11+1=14 B)
RVA_INT   = 0x20A0          # OriginalFirstThunk array
RVA_IAT   = 0x20C0          # FirstThunk array (slot0=0x20C0, slot1=0x20C8, slot2=0x20D0)
RVA_PDATA = 0x3000

def rel32(site_end, target):
    return i32(target - site_end)

def build_pe_text():
    # govde 0xCC ile baslar; put() yalnizca komut baytlarini yazar (rel32
    # icindeki 00 baytlari korunur - eski blanket-CC dolgu hatasi duzeltildi)
    b = bytearray(b"\xCC" * 0x300)
    def put(rva, data):
        off = rva - 0x1000
        b[off:off + len(data)] = data
    # entry: mov [rsp+8],rbx; sub rsp,0x20; call f_a; call [iat0]; mov rax,[rip->str];
    #        add rsp,0x20; ret
    put(RVA_ENTRY, bytes([
        0x48, 0x89, 0x5C, 0x24, 0x08,
        0x48, 0x83, 0xEC, 0x20,
        0xE8]) + rel32(RVA_ENTRY + 9 + 5, RVA_FA) + bytes([
        0xFF, 0x15]) + rel32(RVA_ENTRY + 14 + 6, RVA_IAT + 0) + bytes([
        0x48, 0x8B, 0x05]) + rel32(RVA_ENTRY + 20 + 7, RVA_STR) + bytes([
        0x48, 0x83, 0xC4, 0x20,
        0xC3]) )
    # f_a: prologue; call f_b; call f_c; epilogue
    put(RVA_FA, bytes([
        0x48, 0x89, 0x5C, 0x24, 0x08,
        0x48, 0x83, 0xEC, 0x20,
        0xE8]) + rel32(RVA_FA + 9 + 5, RVA_FB) + bytes([
        0xE8]) + rel32(RVA_FA + 14 + 5, RVA_FC) + bytes([
        0x48, 0x83, 0xC4, 0x20,
        0xC3]) )
    # f_b: lea rax,[rip->str]; call [iat1 CreateFileW]; imul x2 (compute); ret
    put(RVA_FB, bytes([
        0x48, 0x8D, 0x05]) + rel32(RVA_FB + 3 + 4, RVA_STR) + bytes([
        0xFF, 0x15]) + rel32(RVA_FB + 7 + 6, RVA_IAT + 8) + bytes([
        0x69, 0xC0, 0x05, 0x00, 0x00, 0x00,
        0x6B, 0xC9, 0x03,
        0xC3]) )
    # f_c: sub rsp,0x28; call [iat2 ExitProcess]; xor eax,eax; add; ret
    put(RVA_FC, bytes([
        0x48, 0x83, 0xEC, 0x28,
        0xFF, 0x15]) + rel32(RVA_FC + 4 + 6, RVA_IAT + 16) + bytes([
        0x31, 0xC0,
        0x48, 0x83, 0xC4, 0x28,
        0xC3]) )
    return bytes(b)

def build_pe_rdata():
    b = bytearray(0x300)
    def put(rva, data):
        off = rva - 0x2000
        b[off:off + len(data)] = data
    put(RVA_STR, b"C:\\Games\\data.pak\x00")
    put(RVA_DESC, u32(RVA_INT) + u32(0) + u32(0) + u32(RVA_DLLNM) + u32(RVA_IAT))
    put(RVA_DESC + 20, u32(0) * 5)          # null terminator descriptor (0x2034..0x2047 sifir)
    put(RVA_DLLNM, b"kernel32.dll\x00")
    put(RVA_N1, b"\x00\x00" + b"GetSystemTimeAsFileTime\x00")
    put(RVA_N2, b"\x00\x00" + b"CreateFileW\x00")
    put(RVA_N3, b"\x00\x00" + b"ExitProcess\x00")
    put(RVA_INT, u64(RVA_N1) + u64(RVA_N2) + u64(RVA_N3) + u64(0))
    put(RVA_IAT, u64(RVA_N1) + u64(RVA_N2) + u64(RVA_N3) + u64(0))
    return bytes(b)

def build_pe_pdata():
    entries = [
        (RVA_ENTRY, 0x1040),
        (RVA_FA, RVA_FB),
        (RVA_FB, RVA_FC),
        (RVA_FC, 0x1130),
    ]
    b = b"".join(u32(b_) + u32(e) + u32(0) for (b_, e) in entries)
    return b

def build_pe():
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = u32(0x80)
    pe = bytearray()
    pe += dos
    pe += b"PE\x00\x00"
    # COFF (peOff+4): machine(u16), numSections, time, symPtr, numSym, sizeOpt, chars
    coff = u16(0x8664) + u16(3) + u32(0) + u32(0) + u32(0) + u16(240) + u16(0x22)
    pe += coff  # 0x84..0x98
    # optional header PE32+ (240 B)
    opt = bytearray(240)
    opt[0:2] = u16(0x20B)
    opt[16:20] = u32(RVA_ENTRY)          # AddressOfEntryPoint
    opt[24:32] = u64(IMG_BASE)           # ImageBase
    opt[32:36] = u32(SEC_ALIGN)
    opt[36:40] = u32(FILE_ALIGN)
    opt[56:60] = u32(0x4000)             # SizeOfImage
    opt[60:64] = u32(0x200)              # SizeOfHeaders
    opt[108:112] = u32(16)               # NumberOfRvaAndSizes
    dirs = [(0, 0)] * 16
    dirs[1] = (RVA_DESC, 0x28)           # import
    dirs[3] = (RVA_PDATA, 4 * 12)        # exception
    for i, (rva, sz) in enumerate(dirs):
        opt[112 + i * 8:112 + i * 8 + 4] = u32(rva)
        opt[112 + i * 8 + 4:112 + i * 8 + 8] = u32(sz)
    pe += bytes(opt)
    # section table
    def sec(name, vs, va, rawsz, rawoff, chars):
        return (name.ljust(8, b"\x00")[:8] + u32(vs) + u32(va) + u32(rawsz) +
                u32(rawoff) + u32(0) + u32(0) + u16(0) + u16(0) + u32(chars))
    pe += sec(b".text", 0x300, 0x1000, 0x300, 0x400, 0x60000020)
    pe += sec(b".rdata", 0x300, 0x2000, 0x300, 0x700, 0x40000040)
    pe += sec(b".pdata", 0x40, 0x3000, 0x40, 0xA00, 0x40000040)
    # raw data
    pe = bytearray(pe)
    pe += bytearray(0x400 - len(pe))     # pad to 0x400
    pe += build_pe_text()
    pe += bytearray(0x700 - len(pe))
    pe += build_pe_rdata()
    pe += bytearray(0xA00 - len(pe))
    pe += build_pe_pdata()
    pe += bytearray(0xB00 - len(pe))
    return bytes(pe)

def u16(v): return struct.pack("<H", v & 0xFFFF)

def write_pe():
    path = os.path.join(HERE, "graph_test.dll")
    with open(path, "wb") as f:
        f.write(build_pe())
    layout = "\n".join([
        f"entry_rva=0x{RVA_ENTRY:X}",
        f"fa_rva=0x{RVA_FA:X}",
        f"fb_rva=0x{RVA_FB:X}",
        f"fc_rva=0x{RVA_FC:X}",
        f"iat0_rva=0x{RVA_IAT:X}",
        f"iat1_rva=0x{RVA_IAT + 8:X}",
        f"iat2_rva=0x{RVA_IAT + 16:X}",
        f"str_rva=0x{RVA_STR:X}",
        "image_base=0x180000000",
        "api0=kernel32.dll!GetSystemTimeAsFileTime",
        "api1=kernel32.dll!CreateFileW",
        "api2=kernel32.dll!ExitProcess",
        "str_text=C:\\Games\\data.pak",
    ]) + "\n"
    with open(os.path.join(HERE, "graph_test.dll.layout"), "w") as f:
        f.write(layout)
    return path

# ---------------------------------------------------------------------------
# ELF64 x86-64 fixture
# ---------------------------------------------------------------------------
ETXT_OFF = 0x100; ETXT_ADDR = 0x1000
E_FUNC1 = 0x1010; E_FUNC2 = 0x1040
EPLT_OFF = 0x200; EPLT_ADDR = 0x2000     # PLT0 @0x2000, plt:exit @0x2020
EGOT_OFF = 0x300; EGOT_ADDR = 0x3000     # GOT[0..2]
EDYNSYM_OFF = 0x400
EDYNSTR_OFF = 0x460
ERELA_OFF = 0x4E0
EINIT_OFF = 0x500; EINIT_ADDR = 0x4000
ERO_OFF = 0x510; ERO_ADDR = 0x5000
ESHSTR_OFF = 0x540
ESH_OFF = 0x600

def build_elf():
    img = bytearray(0x800)
    img[0:4] = b"\x7fELF"
    img[4] = 2          # 64-bit
    img[5] = 1          # LE
    img[6] = 1          # EV_CURRENT
    img[16:18] = u16(2)     # ET_EXEC? DYN=3; EXEC=2 (entry testi icin EXEC)
    img[18:20] = u16(62)    # x86-64
    img[24:32] = u64(E_FUNC1)   # e_entry
    img[0x20:0x28] = u64(0)     # e_phoff
    img[0x28:0x30] = u64(ESH_OFF)  # e_shoff
    img[0x36:0x38] = u16(64)    # e_ehsize
    img[0x3A:0x3C] = u16(64)    # e_shentsize
    img[0x3C:0x3E] = u16(10)    # e_shnum
    img[0x3E:0x40] = u16(9)     # e_shstrndx

    # .text: func1 (VA 0x1010 -> dosya 0x110): call func2; call plt:exit; ret
    # DIKKAT: VA -> dosya ofset cevirisi zorunlu (ETXT_OFF + (VA - ETXT_ADDR))
    t = ETXT_OFF + (E_FUNC1 - ETXT_ADDR)
    img[t:t + 5] = b"\x48\x89\x5C\x24\x08"
    img[t + 5:t + 10] = b"\xE8" + rel32(E_FUNC1 + 10, E_FUNC2)
    img[t + 10:t + 16] = b"\xE8" + rel32(E_FUNC1 + 15, EPLT_ADDR + 16)   # site_end=E_FUNC1+15; hedef plt:exit (PLT0 degil)
    img[t + 16:t + 17] = b"\xC3"
    # func2: lea rax,[rip -> .rodata "/tmp/x.dat"]; ret
    img[ETXT_OFF + (E_FUNC2 - ETXT_ADDR):ETXT_OFF + (E_FUNC2 - ETXT_ADDR) + 7] = \
        b"\x48\x8D\x05" + rel32(E_FUNC2 + 7, ERO_ADDR)
    img[ETXT_OFF + (E_FUNC2 - ETXT_ADDR) + 7] = 0xC3

    # .plt: PLT0 (push [got+8]; jmp [got+16]); plt:exit (jmp [got 0x3000]; push 0; jmp PLT0)
    p = EPLT_OFF
    img[p:p + 6] = b"\xFF\x35" + i32(EGOT_ADDR + 8 - (EPLT_ADDR + 6))
    img[p + 6:p + 12] = b"\xFF\x25" + i32(EGOT_ADDR + 16 - (EPLT_ADDR + 12))
    img[p + 12:p + 16] = b"\x90" * 4
    pe_ = EPLT_OFF + 16
    img[pe_:pe_ + 6] = b"\xFF\x25" + i32(EGOT_ADDR - (EPLT_ADDR + 16 + 6))
    img[pe_ + 6:pe_ + 11] = b"\x68" + u32(0)     # push reloc index 0
    img[pe_ + 11:pe_ + 16] = b"\xE9" + i32(EPLT_ADDR - (EPLT_ADDR + 16 + 16))

    # .got.plt: [0] = _DYNAMIC (0), [1] = 0, [2] = 0; 0x3000 = got entry for exit
    img[EGOT_OFF:EGOT_OFF + 24] = u64(0) * 3

    # .dynstr: "\0func1\0exit\0func2\0"
    ds = b"\x00" + b"func1\x00" + b"exit\x00" + b"func2\x00"
    img[EDYNSTR_OFF:EDYNSTR_OFF + len(ds)] = ds
    # offsets: func1=1, exit=7, func2=12
    # .dynsym: null, func1 (FUNC, GLOBAL, value E_FUNC1, size 0x30), exit (FUNC, GLOBAL, value 0 UND), func2 (FUNC, value E_FUNC2)
    def sym(nameoff, info, value, size):
        return u32(nameoff) + bytes([info, 0]) + u16(0) + u64(value) + u64(size)
    img[EDYNSYM_OFF:EDYNSYM_OFF + 24] = sym(0, 0, 0, 0)
    img[EDYNSYM_OFF + 24:EDYNSYM_OFF + 48] = sym(1, 0x12, E_FUNC1, 0x30)     # GLOBAL FUNC
    img[EDYNSYM_OFF + 48:EDYNSYM_OFF + 72] = sym(7, 0x12, 0, 0)              # exit UND
    img[EDYNSYM_OFF + 72:EDYNSYM_OFF + 96] = sym(12, 0x12, E_FUNC2, 8)

    # .rela.plt: 1 entry: r_offset=EGOT_ADDR, r_info=(2<<32)|7, addend 0
    img[ERELA_OFF:ERELA_OFF + 24] = u64(EGOT_ADDR) + u64((2 << 32) | 7) + u64(0)

    # .init_array: [E_FUNC2]
    img[EINIT_OFF:EINIT_OFF + 8] = u64(E_FUNC2)

    # .rodata: "/tmp/x.dat\0"
    ro = b"/tmp/x.dat\x00"
    img[ERO_OFF:ERO_OFF + len(ro)] = ro

    # .shstrtab (offsetleri programatik hesapla - elle sayim hatasinin onunesi)
    names = [b"", b".text", b".plt", b".got.plt", b".dynsym", b".dynstr",
             b".rela.plt", b".init_array", b".rodata", b".shstrtab"]
    sh = b"\x00"
    soffs = [0]
    for n in names[1:]:
        soffs.append(len(sh))
        sh += n + b"\x00"
    N_TEXT, N_PLT, N_GOTPLT, N_DYNSYM, N_DYNSTR, N_RELA, N_INIT, N_RO, N_SHSTR = soffs[1:]
    img[ESHSTR_OFF:ESHSTR_OFF + len(sh)] = sh

    def shdr(name, typ, flags, addr, off, size):
        # ELF64 shdr: name(4) type(4) flags(8!) addr(8) off(8) size(8) link(4) info(4)
        #              addralign(8) entsize(8) = 64 B
        return u32(name) + u32(typ) + u64(flags) + u64(addr) + u64(off) + u64(size) + \
               u32(0) + u32(0) + u64(8) + u64(0)
    hdrs = b""
    hdrs += shdr(0, 0, 0, 0, 0, 0)
    hdrs += shdr(N_TEXT, 1, 0x2 | 0x4, ETXT_ADDR, ETXT_OFF, 0x80)        # .text ALLOC|EXEC
    hdrs += shdr(N_PLT, 1, 0x2 | 0x4, EPLT_ADDR, EPLT_OFF, 0x20)        # .plt
    hdrs += shdr(N_GOTPLT, 1, 0x2 | 0x1, EGOT_ADDR, EGOT_OFF, 0x18)       # .got.plt ALLOC|WRITE
    hdrs += shdr(N_DYNSYM, 11, 0x2, 0, EDYNSYM_OFF, 96)                   # .dynsym DYNSYM
    hdrs += shdr(N_DYNSTR, 3, 0x2, 0, EDYNSTR_OFF, len(ds))               # .dynstr
    hdrs += shdr(N_RELA, 4, 0x2, 0, ERELA_OFF, 24)                      # .rela.plt RELA
    hdrs += shdr(N_INIT, 14, 0x2 | 0x1, EINIT_ADDR, EINIT_OFF, 8)       # .init_array
    hdrs += shdr(N_RO, 1, 0x2, ERO_ADDR, ERO_OFF, len(ro))            # .rodata
    hdrs += shdr(N_SHSTR, 3, 0, 0, ESHSTR_OFF, len(sh))                  # .shstrtab
    img[ESH_OFF:ESH_OFF + len(hdrs)] = hdrs
    return bytes(img)

def write_elf():
    path = os.path.join(HERE, "graph_test.so")
    with open(path, "wb") as f:
        f.write(build_elf())
    layout = "\n".join([
        f"func1_va=0x{E_FUNC1:X}",
        f"func2_va=0x{E_FUNC2:X}",
        f"plt_exit_va=0x{EPLT_ADDR + 16:X}",
        f"init_va=0x{E_FUNC2:X}",
        f"str_va=0x{ERO_ADDR:X}",
        "api_exit=exit",
        "str_text=/tmp/x.dat",
    ]) + "\n"
    with open(os.path.join(HERE, "graph_test.so.layout"), "w") as f:
        f.write(layout)
    return path

if __name__ == "__main__":
    p1 = write_pe()
    p2 = write_elf()
    print(f"PE fixture : {p1} ({os.path.getsize(p1)} B) + layout")
    print(f"ELF fixture: {p2} ({os.path.getsize(p2)} B) + layout")
