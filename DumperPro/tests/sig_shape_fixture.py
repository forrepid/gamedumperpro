#!/usr/bin/env python3
# ============================================================================
# DumperPro - sig_shape_fixture.py
#
# Shape-validator (task 5 / roadmap 2.2) dogrulama fiksturu ureteci.
# Yalnizca Python stdlib. Sentetik UE bellek grafigini tasiyan minimal x64
# PE32+ dosyalari uretir; gercek SigFinder hatti (FindGNames kefi + NameArray
# FNamePool parse + SigFinder shape scan) bu PE'ler uzerinden tests/
# sig_shape_harness.cpp ile surulur.
#
# Bellek grafigi (main fixturu, tests/sig_shape_test.dll):
#   - FNamePool (NameArray pool modu; ilk girdi ANSI "None" cipasi):
#       21 isim: World/Level/GameEngine/Engine/GameInstance/Game + decoy'lar
#   - UObject grafi .data icinde (FileReader VA->RVA->file offset ile okur):
#       WorldClass(name "World", super=null)      <- UWorld nesnelerinin sinifi
#       LevelClass(name "Level")                  <- ULevel nesnelerinin sinifi
#       EngineClass(name "Engine")                <- super zincir cipasi
#       GameEngineClass(name "GameEngine", super=EngineClass)
#       GameInstanceClass(name "GameInstance")
#       PackageObj(name "Game")                   <- WorldA outer ucu
#       WorldA: class=WorldClass, outer=Package, slot+0x118 -> LevelA
#               3 oy (GWorld_ptr + decoy ref + LevelA outer alani)
#       WorldB: class=WorldClass, outer=null, slot penceresi bos -> Level
#               dogrulayicisinda elenir (oy kaybedemez, aday bile olamaz)
#       WorldC: class=WorldClass, outer=Package, slot+0x118 -> LevelC
#               2 oy -> WorldA'ya karsi oy kaybeden gercek aday
#       EngineA: class=GameEngineClass (super->"Engine"), 3 global + 1 outer oyu
#       InstanceA: class=GameInstanceClass, outer=EngineA (zincir makul), 1 oy
#   - GWorld/GEngine/GInstance benzeri global isaretciler .data sonunda
#
# Ikinci fixturu (tests/sig_shape_ambiguous.dll): 4 esit oy alan (3'er oy)
# "World" sinifi nesne, her biri Level slotlu -> FindGWorld belirsizlik
# uyarisiyla 0 donmeli. GameEngine/GameInstance objeleri yok -> 0.
#
# Ciktilar (bu dizin):
#   sig_shape_test.dll / sig_shape_test.layout
#   sig_shape_ambiguous.dll / sig_shape_ambiguous.layout
#
# Kullanim: python3 tests/sig_shape_fixture.py
# ============================================================================

import os
import struct

BASE = 0x180000000          # PE ImageBase (ModuleImage file modu bunu Base alir)
DATA_RVA = 0x2000           # .data sanal adresi
DATA_VS = 0x5000            # .data virtual size (DataSectionRanges icin >= 0x1000)
DATA_RAW = 0x2000           # .data raw boyutu (kalan kisim bss/sifir)
TEXT_RVA = 0x1000
SIZEOF_IMAGE = 0x7000
SIZEOF_HEADERS = 0x400

# ---- FNamePool isim havuzu (NameArray pool modu; UE4.21'de blockSize 0x10000,
#      entryAlign 2, lenShift 6 ile dogrulanir; ilk girdi "None" olmali) ----
NAMES = [
    "None", "ByteProperty", "BoolProperty", "IntProperty", "FloatProperty",
    "ObjectProperty", "NameProperty", "StructProperty", "ArrayProperty",
    "World", "Level", "GameEngine", "Engine", "GameInstance", "Game",
    "PersistentLevel", "TestWorld", "ContenderWorld", "DecoyWorld",
    "EntryLevel", "TrailingName",
]
NAME_IDX = {n: i for i, n in enumerate(NAMES)}

# ---- obje graf offsetleri (.data icinde; VA = BASE + DATA_RVA + off) ----
# UObject alanlari: +0x10 Class, +0x18 Name(i32 idx, i32 number), +0x20 Outer
# UStruct alanlari: +0x30 Super
POOL_HDR = 0x000
BLOCK0 = 0x020
CLS_WORLD = 0x460
CLS_LEVEL = 0x4A0
CLS_ENGINE = 0x4E0
CLS_GENGINE = 0x520
CLS_GINSTANCE = 0x560
PKG = 0x5A0
LEVEL_A = 0x5E0
LEVEL_C = 0x620
WORLD_A = 0x660     # 0x180'lik blok; slot +0x118 pencere icinde
WORLD_B = 0x7E0     # 0x180'lik blok; slot penceresi bos
WORLD_C = 0x960     # 0x180'lik blok; slot +0x118
ENGINE_A = 0xAE0
INSTANCE_A = 0xB20
GLOBALS = 0xB80

# ambiguity varyanti offsetleri
AMB_W = [0x4E0, 0x660, 0x7E0, 0x960]   # 4 x 0x180 blok
AMB_L = [0xAE0, 0xB20, 0xB60, 0xBA0]
AMB_GLOBALS = 0xBE0

WORLD_NAMES = ["TestWorld", "ContenderWorld", "DecoyWorld", "PersistentLevel"]
LEVEL_NAMES = ["PersistentLevel", "EntryLevel", "TrailingName", "TestWorld"]


def va(off):
    return BASE + DATA_RVA + off


class Image:
    def __init__(self):
        self.data = bytearray(DATA_RAW)

    def u64(self, off, v):
        struct.pack_into("<Q", self.data, off, v & 0xFFFFFFFFFFFFFFFF)

    def i32(self, off, v):
        struct.pack_into("<i", self.data, off, v)

    def u32(self, off, v):
        struct.pack_into("<I", self.data, off, v)

    def name_entry_at(self, off, idx):
        """FName dogrudan indeks+number cifti olarak yazilir (objNameOff)."""
        self.i32(off, idx)
        self.i32(off + 4, 0)

    def object(self, off, name_idx, cls_va=0, outer_va=0):
        """Minimal UObject: vtable=0, flags/index=0, Class/Name/Outer dolu."""
        self.u64(off + 0x00, 0)             # vtable (hicbir validator okumaz)
        self.u32(off + 0x08, 0)             # ObjectFlags
        self.u32(off + 0x0C, 0)             # InternalIndex
        self.u64(off + 0x10, cls_va)        # ClassPrivate
        self.name_entry_at(off + 0x18, name_idx)
        self.u64(off + 0x20, outer_va)      # OuterPrivate

    def klass(self, off, name_idx, super_va=0):
        """UClass benzeri obje: +0x30 Super (UStruct::Super = stSuperOff)."""
        self.object(off, name_idx, cls_va=0, outer_va=0)
        self.u64(off + 0x30, super_va)

    def write_name_pool(self):
        """FNamePool basligi + block0 (girdi header u16 = len<<6, wide=0,
        stride = AlignUp(2+len, 2)). Cursor tam girdi sonunu gosterir:
        ProbeFirstBlock 0x400'luk pencereyi sifir dolgu ile temiz gezer,
        TryInit tam yuruyusu cursor ile keser (21 isim)."""
        blob = bytearray()
        for n in NAMES:
            raw = n.encode("ascii")
            blob += struct.pack("<H", len(raw) << 6)
            blob += raw
            stride = (2 + len(raw) + 1) & ~1     # align 2
            blob += b"\x00" * (stride - 2 - len(raw))
        assert len(blob) < 0x400, "block0 girdileri probe penceresini asamaz"

        self.u64(POOL_HDR + 0x00, 0)             # locks
        self.u32(POOL_HDR + 0x08, 1)             # CurrentBlock
        self.u32(POOL_HDR + 0x0C, len(blob))     # CurrentByteCursor
        self.u64(POOL_HDR + 0x10, va(BLOCK0))    # Blocks[0]

        end = BLOCK0 + len(blob)
        self.data[BLOCK0:end] = blob
        assert end < 0x460
        # 0x460'a kadar sifir dolgu: probe penceresi (BLOCK0+0x400) sadece
        # girdiler + sifir "bos isim" icerir -> bad=0, count>=8


def build_pe(data_raw):
    """Minimal x64 PE32+ (DOS + NT + 2 bolum). Dosya duzeninde doner."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    nt = bytearray(0x18 + 0xF0)
    nt[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", nt, 4, 0x8664)     # machine AMD64
    struct.pack_into("<H", nt, 6, 2)          # numSections
    struct.pack_into("<H", nt, 20, 0xF0)      # sizeOfOptionalHeader
    struct.pack_into("<H", nt, 22, 0x2022)    # chars: DLL|EXEC_IMG|LARGE_ADR
    opt = 0x18
    struct.pack_into("<H", nt, opt + 0, 0x20B)        # PE32+
    nt[opt + 2] = 14                                   # linker major
    struct.pack_into("<I", nt, opt + 4, 0x200)        # SizeOfCode
    struct.pack_into("<I", nt, opt + 8, 0x2200)       # SizeOfInitializedData
    struct.pack_into("<I", nt, opt + 0x14, TEXT_RVA)  # BaseOfCode
    struct.pack_into("<Q", nt, opt + 0x18, BASE)      # ImageBase
    struct.pack_into("<I", nt, opt + 0x20, 0x1000)    # SectionAlignment
    struct.pack_into("<I", nt, opt + 0x24, 0x200)     # FileAlignment
    struct.pack_into("<H", nt, opt + 0x28, 6)         # OS major
    struct.pack_into("<H", nt, opt + 0x30, 6)         # Subsys major
    struct.pack_into("<I", nt, opt + 0x38, SIZEOF_IMAGE)
    struct.pack_into("<I", nt, opt + 0x3C, SIZEOF_HEADERS)
    struct.pack_into("<H", nt, opt + 0x44, 3)         # subsystem console
    struct.pack_into("<Q", nt, opt + 0x48, 0x100000)  # stack reserve
    struct.pack_into("<Q", nt, opt + 0x50, 0x1000)    # stack commit
    struct.pack_into("<Q", nt, opt + 0x58, 0x100000)  # heap reserve
    struct.pack_into("<Q", nt, opt + 0x60, 0x1000)    # heap commit
    struct.pack_into("<I", nt, opt + 0x6C, 16)        # NumberOfRvaAndSizes

    text = bytearray(0x200)                    # .text: kod yok, exec bayragi 1
    sec = bytearray(80)
    # .text: va 0x1000, vs 0x1000, raw 0x200 @ 0x400, code+exec+read
    sec[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", sec, 8, 0x1000, TEXT_RVA, 0x200, 0x400)
    struct.pack_into("<I", sec, 36, 0x60000020)
    # .data: va 0x2000, vs 0x5000, raw DATA_RAW @ 0x600, initdata+read+write
    sec[40:48] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", sec, 48, DATA_VS, DATA_RVA, DATA_RAW, 0x600)
    struct.pack_into("<I", sec, 76, 0xC0000040)

    hdr = bytearray(SIZEOF_HEADERS)
    hdr[0:0x80] = dos
    hdr[0x80:0x80 + len(nt)] = nt
    hdr[0x188:0x188 + 80] = sec

    text_pad = bytearray(0x200)
    out = bytearray()
    out += hdr                # 0x000..0x400
    out += text               # 0x400..0x600 (raw .text)
    out += data_raw           # 0x600..0x600+DATA_RAW (raw .data)
    assert len(out) == 0x600 + DATA_RAW
    return bytes(out)


def write_layout(path, base, gnames, gworld, gengine, ginstance):
    with open(path, "w", encoding="ascii") as f:
        f.write("image_base=0x%X\n" % base)
        f.write("gnames_va=0x%X\n" % gnames)
        f.write("gworld_va=0x%X\n" % gworld)
        f.write("gengine_va=0x%X\n" % gengine)
        f.write("ginstance_va=0x%X\n" % ginstance)


def gen_main(out_dir):
    im = Image()
    im.write_name_pool()

    # ---- sinif nesneleri (World UClass'inin Super'i UObject yakinidir: null) ----
    im.klass(CLS_WORLD, NAME_IDX["World"], super_va=0)
    im.klass(CLS_LEVEL, NAME_IDX["Level"], super_va=0)
    im.klass(CLS_ENGINE, NAME_IDX["Engine"], super_va=0)
    im.klass(CLS_GENGINE, NAME_IDX["GameEngine"], super_va=va(CLS_ENGINE))
    im.klass(CLS_GINSTANCE, NAME_IDX["GameInstance"], super_va=0)

    # ---- yardimci nesneler ----
    im.object(PKG, NAME_IDX["Game"], cls_va=0, outer_va=0)  # Class=0: taramalarda elenir
    im.object(LEVEL_A, NAME_IDX["PersistentLevel"], cls_va=va(CLS_LEVEL), outer_va=va(WORLD_A))
    im.object(LEVEL_C, NAME_IDX["EntryLevel"], cls_va=va(CLS_LEVEL), outer_va=va(WORLD_C))

    # ---- World nesneleri (0x180 blok: slot penceresi [0x28,0x180) kendi icinde) ----
    im.object(WORLD_A, NAME_IDX["TestWorld"], cls_va=va(CLS_WORLD), outer_va=va(PKG))
    im.u64(WORLD_A + 0x118, va(LEVEL_A))     # PersistentLevel slotu
    im.object(WORLD_B, NAME_IDX["DecoyWorld"], cls_va=va(CLS_WORLD), outer_va=0)
    # WorldB: slot penceresi tamamen sifir -> persistentLevel dogrulayicisi eler
    im.object(WORLD_C, NAME_IDX["ContenderWorld"], cls_va=va(CLS_WORLD), outer_va=va(PKG))
    im.u64(WORLD_C + 0x118, va(LEVEL_C))

    # ---- Engine + Instance ----
    im.object(ENGINE_A, NAME_IDX["GameEngine"], cls_va=va(CLS_GENGINE), outer_va=0)
    im.object(INSTANCE_A, NAME_IDX["GameInstance"], cls_va=va(CLS_GINSTANCE),
              outer_va=va(ENGINE_A))

    # ---- global isaretci slotlari (oylama bu qword'ler uzerinden) ----
    im.u64(GLOBALS + 0x00, va(WORLD_A))      # GWorld_ptr  (oy 1)
    im.u64(GLOBALS + 0x08, va(WORLD_A))      # decoy ref   (oy 2)
    im.u64(GLOBALS + 0x10, va(WORLD_B))      # decoy world ref (Level'siz -> elenir)
    im.u64(GLOBALS + 0x18, va(WORLD_C))      # contender ref (oy 1)
    im.u64(GLOBALS + 0x20, va(ENGINE_A))     # GEngine_ptr (oy 1)
    im.u64(GLOBALS + 0x28, va(ENGINE_A))     # engine ref 2
    im.u64(GLOBALS + 0x30, va(ENGINE_A))     # engine ref 3
    im.u64(GLOBALS + 0x38, va(INSTANCE_A))   # GInstance_ptr (tek oy; tek aday)

    dll = os.path.join(out_dir, "sig_shape_test.dll")
    lay = os.path.join(out_dir, "sig_shape_test.layout")
    with open(dll, "wb") as f:
        f.write(build_pe(bytes(im.data)))
    write_layout(lay, BASE, va(POOL_HDR), va(WORLD_A), va(ENGINE_A), va(INSTANCE_A))
    return dll, lay


def gen_ambiguous(out_dir):
    im = Image()
    im.write_name_pool()

    im.klass(CLS_WORLD, NAME_IDX["World"], super_va=0)
    im.klass(CLS_LEVEL, NAME_IDX["Level"], super_va=0)

    # 4 esit aday: her biri "World" sinifi + Level slotu + 2 global referans
    # (Level outer alanlariyla birlikte her adayin 3 oyu var -> tam esit)
    for i in range(4):
        w = AMB_W[i]
        l = AMB_L[i]
        im.object(w, NAME_IDX[WORLD_NAMES[i]], cls_va=va(CLS_WORLD), outer_va=0)
        im.u64(w + 0x118, va(l))
        im.object(l, NAME_IDX[LEVEL_NAMES[i]], cls_va=va(CLS_LEVEL), outer_va=va(w))

    for i in range(4):
        im.u64(AMB_GLOBALS + (2 * i) * 8, va(AMB_W[i]))
        im.u64(AMB_GLOBALS + (2 * i + 1) * 8, va(AMB_W[i]))

    dll = os.path.join(out_dir, "sig_shape_ambiguous.dll")
    lay = os.path.join(out_dir, "sig_shape_ambiguous.layout")
    with open(dll, "wb") as f:
        f.write(build_pe(bytes(im.data)))
    write_layout(lay, BASE, va(POOL_HDR), 0, 0, 0)
    return dll, lay


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    a, b = gen_main(here)
    c, d = gen_ambiguous(here)
    for p in (a, b, c, d):
        print("yazildi:", os.path.basename(p), os.path.getsize(p), "bayt")


if __name__ == "__main__":
    main()
