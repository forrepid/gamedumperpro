#!/usr/bin/env python3
# ============================================================================
# DumperPro - bp_fixture.py
#
# Blueprint yuzey taramasi (BpScanner) dogrulama fiksturu ureteci
# (task 7 / roadmap 2.2 - REFERENCES 12.5 shallow pass). cdo_fixture.py ile
# ayni kalibi izler: yalnizca Python stdlib, minimal x64 PE32+ dosyasi +
# layout dosyasi. Gercek hattin bilesenleri (FileReader -> ModuleImage ->
# NameArray FNamePool parse -> ObjectArray GObjects parse -> BpScanner ->
# SDKGenerator) bu PE uzerinden tests/bp_harness.cpp ile surulur.
#
# Bellek grafigi (.data icinde; VA = BASE + DATA_RVA + off):
#   - FNamePool (pool modu, ilk girdi ANSI "None"): 15 isim
#   - FUObjectArray global + chunk tablosu + chunk (14 obje, stride 0x18,
#     chunk size 10240 -> numC=maxC=1); ObjectArray::TryInit ile parse edilir
#   - UClass nesneleri (FField modeli, UE4.25+ layout):
#       MetaClass    ("Class", Class=self)        UClass-of-UClass cipasi
#       FuncClass    ("Function", Class=Meta)     UFunction cipasi
#       PackageObj   ("TestPaketi")               paket ucu (outer hedefi)
#       BP_Widget_C  (Class=Meta, outer=Pkg)      BP URETIMLI sinif:
#                     ClassFlags @0x78 = 0x00040800 (CompiledFromBlueprint
#                     0x00040000 + ReplicationDataIsSetUp 0x00000800),
#                     Children zincirinde 4 UFunction:
#                       Uygula     = FUNC_BlueprintCallable | FUNC_Public
#                       Puan       = FUNC_BlueprintPure     | FUNC_Public
#                       Tetikle    = FUNC_BlueprintEvent    | FUNC_Public
#                       NatifVurus = FUNC_BlueprintCallable | FUNC_Native
#       NativeWidget (Class=Meta, outer=Pkg)      NORMAL motor sinifi:
#                     ClassFlags @0x78 = 0x00000180 (Native|NoExport;
#                     CompiledFromBlueprint YOK), 2 fonksiyonu da BP flag'siz
#       FakeSuffix_C (Class=Meta, outer=Pkg)      AD SON EKI KANITI TESTI:
#                     ad "_C" ile biter AMA ClassFlags'te BP biti YOK ->
#                     RAPORLANMAMALI (isim tek basina tespit degildir)
#       HeaderDecoy_C(Class=Meta, outer=Pkg)      BICIM TARAMASI SINIR TESTI:
#                     UObject basligindaki InternalIndex (+0x0C) u32'si
#                     0x00040000 icerir; tarama basligi (0x00-0x2F)
#                     atlamali -> RAPORLANMAMALI
#   - UFunction nesneleri: Class=FuncClass, Next zinciri +0x28, flags u32
#     +0x3C (fnFlagsOff); Flag degerleri Dumper-7 Enums.h dogrulamali:
#       FUNC_BlueprintCallable 0x04000000, FUNC_BlueprintEvent  0x08000000,
#       FUNC_BlueprintPure     0x10000000, FUNC_Native          0x00000400,
#       FUNC_Public            0x00020000, FUNC_Final           0x00000001
#
# Ciktilar (bu dizin):
#   bp_test.dll / bp_test.layout
#
# Kullanim: python3 tests/bp_fixture.py
# ============================================================================

import os
import struct

BASE = 0x180000000          # PE ImageBase (ModuleImage file modu bunu Base alir)
DATA_RVA = 0x2000           # .data sanal adresi
DATA_VS = 0x5000            # .data virtual size
DATA_RAW = 0x5000           # .data raw boyutu (tam esleme: tum .data dosyada)
TEXT_RVA = 0x1000
SIZEOF_IMAGE = 0x7000
SIZEOF_HEADERS = 0x400

# ---- FNamePool isim havuzu (pool modu; ilk girdi ANSI "None" olmali) --------
NAMES = [
    "None",             # 0
    "Class",            # 1
    "Function",         # 2
    "TestPaketi",       # 3
    "BP_Widget_C",      # 4
    "NativeWidget",     # 5
    "FakeSuffix_C",     # 6
    "HeaderDecoy_C",    # 7
    "Uygula",           # 8   (BlueprintCallable)
    "Puan",             # 9   (BlueprintPure)
    "Tetikle",          # 10  (BlueprintEvent)
    "NatifVurus",       # 11  (BlueprintCallable + Native)
    "NormalBir",        # 12  (Native)
    "NormalIki",        # 13  (Final + Native)
    "SahteFonk",        # 14  (FakeSuffix_C fonksiyonu)
    # --- NameArray kMinNamesValid=16 esigi icin ek isimler ---
    "CoreUObject",      # 15
    "UObject",          # 16
    "Engine",           # 17
    "GameEngine",       # 18
    "GameInstance",     # 19
    "World",            # 20
    "Level",            # 21
    "Actor",            # 22
    "Pawn",             # 23
    "DecoyAlpha",       # 24
    "DecoyBeta",        # 25
    "DecoyGamma",       # 26
    "WidgetBlueprint",  # 27
    "BlueprintCore",    # 28
    "KismetSystem",     # 29
    "UserWidget",       # 30
    "Package",          # 31 (UPackage UClass'i - PKG'nin sinifi)
]
NAME_IDX = {n: i for i, n in enumerate(NAMES)}

# ---- EFunctionFlags / EClassFlags (Dumper-7 Enums.h dogrulamali) ------------
FUNC_Final = 0x00000001
FUNC_Native = 0x00000400
FUNC_Public = 0x00020000
FUNC_BlueprintCallable = 0x04000000
FUNC_BlueprintEvent = 0x08000000
FUNC_BlueprintPure = 0x10000000

CLASS_ReplicationDataIsSetUp = 0x00000800
CLASS_Native = 0x00000080
CLASS_NoExport = 0x00000100
CLASS_CompiledFromBlueprint = 0x00040000

# ---- obje graf offsetleri (.data icinde) ------------------------------------
# UObject alanlari : +0x08 Flags, +0x0C InternalIndex, +0x10 Class,
#                    +0x18 Name(i32,i32), +0x20 Outer
# UField alani     : +0x28 Next
# UFunction alani  : +0x3C FunctionFlags (fnFlagsOff = 0x3C)
# UStruct alanlari : +0x30 Super, +0x38 Children, +0x40 ChildProperties,
#                    +0x48 PropertiesSize (u32)
# UClass alani     : +0x78 ClassFlags (UE4.25+/UE5 x64 yerlesimi; BpScanner
#                    bicim taramasi bu ofseti 0x30..0x100 arasinda arar)

POOL_HDR = 0x000
BLOCK0 = 0x020
GOBJ = 0x420             # FUObjectArray global (0x28 bayt)
CHUNK_TABLE = 0x460      # 1 qword
CHUNK = 0x480            # 14 x 0x18 FUObjectItem
PKG = 0x600
PKGMETA = 0x640          # "Package" UClass'i (PKG'nin sinifi; IsType("Class")
                         # False olmali - yoksa paket de sinif sanilir)
META_CLASS = 0x700       # "Class" UClass'i (klass yazimi 0x778'e kadar)
FUNC_CLASS = 0x880       # "Function" UClass'i (0x8F8'e kadar)
BP_CLASS = 0xB00         # BP_Widget_C (0xB78'e kadar)
BP_FN0 = 0x780           # Uygula  (ufunc 0x40 bayt yazar: 0x7C0'ye kadar)
BP_FN1 = 0x7C0           # Puan   (0x800'e kadar)
BP_FN2 = 0x800           # Tetikle (0x840'e kadar)
BP_FN3 = 0x840           # NatifVurus (0x880'e kadar)
NATIVE_CLASS = 0xA00     # NativeWidget (0xA78'e kadar)
NAT_FN0 = 0x900          # NormalBir (FUNC penceresinde; flag bit18'siz)
NAT_FN1 = 0x940          # NormalIki (0x980'e kadar)
FAKE_CLASS = 0xC00       # FakeSuffix_C (0xC78'e kadar)
FAKE_FN = 0xD00          # SahteFonk (FAKE penceresi 0xD00'de biter)
DECOY_CLASS = 0xE00      # HeaderDecoy_C (0xE78'e kadar)

# Not: UClass ClassFlags bicim taramasi [cls+0x30, cls+0x100) penceresini
# tarar. UClass'lar arasinda >= 0x100 mesafe: bir sinifin class_flags u32'si
# baska sinifin penceresine denk gelmez. ufunc nesneleri 0x40 aralikla
# yazilir (0x28'lik UObject + next + flags). Fonksiyon flag degerleri
# (0x0402xxxx/0x1002xxxx/0x000204xx) bit 0x00040000 icermedigi icin sinif
# pencerelerinin icinde kalabilirler.

BP_CLASS_FLAGS = CLASS_CompiledFromBlueprint | CLASS_ReplicationDataIsSetUp
NATIVE_CLASS_FLAGS = CLASS_Native | CLASS_NoExport

# Fixture fonksiyon flag'leri (harness beklentileriyle birebir)
FLAG_UYGULA = FUNC_BlueprintCallable | FUNC_Public        # 0x04020000
FLAG_PUAN = FUNC_BlueprintPure | FUNC_Public              # 0x10020000
FLAG_TETIKLE = FUNC_BlueprintEvent | FUNC_Public          # 0x08020000
FLAG_NATIFVURUS = FUNC_BlueprintCallable | FUNC_Native    # 0x04000400
FLAG_NORMALBIR = FUNC_Native | FUNC_Public                # 0x00020400
FLAG_NORMALIKI = FUNC_Final | FUNC_Native | FUNC_Public   # 0x00020401
FLAG_SAHTEFONK = FUNC_Native | FUNC_Public                # 0x00020400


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

    def name_entry_at(self, off, idx, number=0):
        """FName dogrudan indeks+number cifti olarak yazilir (objNameOff)."""
        self.i32(off, idx)
        self.i32(off + 4, number)

    def object(self, off, name_idx, cls_va=0, outer_va=0, flags=0):
        """Minimal UObject: vtable=0, Flags/Index, Class/Name/Outer."""
        self.u64(off + 0x00, 0)             # vtable (hicbir bilesen okumaz)
        self.u32(off + 0x08, flags)         # ObjectFlags
        self.u32(off + 0x0C, 0)             # InternalIndex
        self.u64(off + 0x10, cls_va)        # ClassPrivate
        self.name_entry_at(off + 0x18, name_idx)
        self.u64(off + 0x20, outer_va)      # OuterPrivate

    def ufunc(self, off, name_idx, cls_va, outer_va, next_va, fn_flags):
        """Minimal UFunction: UObject + UField::Next(+0x28) + Flags(+0x3C)."""
        self.object(off, name_idx, cls_va, outer_va)
        self.u64(off + 0x28, next_va)       # UField::Next (fieldNextOff)
        self.u32(off + 0x3C, fn_flags)      # FunctionFlags (fnFlagsOff)

    def klass(self, off, name_idx, cls_va, outer_va=0, super_va=0,
              children_va=0, child_props_va=0, props_size=0, cdo_va=0,
              class_flags=0):
        """UClass benzeri obje (FField modeli) + ClassFlags u32 (+0x78)."""
        self.object(off, name_idx, cls_va, outer_va)
        self.u64(off + 0x30, super_va)
        self.u64(off + 0x38, children_va)
        self.u64(off + 0x40, child_props_va)
        self.u32(off + 0x48, props_size)
        self.u64(off + 0x50, cdo_va)
        self.u32(off + 0x78, class_flags)

    def write_name_pool(self):
        """FNamePool basligi + block0. Cursor tam girdi sonunu gosterir."""
        blob = bytearray()
        for n in NAMES:
            raw = n.encode("ascii")
            blob += struct.pack("<H", len(raw) << 6)
            blob += raw
            stride = (2 + len(raw) + 1) & ~1     # align 2
            blob += b"\x00" * (stride - 2 - len(raw))
        assert len(blob) < 0x400, "block0 girdileri GOBJ bolgesine tasiyor"

        self.u64(POOL_HDR + 0x00, 0)             # locks
        self.u32(POOL_HDR + 0x08, 1)             # CurrentBlock
        self.u32(POOL_HDR + 0x0C, len(blob))     # CurrentByteCursor
        self.u64(POOL_HDR + 0x10, va(BLOCK0))    # Blocks[0]

        end = BLOCK0 + len(blob)
        self.data[BLOCK0:end] = blob
        assert end <= GOBJ, "isim havuzu GObjects bolgesine tasiyor"

    def write_gobjects(self, object_offsets):
        """FUObjectArray global + chunk tablosu + chunk (stride 0x18)."""
        num_e = len(object_offsets)
        max_e = 10240
        self.u64(GOBJ + 0x00, 0)                      # ObjFirstGCIndex/Last/Open
        self.u64(GOBJ + 0x10, va(CHUNK_TABLE))        # ObjObjects.Chunks
        self.u32(GOBJ + 0x18, max_e)                  # MaxElements
        self.u32(GOBJ + 0x1C, num_e)                  # NumElements
        self.u32(GOBJ + 0x20, 1)                      # MaxChunks
        self.u32(GOBJ + 0x24, 1)                      # NumChunks
        self.u64(CHUNK_TABLE, va(CHUNK))
        for i, obj_off in enumerate(object_offsets):
            item = CHUNK + i * 0x18
            self.u64(item + 0x00, va(obj_off))        # UObject* Object (8 bayt)
            self.i32(item + 0x08, 0)                  # Flags
            self.i32(item + 0x0C, 0)                  # ClusterRootIndex
            self.i32(item + 0x10, 0)                  # SerialNumber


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
    sec[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", sec, 8, 0x1000, TEXT_RVA, 0x200, 0x400)
    struct.pack_into("<I", sec, 36, 0x60000020)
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


def gen_bp(out_dir):
    im = Image()
    im.write_name_pool()

    # ---- cipi UObject'ler ----
    im.klass(META_CLASS, NAME_IDX["Class"], cls_va=va(META_CLASS))
    im.klass(FUNC_CLASS, NAME_IDX["Function"], cls_va=va(META_CLASS))
    im.klass(PKGMETA, NAME_IDX["Package"], cls_va=va(META_CLASS))
    im.object(PKG, NAME_IDX["TestPaketi"], cls_va=va(PKGMETA))

    # ---- BP_Widget_C: BP uretimli sinif + 4 UFunction ----
    im.ufunc(BP_FN0, NAME_IDX["Uygula"], va(FUNC_CLASS), va(BP_CLASS),
             va(BP_FN1), FLAG_UYGULA)
    im.ufunc(BP_FN1, NAME_IDX["Puan"], va(FUNC_CLASS), va(BP_CLASS),
             va(BP_FN2), FLAG_PUAN)
    im.ufunc(BP_FN2, NAME_IDX["Tetikle"], va(FUNC_CLASS), va(BP_CLASS),
             va(BP_FN3), FLAG_TETIKLE)
    im.ufunc(BP_FN3, NAME_IDX["NatifVurus"], va(FUNC_CLASS), va(BP_CLASS),
             0, FLAG_NATIFVURUS)
    im.klass(BP_CLASS, NAME_IDX["BP_Widget_C"], cls_va=va(META_CLASS),
             outer_va=va(PKG), children_va=va(BP_FN0),
             props_size=0x80, class_flags=BP_CLASS_FLAGS)

    # ---- NativeWidget: normal motor sinifi (BP flag'siz) ----
    im.ufunc(NAT_FN0, NAME_IDX["NormalBir"], va(FUNC_CLASS), va(NATIVE_CLASS),
             va(NAT_FN1), FLAG_NORMALBIR)
    im.ufunc(NAT_FN1, NAME_IDX["NormalIki"], va(FUNC_CLASS), va(NATIVE_CLASS),
             0, FLAG_NORMALIKI)
    im.klass(NATIVE_CLASS, NAME_IDX["NativeWidget"], cls_va=va(META_CLASS),
             outer_va=va(PKG), children_va=va(NAT_FN0),
             props_size=0x40, class_flags=NATIVE_CLASS_FLAGS)

    # ---- FakeSuffix_C: ad "_C" ile bitiyor AMA BP biti yok ----
    im.ufunc(FAKE_FN, NAME_IDX["SahteFonk"], va(FUNC_CLASS), va(FAKE_CLASS),
             0, FLAG_SAHTEFONK)
    im.klass(FAKE_CLASS, NAME_IDX["FakeSuffix_C"], cls_va=va(META_CLASS),
             outer_va=va(PKG), children_va=va(FAKE_FN), props_size=0x40)

    # ---- HeaderDecoy_C: basligin icinde (InternalIndex +0x0C) bit var ----
    im.klass(DECOY_CLASS, NAME_IDX["HeaderDecoy_C"], cls_va=va(META_CLASS),
             outer_va=va(PKG), props_size=0x40)
    im.u32(DECOY_CLASS + 0x0C, CLASS_CompiledFromBlueprint)  # baslik dekoysi

    # ---- GObjects ( obje indeks sirasi kararli ) ----
    object_offsets = [
        META_CLASS,     # 0  "Class" UClass'i
        FUNC_CLASS,     # 1  "Function" UClass'i
        PKGMETA,        # 2  "Package" UClass'i
        PKG,            # 3
        BP_CLASS,       # 4
        BP_FN0,         # 4
        BP_FN1,         # 5
        BP_FN2,         # 6
        BP_FN3,         # 7
        NATIVE_CLASS,   # 8
        NAT_FN0,        # 9
        NAT_FN1,        # 10
        FAKE_CLASS,     # 11
        FAKE_FN,        # 12
        DECOY_CLASS,    # 13
    ]
    im.write_gobjects(object_offsets)

    dll = os.path.join(out_dir, "bp_test.dll")
    lay = os.path.join(out_dir, "bp_test.layout")
    with open(dll, "wb") as f:
        f.write(build_pe(bytes(im.data)))
    with open(lay, "w", encoding="ascii") as f:
        f.write("image_base=0x%X\n" % BASE)
        f.write("gnames_va=0x%X\n" % va(POOL_HDR))
        f.write("gobjects_va=0x%X\n" % va(GOBJ))
        f.write("bp_class_va=0x%X\n" % va(BP_CLASS))
        f.write("native_class_va=0x%X\n" % va(NATIVE_CLASS))
        f.write("fake_class_va=0x%X\n" % va(FAKE_CLASS))
        f.write("decoy_class_va=0x%X\n" % va(DECOY_CLASS))
        f.write("names_count=0x%X\n" % len(NAMES))
        f.write("num_objects=0x%X\n" % len(object_offsets))
    return dll, lay


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    a, b = gen_bp(here)
    for p in (a, b):
        print("yazildi:", os.path.basename(p), os.path.getsize(p), "bayt")


if __name__ == "__main__":
    main()
