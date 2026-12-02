#!/usr/bin/env python3
# ============================================================================
# DumperPro - cdo_fixture.py
#
# CDO (ClassDefaultObject) deger cikarimi dogrulama fiksturu ureteci
# (task 6 / roadmap 2.2). sig_shape_fixture.py ile ayni kalibi izler:
# yalnizca Python stdlib, minimal x64 PE32+ dosyasi + layout dosyasi.
# Gercek hattin bilesenleri (FileReader -> ModuleImage -> NameArray FNamePool
# parse -> ObjectArray GObjects parse -> CdoScraper -> SDKGenerator) bu PE
# uzerinden tests/cdo_harness.cpp ile surulur.
#
# Bellek grafigi (.data icinde; VA = BASE + DATA_RVA + off):
#   - FNamePool (pool modu, ilk girdi ANSI "None"): 36 isim
#   - FUObjectArray global + chunk tablosu + chunk (12 obje, stride 0x18,
#     chunk size 10240 -> numC=maxC=1); ObjectArray::TryInit ile parse edilir
#   - UClass nesneleri (FField modeli, UE4.25+ layout):
#       MetaClass  ("Class", Class=self)          UClass-of-UClass cipasi
#       EnumMeta   ("Enum",  Class=MetaClass)     UEnum cipasi
#       PackageObj ("TestPaketi")                 paket ucu (outer hedefi)
#       TestClass  (Class=MetaClass, outer=Pkg)   12 FProperty zinciri:
#                    Health(i32 @0x30)=42, Speed(f32 @0x34)=3.75,
#                    bEnabled(bool @0x38, fieldMask 0x04)=bit2,
#                    Nickname(FName @0x40)="SelamNesi",
#                    MyEnumVar(EnumProperty @0x48)=2 -> EMyTest::Blue,
#                    Junk(f32 @0x4C)=NaN baytlari (0x7FC00000),
#                    Corrupt(i32 @0x54)=0xCCCCCCCC (sointu desen),
#                    Target(ObjectProperty @0x58)->HedefNesne,
#                    Vec(StructProperty)/Data(ArrayProperty) -> karmasik (atlanir),
#                    LateFloat(f32 @0x80, propsSize disi ama okunabilir) -> uyari,
#                    OutOfRange(f32 @0x4F00) -> goruntunun disinda (okuma hatasi)
#       BadClass      (Class=MetaClass) CDO->Class == TestClass (uyusmaz)
#       BadFlagsClass (Class=MetaClass) CDO flags'inde RF_ClassDefaultObject YOK
#       NoCdoClass    (Class=MetaClass) ClassDefaultObject isaretcisi = 0
#   - CDO nesneleri: flags = 0x01000000 (RF_ClassDefaultObject),
#       Class = sahibi UClass, property depolama propOffsetOff uzerinden
#   - EMyTest enum nesnesi (UEnum::Names TArray, stride 12 dogrulanir)
#
# Ciktilar (bu dizin):
#   cdo_test.dll / cdo_test.layout
#
# Kullanim: python3 tests/cdo_fixture.py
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

# ---- FNamePool isim havuzu (pool modu; ilk girdi "None" olmali) -------------
NAMES = [
    "None",                # 0
    "ByteProperty",        # 1
    "BoolProperty",        # 2
    "IntProperty",         # 3
    "FloatProperty",       # 4
    "ObjectProperty",      # 5
    "NameProperty",        # 6
    "StructProperty",      # 7
    "ArrayProperty",       # 8
    "EnumProperty",        # 9
    "Class",               # 10
    "Enum",                # 11
    "Package",             # 12
    "TestPaketi",          # 13
    "TestClass",           # 14
    "BadClass",            # 15
    "BadFlagsClass",       # 16
    "NoCdoClass",          # 17
    "EMyTest",             # 18
    "EMyTest::Red",        # 19
    "EMyTest::Green",      # 20
    "EMyTest::Blue",       # 21
    "HedefNesne",          # 22
    "Health",              # 23
    "Speed",               # 24
    "bEnabled",            # 25
    "Nickname",            # 26
    "MyEnumVar",           # 27
    "Junk",                # 28
    "Corrupt",             # 29
    "Target",              # 30
    "Vec",                 # 31
    "Data",                # 32
    "OutOfRange",          # 33
    "SelamNesi",           # 34
    "DummyInt",            # 35
    "LateFloat",           # 36
]
NAME_IDX = {n: i for i, n in enumerate(NAMES)}

# ---- obje graf offsetleri (.data icinde) ------------------------------------
# UObject alanlari : +0x08 Flags, +0x10 Class, +0x18 Name(i32,i32), +0x20 Outer
# UStruct alanlari : +0x30 Super, +0x38 Children, +0x40 ChildProperties,
#                    +0x48 PropertiesSize (u32)
# UClass alani     : +0x50 ClassDefaultObject (clsCDOOff = 0x50)
# FField alanlari  : +0x08 ClassPrivate(FFieldClass*), +0x10 Owner, +0x18 Next,
#                    +0x20 NamePrivate(FName)
# FProperty ekleri : +0x30 ArrayDim, +0x34 ElementSize, +0x38 PropertyFlags(u64),
#                    +0x4C Offset_Internal; +0x50 typed extra (Enum/PropertyClass),
#                    +0x70/+0x74 BoolProperty ByteMask/FieldMask
# FFieldClass      : +0x08 Name (FName)  (ffClassNameOff = 0x08)

POOL_HDR = 0x000
BLOCK0 = 0x020
FFCLASS = 0x420          # 8 x 0x10 FFieldClass blob'u
GOBJ = 0x4C0             # FUObjectArray global (0x28 bayt)
CHUNK_TABLE = 0x500      # 1 qword
CHUNK = 0x520            # 12 x 0x18 FUObjectItem
PKG = 0x680
META_CLASS = 0x700
ENUM_META = 0x780
TEST_CLASS = 0x800
TEST_CDO = 0x880         # property depolamasi 0x30..0x90
BAD_CLASS = 0x980
BAD_CDO = 0xA00
BADFLAGS_CLASS = 0xA80
BADFLAGS_CDO = 0xB00
NOCDO_CLASS = 0xB80
ENUM_OBJ = 0xC00
ENUM_DATA = 0xC80        # 3 x 12 bayt
HEDEF = 0xD00
FPROPS = 0xD80           # 12 x 0x80 TestClass property blob'u
FPROPS_BAD = 0x1400      # BadClass / NoCdoClass DummyInt bloblari

# TestClass CDO property degerleri (harness beklentileriyle birebir)
CDO_VAL_HEALTH = 42
CDO_VAL_SPEED = 3.75
CDO_VAL_BOOL_BYTE = 0x04        # fieldMask 0x04 -> bit 2 -> true
CDO_VAL_ENUM = 2                # EMyTest::Blue
FLOAT_NAN_BITS = 0x7FC00000
INT_GARBAGE = 0xCCCCCCCC
# PROP_OUT_OF_RANGE: CDO RVA'si 0x2880; okuma RVA 0x2880+0x4F00 = 0x7780
# > SizeOfImage (0x7000) -> FileReader false doner -> uyelik atlanir
PROP_OUT_OF_RANGE = 0x4F00
PROP_LATE = 0x80               # propsSize (0x80) sinir disi ama okunabilir -> uyari

PROPS_SIZE_TESTCLASS = 0x80     # PropertiesSize (OutOfRange bunun disinda)


def va(off):
    return BASE + DATA_RVA + off


# FFieldClass blob sirasi (type adi -> index)
FFCLASS_TYPES = ["IntProperty", "FloatProperty", "BoolProperty", "NameProperty",
                 "EnumProperty", "ObjectProperty", "StructProperty", "ArrayProperty"]
FFCLASS_IDX = {t: i for i, t in enumerate(FFCLASS_TYPES)}


class Image:
    def __init__(self):
        self.data = bytearray(DATA_RAW)

    def u64(self, off, v):
        struct.pack_into("<Q", self.data, off, v & 0xFFFFFFFFFFFFFFFF)

    def i32(self, off, v):
        struct.pack_into("<i", self.data, off, v)

    def u32(self, off, v):
        struct.pack_into("<I", self.data, off, v)

    def f32(self, off, bits):
        struct.pack_into("<I", self.data, off, bits)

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

    def klass(self, off, name_idx, cls_va, outer_va=0, super_va=0,
              children_va=0, child_props_va=0, props_size=0, cdo_va=0):
        """UClass benzeri obje (FField modeli; stChildPropsOff = 0x40)."""
        self.object(off, name_idx, cls_va, outer_va)
        self.u64(off + 0x30, super_va)
        self.u64(off + 0x38, children_va)
        self.u64(off + 0x40, child_props_va)
        self.u32(off + 0x48, props_size)
        self.u64(off + 0x50, cdo_va)

    def fprop(self, off, name_idx, type_name, owner_va, next_va, elem, offset,
              array_dim=1, prop_flags=0, extra_va=0, bool_bytemask=0, bool_fieldmask=0):
        """FField-modeli FProperty blob'u (0x80 bayt)."""
        self.u64(off + 0x00, 0)                                    # vtable benzeri (okunmaz)
        self.u64(off + 0x08, va(FFCLASS + FFCLASS_IDX[type_name] * 0x10))  # ClassPrivate
        self.u64(off + 0x10, owner_va)                             # OwnerPrivate
        self.u64(off + 0x18, next_va)                              # Next
        self.name_entry_at(off + 0x20, name_idx)                   # NamePrivate
        self.i32(off + 0x30, array_dim)                            # ArrayDim
        self.i32(off + 0x34, elem)                                 # ElementSize
        self.u64(off + 0x38, prop_flags)                           # PropertyFlags
        self.i32(off + 0x4C, offset)                               # Offset_Internal
        if extra_va:
            self.u64(off + 0x50, extra_va)                         # Enum / PropertyClass
        self.u32(off + 0x70, bool_bytemask)
        self.u32(off + 0x74, bool_fieldmask)

    def ffclass(self, off, type_idx):
        """FFieldClass blob'u (0x10 bayt): +0x08 Name (FName)."""
        self.u64(off + 0x00, 0)
        self.name_entry_at(off + 0x08, type_idx)

    def enum_entry(self, off, name_idx, value):
        """UEnum::Names kaydi (stride 12: {i32 nameIdx, i32 nameNum, u8 value, pad})."""
        self.i32(off, name_idx)
        self.i32(off + 4, 0)
        self.data[off + 8] = value & 0xFF

    def write_name_pool(self):
        """FNamePool basligi + block0. Cursor tam girdi sonunu gosterir."""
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
        assert end <= FFCLASS, "isim havuzu FFieldClass bolgesine tasiyor"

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


def gen_cdo(out_dir):
    im = Image()
    im.write_name_pool()

    # ---- FFieldClass blob'lari ----
    for i, t in enumerate(FFCLASS_TYPES):
        im.ffclass(FFCLASS + i * 0x10, NAME_IDX[t])

    # ---- UClass nesneleri ----
    im.klass(META_CLASS, NAME_IDX["Class"], cls_va=va(META_CLASS))
    im.klass(ENUM_META, NAME_IDX["Enum"], cls_va=va(META_CLASS))
    im.object(PKG, NAME_IDX["TestPaketi"], cls_va=va(META_CLASS))

    # TestClass FProperty zinciri (ChildProperties -> ffNext)
    prop_specs = [
        ("Health",    "IntProperty",    4,    0x30, 0),
        ("Speed",     "FloatProperty",  4,    0x34, 0),
        ("bEnabled",  "BoolProperty",   1,    0x38, 0),
        ("Nickname",  "NameProperty",   8,    0x40, 0),
        ("MyEnumVar", "EnumProperty",   1,    0x48, va(ENUM_OBJ)),
        ("Junk",      "FloatProperty",  4,    0x4C, 0),
        ("Corrupt",   "IntProperty",    4,    0x54, 0),
        ("Target",    "ObjectProperty", 8,    0x58, va(TEST_CLASS)),
        ("Vec",       "StructProperty", 0x10, 0x60, 0),
        ("Data",      "ArrayProperty",  8,    0x70, 0),
        ("LateFloat", "FloatProperty",  4,    PROP_LATE, 0),
        ("OutOfRange", "FloatProperty", 4,    PROP_OUT_OF_RANGE, 0),
    ]
    n_props = len(prop_specs)
    for i, (name, tname, elem, offset, extra) in enumerate(prop_specs):
        off = FPROPS + i * 0x80
        nxt = va(FPROPS + (i + 1) * 0x80) if i + 1 < n_props else 0
        if tname == "BoolProperty":
            im.fprop(off, NAME_IDX[name], tname, va(TEST_CLASS), nxt, elem,
                     offset, extra_va=extra, bool_bytemask=0xFF,
                     bool_fieldmask=CDO_VAL_BOOL_BYTE)
        else:
            im.fprop(off, NAME_IDX[name], tname, va(TEST_CLASS), nxt, elem,
                     offset, extra_va=extra)
    assert n_props == 12

    im.klass(TEST_CLASS, NAME_IDX["TestClass"], cls_va=va(META_CLASS),
             outer_va=va(PKG), child_props_va=va(FPROPS),
             props_size=PROPS_SIZE_TESTCLASS, cdo_va=va(TEST_CDO))

    # BadClass: CDO->Class uyusmazligi senaryosu
    im.fprop(FPROPS_BAD, NAME_IDX["DummyInt"], "IntProperty", va(BAD_CLASS),
             0, 4, 0x30)
    im.klass(BAD_CLASS, NAME_IDX["BadClass"], cls_va=va(META_CLASS),
             outer_va=va(PKG), child_props_va=va(FPROPS_BAD),
             props_size=0x40, cdo_va=va(BAD_CDO))

    # BadFlagsClass: CDO flags'inde RF_ClassDefaultObject yok
    im.klass(BADFLAGS_CLASS, NAME_IDX["BadFlagsClass"], cls_va=va(META_CLASS),
             outer_va=va(PKG), props_size=0x40, cdo_va=va(BADFLAGS_CDO))

    # NoCdoClass: ClassDefaultObject isaretcisi null
    im.fprop(FPROPS_BAD + 0x80, NAME_IDX["DummyInt"], "IntProperty",
             va(NOCDO_CLASS), 0, 4, 0x30)
    im.klass(NOCDO_CLASS, NAME_IDX["NoCdoClass"], cls_va=va(META_CLASS),
             outer_va=va(PKG), child_props_va=va(FPROPS_BAD + 0x80),
             props_size=0x40, cdo_va=0)

    # ---- CDO nesneleri (property depolama propOffsetOff uzerinden) ----
    # TestClass_CDO: dogrulanabilir tek CDO
    im.object(TEST_CDO, NAME_IDX["TestClass"], cls_va=va(TEST_CLASS),
              outer_va=va(PKG), flags=0x01000000)
    im.i32(TEST_CDO + 0x30, CDO_VAL_HEALTH)          # Health = 42
    im.f32(TEST_CDO + 0x34, 0x40700000)              # Speed = 3.75
    im.data[TEST_CDO + 0x38] = CDO_VAL_BOOL_BYTE     # bEnabled -> bit 2
    im.name_entry_at(TEST_CDO + 0x40, NAME_IDX["SelamNesi"])   # Nickname
    im.data[TEST_CDO + 0x48] = CDO_VAL_ENUM          # MyEnumVar = 2
    im.f32(TEST_CDO + 0x4C, FLOAT_NAN_BITS)          # Junk = NaN
    im.u32(TEST_CDO + 0x54, INT_GARBAGE)             # Corrupt = 0xCCCCCCCC
    im.u64(TEST_CDO + 0x58, va(HEDEF))               # Target -> HedefNesne
    # LateFloat (0x80): propsSize sinir disi ama okunabilir (sifir -> 0.0)
    # Vec(0x60) / Data(0x70): karmasik tipler, icerik onemsiz (sifir)

    # BadClass_CDO: Class alani TestClass'i gosteriyor -> uyusmazlik
    im.object(BAD_CDO, NAME_IDX["BadClass"], cls_va=va(TEST_CLASS),
              outer_va=va(PKG), flags=0x01000000)
    im.i32(BAD_CDO + 0x30, 777)

    # BadFlagsClass_CDO: flags = 0 -> RF_ClassDefaultObject yok
    im.object(BADFLAGS_CDO, NAME_IDX["BadFlagsClass"], cls_va=va(BADFLAGS_CLASS),
              outer_va=va(PKG), flags=0x00000000)
    im.i32(BADFLAGS_CDO + 0x30, 888)

    # ---- enum nesnesi + tablo ----
    im.object(ENUM_OBJ, NAME_IDX["EMyTest"], cls_va=va(ENUM_META), outer_va=va(PKG))
    im.u64(ENUM_OBJ + 0x30, va(ENUM_DATA))           # UEnum::Names.Data
    im.i32(ENUM_OBJ + 0x38, 3)                       # UEnum::Names.Num
    im.enum_entry(ENUM_DATA + 0,  NAME_IDX["EMyTest::Red"],   0)
    im.enum_entry(ENUM_DATA + 12, NAME_IDX["EMyTest::Green"], 1)
    im.enum_entry(ENUM_DATA + 24, NAME_IDX["EMyTest::Blue"],  2)

    # ---- ObjectProperty hedef nesnesi ----
    im.object(HEDEF, NAME_IDX["HedefNesne"], cls_va=va(TEST_CLASS), outer_va=va(PKG))

    # ---- GObjects ( obje indeks sirasi kararli ) ----
    object_offsets = [
        META_CLASS,        # 0  "Class" UClass'i
        ENUM_META,         # 1
        PKG,               # 2
        TEST_CLASS,        # 3
        TEST_CDO,          # 4
        HEDEF,             # 5
        BAD_CLASS,         # 6
        BAD_CDO,           # 7
        BADFLAGS_CLASS,    # 8
        BADFLAGS_CDO,      # 9
        NOCDO_CLASS,       # 10
        ENUM_OBJ,          # 11
    ]
    im.write_gobjects(object_offsets)

    dll = os.path.join(out_dir, "cdo_test.dll")
    lay = os.path.join(out_dir, "cdo_test.layout")
    with open(dll, "wb") as f:
        f.write(build_pe(bytes(im.data)))
    with open(lay, "w", encoding="ascii") as f:
        f.write("image_base=0x%X\n" % BASE)
        f.write("gnames_va=0x%X\n" % va(POOL_HDR))
        f.write("gobjects_va=0x%X\n" % va(GOBJ))
        f.write("test_class_va=0x%X\n" % va(TEST_CLASS))
        f.write("test_cdo_va=0x%X\n" % va(TEST_CDO))
        f.write("names_count=0x%X\n" % len(NAMES))
        f.write("num_objects=0x%X\n" % len(object_offsets))
    return dll, lay


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    a, b = gen_cdo(here)
    for p in (a, b):
        print("yazildi:", os.path.basename(p), os.path.getsize(p), "bayt")


if __name__ == "__main__":
    main()
