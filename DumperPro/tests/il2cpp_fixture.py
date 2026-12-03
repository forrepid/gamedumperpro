#!/usr/bin/env python3
# ============================================================================
# DumperPro test - IL2CPP sentez fixture (AsmWriter / DummyDll e2e).
#
# Uretir:
#   global-metadata.dat  - metadata v27 (Il2Cpp.cpp parse duzeni birebir:
#                          29 header cifti, TypeDefinition 88B, Method 32B,
#                          Field/Param 12B, Image 40B, fieldDefaultValues 12B)
#   libil2cpp.so         - x86-64 ELF64 sentez binary (Il2CppBinary.cpp
#                          tarama duzeni: CodeGenModule + MetadataRegistration
#                          0x30/0x38/0x50/0x58 alanlari; Il2CppType 12B x64)
#   expected.json        - verify.py icin beklenen degerler
#
# Senaryo: 2 image (mscorlib.dll: 0 tip -> DLL atlanir; Assembly-CSharp.dll:
# 5 tip: 3 class + 1 enum + 1 struct), 18 alan, 10 metod (1 abstract),
# 2 param, enum sabitleri (Red=1/Green=2/Blue=4), fieldOffsets (PC + Vec3),
# SZARRAY + BYREF tip ornekleri.
# ============================================================================
import json
import os
import struct
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "tests/tmp/il2cpp_fx"
os.makedirs(OUT, exist_ok=True)

U32 = struct.Struct("<I").pack
U16 = struct.Struct("<H").pack
U64 = struct.Struct("<Q").pack

# ---------------------------------------------------------------------------
# metadata v27
# ---------------------------------------------------------------------------
IMAGE_NAMES = ["mscorlib.dll", "Assembly-CSharp.dll"]

# string havuzu
strings_buf = bytearray(b"\x00")
def sput(s):
    off = len(strings_buf)
    strings_buf.extend(s.encode() + b"\x00")
    return off

s_mscorlib   = sput("mscorlib.dll")
s_acs        = sput("Assembly-CSharp.dll")
s_value__    = sput("value__")
s_Red        = sput("Red"); s_Green = sput("Green"); s_Blue = sput("Blue")
s_health     = sput("health"); s_name = sput("name"); s_speed = sput("speed")
s_isAlive    = sput("isAlive"); s_nextWeapon = sput("nextWeapon")
s_inventory  = sput("inventory"); s_damage = sput("damage")
s_x = sput("x"); s_y = sput("y"); s_z = sput("z")
s_ctor       = sput(".ctor"); s_Update = sput("Update")
s_TakeDamage = sput("TakeDamage"); s_OnHit = sput("OnHit")
s_Spawn      = sput("Spawn"); s_GetDamage = sput("GetDamage")
s_Magnitude  = sput("Magnitude")
s_amount     = sput("amount")
s_PlayerController = sput("PlayerController")
s_Enemy = sput("Enemy"); s_Weapon = sput("Weapon"); s_MyFlags = sput("MyFlags")
s_Vec3 = sput("Vec3"); s_MyGame = sput("MyGame")

# Tip tanimlari: (nameIdx, nsIdx, parent, flags, fieldStart, methodStart,
#                fieldCount, methodCount, isValueType, isEnum, isInterface, token)
# parent = Il2CppType tablo indexleri (0 Object, 1 Enum, 2 ValueType)
# il2cppTypeIdx = 8 + tip sirasi (8..12)
types = [
    (s_PlayerController, s_MyGame, 0, 0x00000005, 0, 0, 6, 4, 0, 0, 0, 0x02000001),
    (s_Enemy,            s_MyGame, 0, 0x00000005, 6, 4, 0, 2, 0, 0, 0, 0x02000002),
    (s_Weapon,           s_MyGame, 0, 0x00000005, 6, 6, 1, 2, 0, 0, 0, 0x02000003),
    (s_MyFlags,          s_MyGame, 1, 0x00000105, 7, 8, 4, 0, 0, 1, 0, 0x02000004),
    (s_Vec3,             s_MyGame, 2, 0x00000109, 11, 8, 3, 2, 1, 0, 0, 0x02000005),
]
# parent: il2cpp TYPE indexleri -> 0 System.Object, 1 System.Enum, 2 System.ValueType

# Alanlar: (name, il2cppTypeIdx, token, flags)
fields = [
    (s_health, 4, 0x04000001, 0x0006),      # PlayerController.health (R4)
    (s_name, 5, 0x04000002, 0x0006),        # name (STRING)
    (s_speed, 4, 0x04000003, 0x0006),
    (s_isAlive, 6, 0x04000004, 0x0006),     # BOOLEAN
    (s_nextWeapon, 10, 0x04000005, 0x0006), # CLASS Weapon
    (s_inventory, 13, 0x04000006, 0x0006),  # SZARRAY Weapon
    (s_damage, 4, 0x04000007, 0x0006),      # Weapon.damage
    (s_value__, 3, 0x04000008, 0x1806),     # MyFlags.value__ (I4)
    (s_Red, 3, 0x04000009, 0x0056),
    (s_Green, 3, 0x0400000A, 0x0056),
    (s_Blue, 3, 0x0400000B, 0x0056),
    (s_x, 4, 0x0400000C, 0x0006),
    (s_y, 4, 0x0400000D, 0x0006),
    (s_z, 4, 0x0400000E, 0x0006),
]
# Metodlar: (name, ret il2cppTypeIdx, paramStart, pCount, token, flags)
methods = [
    (s_ctor, 7, -1, 0, 0x06000001, 0x1886),        # 0 PlayerController..ctor
    (s_Update, 7, 0, 1, 0x06000002, 0x0006),       # 1 (damage: F4)
    (s_TakeDamage, 6, 1, 1, 0x06000003, 0x0006),   # 2 (amount: byref R4)
    (s_OnHit, 7, -1, 0, 0x06000004, 0x0406),       # 3 abstract
    (s_Spawn, 10, -1, 0, 0x06000005, 0x0006),      # 4 Enemy.Spawn -> Weapon
    (s_ctor, 7, -1, 0, 0x06000006, 0x1886),        # 5 Enemy..ctor
    (s_GetDamage, 4, -1, 0, 0x06000007, 0x0006),   # 6 Weapon.GetDamage -> R4
    (s_ctor, 7, -1, 0, 0x06000008, 0x1886),        # 7 Weapon..ctor
    (s_Magnitude, 4, -1, 0, 0x06000009, 0x0006),   # 8 Vec3.Magnitude -> R4
    (s_ctor, 7, -1, 0, 0x0600000A, 0x1886),        # 9 Vec3..ctor
]
params = [
    (s_damage, 0x08000001, 4),      # F4
    (s_amount, 0x08000002, 14),     # BYREF R4
]
# enum sabitleri: fieldIndex -> (il2cppTypeIdx, dataIndex)
# dataIndex: defdata blob'u icindeki ofset (degerler defdata'da 0,4,8'te)
enum_defaults = [
    (8, 3, 0),   # Red  -> defdata[0..4]   = 1
    (9, 3, 4),   # Green-> defdata[4..8]   = 2
    (10, 3, 8),  # Blue -> defdata[8..12]  = 4
]

# TypeDefinition satirlari (88 bayt, v25+)
# alan sirasi: name,ns,byval,declaring,parent,elem,genericContainer | flags |
# 8 start | 8 u16 | bitfield | token
# byval = elementType = tipin kendi Il2CppType indexi (8 + sira)
type_rows = bytearray()
for (ti_seq, (name, ns, parent, flags, fs, ms, fc, mc, isvt, isenum, isifc, tok)) in enumerate(types):
    il2idx = 8 + ti_seq
    row = bytearray()
    for v in (name, ns, il2idx, -1, parent, il2idx, -1):
        row += U32(v & 0xFFFFFFFF)
    row += U32(flags)
    for v in (fs, ms, 0, 0, 0, 0, 0, 0):                # 8 start alani
        row += U32(v)
    row += U16(mc) + U16(0)          # methodCnt, propertyCnt
    row += U16(fc) + U16(0)          # fieldCnt, eventCnt
    row += U16(0) + U16(0)           # nested, vtable
    row += U16(0) + U16(0)           # ifc, ifoff
    row += U32((1 if isvt else 0) | (2 if isenum else 0))  # bitfield
    row += U32(tok)
    assert len(row) == 88, len(row)
    type_rows += row

# Image satirlari (40 bayt, v24.1+): name,asmIdx,typeStart,typeCount,
# expStart,expCount,epIdx,token,caStart,caCount
images = [
    (s_mscorlib, 0, 0, 0, 0, 0, -1, 1, 0, 0),
    (s_acs, 1, 0, len(types), 0, 0, -1, 1, 0, 0),
]
image_rows = bytearray()
for (nm, ai, ts, tc, es, ec, ep, tok, cas, cac) in images:
    row = bytearray()
    for v in (nm, ai, ts, tc, es, ec, ep & 0xFFFFFFFF, tok, cas, cac):
        row += U32(v & 0xFFFFFFFF)
    assert len(row) == 40
    image_rows += row

# Field satirlari (12 bayt): name, typeIdx, token
field_rows = bytearray()
for (nm, ti, tok, _fl) in fields:
    field_rows += U32(nm) + U32(ti & 0xFFFFFFFF) + U32(tok)

# Method satirlari (32 bayt, v25-30): name,decl,ret,paramStart,generic,token,
# flags u16, iflags u16, slot u16, pCount u16
method_rows = bytearray()
for (nm, ret, ps, pc, tok, fl) in methods:
    row = bytearray()
    row += U32(nm) + U32(0xFFFFFFFF) + U32(ret & 0xFFFFFFFF)
    row += U32(ps & 0xFFFFFFFF)
    row += U32(0xFFFFFFFF)          # genericContainer
    row += U32(tok)
    row += U16(fl) + U16(0) + U16(0) + U16(pc)
    assert len(row) == 32
    method_rows += row

# Param satirlari (12 bayt): name, token, typeIdx
param_rows = bytearray()
for (nm, tok, ti) in params:
    param_rows += U32(nm) + U32(tok) + U32(ti & 0xFFFFFFFF)

# fieldDefaultValues (12 bayt): fieldIndex, typeIdx, dataIndex
defdata = bytearray()
for v in (1, 2, 4):                     # enum sabit degerleri (Red/Green/Blue)
    defdata += U32(v)
fv_rows = bytearray()
for (fi, ti, di) in enum_defaults:
    fv_rows += U32(fi) + U32(ti) + U32(di)

# --- metadata dosyasini kur -------------------------------------------------
HEADER_LEN = 8 + 31 * 8          # sanity+version + 31 cift (v27: +fieldRefs,
                                 # +referencedAssemblies)
blob = bytearray()

def add_section(data):
    global blob
    while len(blob) % 4:
        blob += b"\x00"
    off = HEADER_LEN + len(blob)
    blob.extend(data)
    return off, len(data)

empty = (0, 0)
off_stringLiteral   = add_section(b"")           # boş
off_stringLiteralD  = add_section(b"")
off_strings         = add_section(bytes(strings_buf))
off_events          = add_section(b"")
off_properties      = add_section(b"")
off_methods         = add_section(bytes(method_rows))
off_paramDefValues  = add_section(b"")
off_fieldDefValues  = add_section(bytes(fv_rows))
off_fieldDefData    = add_section(bytes(defdata))
off_fieldMarshaled  = add_section(b"")
off_parameters      = add_section(bytes(param_rows))
off_fields          = add_section(bytes(field_rows))
off_genericParams   = add_section(b"")
off_genericCons     = add_section(b"")
off_genericCont     = add_section(b"")
off_nestedTypes     = add_section(b"")
off_interfaces      = add_section(b"")
off_vtableMethods   = add_section(b"")
off_interfaceOffs   = add_section(b"")
off_typeDefinitions = add_section(bytes(type_rows))
off_images          = add_section(bytes(image_rows))
off_assemblies      = add_section(b"\x00" * (76 * 2))
off_fieldRefs       = add_section(b"")           # v19+ cifti
off_referencedAsm   = add_section(b"")           # v20+ cifti
off_attrInfo        = add_section(b"")
off_attrTypes       = add_section(b"")
off_vcallTypes      = add_section(b"")
off_vcallRanges     = add_section(b"")
off_wrtn            = add_section(b"")
off_wrts            = add_section(b"")
off_exportedTypes   = add_section(b"")

pairs = [
    off_stringLiteral, off_stringLiteralD, off_strings, off_events,
    off_properties, off_methods, off_paramDefValues, off_fieldDefValues,
    off_fieldDefData, off_fieldMarshaled, off_parameters, off_fields,
    off_genericParams, off_genericCons, off_genericCont, off_nestedTypes,
    off_interfaces, off_vtableMethods, off_interfaceOffs, off_typeDefinitions,
    off_images, off_assemblies, off_fieldRefs, off_referencedAsm,
    off_attrInfo, off_attrTypes, off_vcallTypes,
    off_vcallRanges, off_wrtn, off_wrts, off_exportedTypes,
]
header = bytearray()
header += U32(0xFAB11BAF) + U32(27)
for (o, s) in pairs:
    header += U32(o) + U32(s)
assert len(header) == 8 + 31 * 8, len(header)

metadata = header + bytes(blob)
assert len(header) == HEADER_LEN
with open(os.path.join(OUT, "global-metadata.dat"), "wb") as f:
    f.write(metadata)

# ---------------------------------------------------------------------------
# libil2cpp.so - x86-64 ELF64 sentez
# ---------------------------------------------------------------------------
TEXT_VA, RODATA_VA, DATA_VA = 0x1000, 0x2000, 0x3000

# 1) Il2CppType tablosu (15 tip x 12 bayt)
#    data (8B) + bits (4B: type<<16 | attrs | byref<<30 | pinned<<31)
def il2type(data, kind, byref=False, pinned=False):
    bits = ((kind & 0xFF) << 16) | (0x40000000 if byref else 0) | (0x80000000 if pinned else 0)
    return U64(data) + U32(bits)

# klass nesneleri: +0x10 namePtr, +0x18 nsPtr (gerisi 0)
klass_layout = []   # (name, ns)
klass_name = {
    "Object": "System", "Enum": "System", "ValueType": "System",
    "PlayerController": "MyGame", "Enemy": "MyGame", "Weapon": "MyGame",
    "MyFlags": "MyGame", "Vec3": "MyGame",
}
for k in klass_name:
    klass_layout.append((sput(k), sput(klass_name[k])))

# rodata yerlesimi (stringler)
rodata = bytearray()
def roadd(s):
    off = len(rodata)
    rodata.extend(s.encode() + b"\x00")
    return RODATA_VA + off

klass_name_va = {}
for (idx_off, ns_off, kname) in zip([0, 1, 2], [0, 1, 2], klass_name):
    pass
# stringleri rodata'ya koy (ayni adlar meta stringlerinden bagimsiz)
for k in klass_name:
    klass_name_va[k] = (roadd(k), roadd(klass_name[k]))

# Il2CppType VA'larini planla (data bolumu duzeni)
# sirasi: Il2CppType[15], klass[8], typesPtr[15], fieldOffsetsPtr[5],
#         fo_PC[6 i32], fo_Vec3[3 i32], methodPointers[10], stub'lar text'te,
#         CGM, MetadataRegistration
TYPE_COUNT = 15
FO_COUNT = 5
METHOD_COUNT = 10

data_layout = bytearray()
def dadd(b):
    off = len(data_layout)
    data_layout.extend(b)
    return DATA_VA + off

type_va = [0] * TYPE_COUNT
klass_va = {}
types_ptr_va = 0
fo_ptr_va = 0
fo_pc_va = 0
fo_vec_va = 0
mp_va = 0
cgm_va = 0
mr_va = 0

# once boyutlari hesapla (VA'lari sabitlemek icin)
size_types = 12 * TYPE_COUNT
off_klass = size_types
size_klass = 32 * len(klass_name)   # Il2CppClass header: 0x00-0x1F (name+0x10, ns+0x18)
off_typesptr = off_klass + size_klass
off_foptr = off_typesptr + 8 * TYPE_COUNT
off_fopc = off_foptr + 8 * FO_COUNT
off_fovec = off_fopc + 4 * 6
off_mp = off_fovec + 4 * 3
off_cgm = off_mp + 8 * METHOD_COUNT
off_mr = off_cgm + 0x20

def va_at(base_off, off):
    return DATA_VA + base_off + off

klass_va = {k: va_at(off_klass, i * 32) for i, k in enumerate(klass_name)}
types_ptr_va = va_at(0, off_typesptr)
fo_ptr_va = va_at(0, off_foptr)
fo_pc_va = va_at(0, off_fopc)
fo_vec_va = va_at(0, off_fovec)
mp_va = va_at(0, off_mp)
cgm_va = va_at(0, off_cgm)
mr_va = va_at(0, off_mr)

# Il2CppType icerikleri (index -> data/kind)
T_OBJECT, T_ENUM, T_VALUETYPE = 0, 1, 2
T_I4, T_R4, T_STRING, T_BOOL, T_VOID = 3, 4, 5, 6, 7
T_PC, T_ENEMY, T_WEAPON, T_MYFLAGS, T_VEC3 = 8, 9, 10, 11, 12
T_SZARRAY_WEAPON, T_BYREF_R4 = 13, 14
klass_of = {"Object": T_OBJECT, "Enum": T_ENUM, "ValueType": T_VALUETYPE,
            "PlayerController": T_PC, "Enemy": T_ENEMY, "Weapon": T_WEAPON,
            "MyFlags": T_MYFLAGS, "Vec3": T_VEC3}
type_defs = [
    (klass_va["Object"], 0x12),
    (klass_va["Enum"], 0x12),
    (klass_va["ValueType"], 0x12),
    (0, 0x08), (0, 0x0C), (0, 0x0E), (0, 0x02), (0, 0x01),
    (klass_va["PlayerController"], 0x12),
    (klass_va["Enemy"], 0x12),
    (klass_va["Weapon"], 0x12),
    (klass_va["MyFlags"], 0x12),
    (klass_va["Vec3"], 0x12),
    (va_at(0, 10 * 12), 0x1D),    # SZARRAY -> Il2CppType[10] (Weapon) VA
    (0, 0x08),                    # BYREF R4: kind I4, bits'te byref biti (asagida)
]
# BYREF R4 bits = (0x08 << 16) | 0x40000000
type_bytes = bytearray()
for i, (dva, kind) in enumerate(type_defs):
    byref = (i == T_BYREF_R4)
    bits = ((kind & 0xFF) << 16) | (0x40000000 if byref else 0)
    type_bytes += U64(dva) + U32(bits)
    type_va[i] = va_at(0, i * 12)

# klass icerikleri: +0x10 namePtr +0x18 nsPtr
klass_bytes = bytearray()
for k in klass_name:
    nva, nsva = klass_name_va[k]
    klass_bytes += U64(0) * 2 + U64(nva) + U64(nsva)  # 32 bayt / klass

# Il2CppType tablo VA -> index haritasi icin SZARRAY data dogru olmali:
# tip 13 data = va_at(0, 10*12) = tip 10 VA  ✓

# typesPtr dizisi
types_ptr_bytes = b"".join(U64(t) for t in type_va)
# fieldOffsets
fo_pc = b"".join(U32(v) for v in (0x28, 0x30, 0x34, 0x38, 0x40, 0x48))
fo_vec = b"".join(U32(v) for v in (0x10, 0x14, 0x18))
fo_ptr_bytes = U64(fo_pc_va) + U64(0) + U64(0) + U64(0) + U64(fo_vec_va)
# methodPointers (stub VA'lar; abstract (idx 3) null)
stub_va = [TEXT_VA + i * 8 for i in range(METHOD_COUNT)]
mp_bytes = b"".join(U64(v if i != 3 else 0) for i, v in enumerate(stub_va))
# CodeGenModule: +0 ptr -> "Assembly-CSharp.dll" (rodata), +8 u32 count,
# +0x10 ptr -> methodPointers  (toplam 32 bayt: off_mr bu sonu ustune biner)
acs_str_va = roadd("Assembly-CSharp.dll")
cgm_bytes = U64(acs_str_va) + U32(METHOD_COUNT) + U32(0) + U64(mp_va) + U64(0)
# MetadataRegistration (0x70): 0x30 typesCount, 0x38 types, 0x40 msCount,
# 0x48 msPtr, 0x50 foCount, 0x58 foPtr, 0x60 usgCount, 0x68 usgPtr
mr = bytearray(0x70)
def mr32(at, v): mr[at:at + 4] = U32(v)
def mr64(at, v): mr[at:at + 8] = U64(v)
mr32(0x30, TYPE_COUNT)
mr64(0x38, types_ptr_va)
mr32(0x40, 0)
mr64(0x48, 0)
mr32(0x50, FO_COUNT)
mr64(0x58, fo_ptr_va)
mr32(0x60, 0)
mr64(0x68, 0)

data_bytes = bytearray()
data_bytes += type_bytes
data_bytes += klass_bytes
data_bytes += types_ptr_bytes
data_bytes += fo_ptr_bytes
data_bytes += fo_pc
data_bytes += fo_vec
data_bytes += mp_bytes
data_bytes += cgm_bytes
data_bytes += mr
assert len(data_bytes) == off_mr + 0x70

# .rodata: image adlari (mscorlib.dll da) + klass adlari
msc_str_va = roadd("mscorlib.dll")

# ELF kurulumu
ehdr = bytearray(64)
ehdr[0:4] = b"\x7fELF"
ehdr[4] = 2   # 64-bit
ehdr[5] = 1   # LE
ehdr[6] = 1   # version
ehdr[7] = 0   # sysv
ehdr[16:18] = U16(3)      # DYN
ehdr[18:20] = U16(62)     # x86-64
ehdr[20:24] = U32(1)      # version
ehdr[24:32] = U64(TEXT_VA)
ehdr[32:40] = U64(64)     # phoff
ehdr[48:52] = U32(0)      # e_flags
ehdr[52:54] = U16(64)     # e_ehsize
ehdr[54:56] = U16(56)     # e_phentsize
ehdr[56:58] = U16(3)      # e_phnum
ehdr[58:60] = U16(64)     # e_shentsize
ehdr[60:62] = U16(5)      # e_shnum (null + 4)
ehdr[62:64] = U16(4)      # e_shstrndx

# NOT: UniFormat::ParseElf section tablosu bekliyor olabilir - guvenli yol:
# section header tablosunu da yaz.
shstr = bytearray(b"\x00.text\x00.rodata\x00.data\x00.shstrtab\x00")
def shstr_off(name):
    return shstr.index(name.encode() + b"\x00")

def shdr(name, typ, flags, addr, off, size, link=0, info=0, align=16, entsize=0):
    return (U32(name) + U32(typ) + U64(flags) + U64(addr) + U64(off) +
            U64(size) + U32(link) + U32(info) + U64(align) + U64(entsize))

def build_elf():
    # yerlesim: ehdr | phdrs | .text | .rodata | .data | .shstrtab | shdrs
    ph = b""
    ph += U32(1) + U32(7) + U64(0) + U64(0) + U64(TEXT_VA) + U64(TEXT_VA) + \
          U64(0x1000) + U64(0x1000)   # PF_X|PF_R
    ph += U32(1) + U32(4) + U64(0) + U64(0) + U64(RODATA_VA) + U64(RODATA_VA) + \
          U64(0x1000) + U64(0x1000)   # PF_R
    ph += U32(1) + U32(6) + U64(0) + U64(0) + U64(DATA_VA) + U64(DATA_VA) + \
          U64(0x1000) + U64(0x1000)   # PF_W|PF_R
    text_off = 64 + len(ph)
    rodata_off = text_off + len(stub)
    data_off = rodata_off + len(rodata)
    shstr_off_v = data_off + len(data_bytes)
    shoff = shstr_off_v + len(shstr)
    out = bytearray()
    out += ehdr
    out += ph
    out += stub
    out += rodata
    out += data_bytes
    out += shstr
    shdrs = b"\x00" * 64
    shdrs += shdr(shstr_off(".text"), 1, 0x2 | 0x4, TEXT_VA, text_off, len(stub))
    shdrs += shdr(shstr_off(".rodata"), 1, 0x2, RODATA_VA, rodata_off, len(rodata))
    shdrs += shdr(shstr_off(".data"), 1, 0x2 | 0x1, DATA_VA, data_off, len(data_bytes))
    shdrs += shdr(shstr_off(".shstrtab"), 3, 0x0, 0, shstr_off_v, len(shstr))
    out += shdrs
    # e_shoff guncelle (shnum/shstrndx/entsize zaten header'da yazili)
    out[40:48] = U64(shoff)
    return bytes(out)

# stub'lar: .text'te 10 x 8 bayt dummy (methodPointer hedefleri)
stub = bytearray()
for i in range(METHOD_COUNT):
    stub += U64(0)

elf = build_elf()
with open(os.path.join(OUT, "libil2cpp.so"), "wb") as f:
    f.write(elf)

# ---------------------------------------------------------------------------
# expected.json
# ---------------------------------------------------------------------------
exp = {
    "metaVersion": "27",
    "acsImage": "Assembly-CSharp.dll",
    "dllFile": "Assembly-CSharp.dll",
    "typeDefs": ["<Module>", "AddressAttribute", "TokenAttribute",
                 "FieldOffsetAttribute", "PlayerController", "Enemy",
                 "Weapon", "MyFlags", "Vec3"],
    "fieldRows": 19,
    "methodRows": 13,
    "paramRows": 7,
    "memberRefRows": 2,
    "constantRows": 3,
    "assemblyRefRows": 1,
    "typeRefRows": 4,
    "typeRefNames": [["Object", "System"], ["Attribute", "System"],
                     ["Enum", "System"], ["ValueType", "System"]],
    "customAttrRows": 47,
    "enumValues": {"Red": 1, "Green": 2, "Blue": 4},
    "fieldNames": ["RVA", "Offset", "VA", "Token", "Offset",
                   "health", "name", "speed", "isAlive", "nextWeapon",
                   "inventory", "damage", "value__", "Red", "Green", "Blue",
                   "x", "y", "z"],
    "methodNames": [".ctor", ".ctor", ".ctor",
                    ".ctor", "Update", "TakeDamage", "OnHit",
                    "Spawn", ".ctor", "GetDamage", ".ctor",
                    "Magnitude", ".ctor"],
    "abstractMethods": ["OnHit"],
    "fieldOffsetAttrs": {"health": "0x28", "name": "0x30", "speed": "0x34",
                         "isAlive": "0x38", "nextWeapon": "0x40",
                         "inventory": "0x48", "x": "0x10", "y": "0x14",
                         "z": "0x18"},
    "typeTokens": {"PlayerController": "0x02000001", "Enemy": "0x02000002",
                   "Weapon": "0x02000003", "MyFlags": "0x02000004",
                   "Vec3": "0x02000005"},
    "methodTokenByGlobal": {str(i): "0x%08X" % m[4] for i, m in enumerate(methods)},
    "methodVaByGlobal": {str(i): "0x%X" % stub_va[i] for i in range(METHOD_COUNT)},
    "imageBase": 0,
}
with open(os.path.join(OUT, "expected.json"), "w") as f:
    json.dump(exp, f, indent=2)

print("fixture yazildi:", OUT)
print("  metadata:", len(metadata), "bayt; elf:", len(elf), "bayt")
