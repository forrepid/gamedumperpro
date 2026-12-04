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
# 7 tip), 17 alan, 16 metod (1 abstract), 4 param, enum sabitleri
# (Red=1/Green=2/Blue=4), fieldOffsets (PC + Vec3).
# v2 kapsam: generic sinif Container`1 (VAR + metod seviyesi MVAR + generic
# .ctor), GENERICINST (Container`1<I4>), ARRAY (R4 rank 2 + bounds),
# interface IThing + InterfaceImpl, property Health (get/set), event Hit
# (add/remove).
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
s_cache      = sput("cache"); s_grid = sput("grid"); s_data = sput("data")
s_x = sput("x"); s_y = sput("y"); s_z = sput("z")
s_ctor       = sput(".ctor"); s_Update = sput("Update")
s_TakeDamage = sput("TakeDamage"); s_OnHit = sput("OnHit")
s_Spawn      = sput("Spawn"); s_GetDamage = sput("GetDamage")
s_Magnitude  = sput("Magnitude")
s_amount     = sput("amount")
s_getHealth  = sput("get_Health"); s_setHealth = sput("set_Health")
s_addHit     = sput("add_Hit"); s_removeHit = sput("remove_Hit")
s_Get        = sput("Get")
s_PlayerController = sput("PlayerController")
s_Enemy = sput("Enemy"); s_Weapon = sput("Weapon"); s_MyFlags = sput("MyFlags")
s_Vec3 = sput("Vec3"); s_MyGame = sput("MyGame")
s_IThing = sput("IThing"); s_Container1 = sput("Container`1")
s_Health = sput("Health"); s_Hit = sput("Hit")
s_Tp = sput("T"); s_Up = sput("U"); s_pvalue = sput("value"); s_pobj = sput("obj")

# Tip tanimlari (meta.types sirasi):
#   (nameIdx, nsIdx, parent, flags, fs, ms, fc, mc, isvt, isenum, isifc, tok,
#    gcIdx, ifcStart, ifcCount, propStart, evStart, propCount, evCount)
# parent = Il2CppType tablo indexleri (0 Object, 1 Enum, 2 ValueType)
# il2cppTypeIdx = 8 + tip sirasi (8..14)
GC_NONE = -1
types = [
    (s_PlayerController, s_MyGame, 0, 0x00000005, 0, 0, 7, 8, 0, 0, 0, 0x02000001,
     GC_NONE, 0, 1, 0, 0, 1, 1),
    (s_Enemy,            s_MyGame, 0, 0x00000005, 7, 8, 1, 2, 0, 0, 0, 0x02000002,
     GC_NONE, 0, 0, 0, 0, 0, 0),
    (s_Weapon,           s_MyGame, 0, 0x00000005, 8, 10, 1, 2, 0, 0, 0, 0x02000003,
     GC_NONE, 0, 0, 0, 0, 0, 0),
    (s_MyFlags,          s_MyGame, 1, 0x00000105, 9, 12, 4, 0, 0, 1, 0, 0x02000004,
     GC_NONE, 0, 0, 0, 0, 0, 0),
    (s_Vec3,             s_MyGame, 2, 0x00000109, 13, 12, 3, 2, 1, 0, 0, 0x02000005,
     GC_NONE, 0, 0, 0, 0, 0, 0),
    (s_IThing,           s_MyGame, -1, 0x000000A1, 0, 0, 0, 0, 0, 0, 1, 0x02000006,
     GC_NONE, 0, 0, 0, 0, 0, 0),
    (s_Container1,       s_MyGame, 0, 0x00000005, 16, 14, 1, 2, 0, 0, 0, 0x02000007,
     0, 0, 0, 0, 0, 0, 0),
]

# Alanlar: (name, il2cppTypeIdx, token, flags)
fields = [
    (s_health, 4, 0x04000001, 0x0006),      # PlayerController.health (R4)
    (s_name, 5, 0x04000002, 0x0006),        # name (STRING)
    (s_speed, 4, 0x04000003, 0x0006),
    (s_isAlive, 6, 0x04000004, 0x0006),     # BOOLEAN
    (s_nextWeapon, 10, 0x04000005, 0x0006), # CLASS Weapon
    (s_inventory, 15, 0x04000006, 0x0006),  # SZARRAY Weapon
    (s_cache, 18, 0x04000007, 0x0006),      # GENERICINST Container`1<I4>  (v2)
    (s_grid, 19, 0x04000008, 0x0006),       # ARRAY R4 rank 2            (v2)
    (s_damage, 4, 0x04000009, 0x0006),      # Weapon.damage
    (s_value__, 3, 0x0400000A, 0x1806),     # MyFlags.value__ (I4)
    (s_Red, 3, 0x0400000B, 0x0056),
    (s_Green, 3, 0x0400000C, 0x0056),
    (s_Blue, 3, 0x0400000D, 0x0056),
    (s_x, 4, 0x0400000E, 0x0006),
    (s_y, 4, 0x0400000F, 0x0006),
    (s_z, 4, 0x04000010, 0x0006),
    (s_data, 17, 0x04000011, 0x0006),       # Container`1.data VAR(0)    (v2)
]
# Metodlar: (name, ret il2cppTypeIdx, paramStart, pCount, token, flags, gcIdx)
methods = [
    (s_ctor, 7, -1, 0, 0x06000001, 0x1886, GC_NONE),        # 0 PC..ctor
    (s_Update, 7, 0, 1, 0x06000002, 0x0006, GC_NONE),       # 1 (damage: F4)
    (s_TakeDamage, 6, 1, 1, 0x06000003, 0x0006, GC_NONE),   # 2 (amount: byref R4)
    (s_OnHit, 7, -1, 0, 0x06000004, 0x0406, GC_NONE),       # 3 abstract
    (s_getHealth, 4, -1, 0, 0x06000005, 0x0006, GC_NONE),   # 4 get_Health -> R4
    (s_setHealth, 7, 2, 1, 0x06000006, 0x0006, GC_NONE),    # 5 set_Health(value: R4)
    (s_addHit, 7, 3, 1, 0x06000007, 0x0006, GC_NONE),       # 6 add_Hit(obj: Object)
    (s_removeHit, 7, 4, 1, 0x06000008, 0x0006, GC_NONE),    # 7 remove_Hit(obj: Object)
    (s_Spawn, 10, -1, 0, 0x06000009, 0x0006, GC_NONE),      # 8 Enemy.Spawn -> Weapon
    (s_ctor, 7, -1, 0, 0x0600000A, 0x1886, GC_NONE),        # 9 Enemy..ctor
    (s_GetDamage, 4, -1, 0, 0x0600000B, 0x0006, GC_NONE),   # 10 Weapon.GetDamage -> R4
    (s_ctor, 7, -1, 0, 0x0600000C, 0x1886, GC_NONE),        # 11 Weapon..ctor
    (s_Magnitude, 4, -1, 0, 0x0600000D, 0x0006, GC_NONE),   # 12 Vec3.Magnitude -> R4
    (s_ctor, 7, -1, 0, 0x0600000E, 0x1886, GC_NONE),        # 13 Vec3..ctor
    (s_ctor, 7, -1, 0, 0x0600000F, 0x1886, GC_NONE),        # 14 Container`1..ctor
    (s_Get, 20, -1, 0, 0x06000010, 0x0006, 1),              # 15 Get() -> MVAR(0) (v2)
]
params = [
    (s_damage, 0x08000001, 4),      # F4
    (s_amount, 0x08000002, 16),     # BYREF R4
    (s_pvalue, 0x08000003, 4),      # set_Health value: R4
    (s_pobj, 0x08000004, 0),        # add_Hit obj: Object (CLASS)
    (s_pobj, 0x08000005, 0),        # remove_Hit obj: Object (CLASS)
]
# enum sabitleri: fieldIndex -> (il2cppTypeIdx, dataIndex)
enum_defaults = [
    (10, 3, 0),   # Red  -> defdata[0..4]   = 1
    (11, 3, 4),   # Green-> defdata[4..8]   = 2
    (12, 3, 8),   # Blue -> defdata[8..12]  = 4
]
# v2: property + event + interface + generic tablolari
properties = [
    # name, get(global), set(global), attrs, token
    (s_Health, 4, 5, 0, 0x54000001),
]
events = [
    # name, type(il2cppTypeIdx), add, remove, raise, token
    (s_Hit, 0, 6, 7, -1, 0x14000001),
]
interfaces = [5]          # PlayerController implements meta.types[5] = IThing
generic_containers = [
    (6, 1, 0),            # owner=Container`1 (tip), paramCount=1, start=0
    (15, 1, 1),           # owner=Get (metod), paramCount=1, start=1
]
generic_parameters = [
    (0, s_Tp, 0, 0, 0, 0),   # T: container 0, num=0
    (1, s_Up, 0, 0, 0, 0),   # U: container 1 (metod), num=0
]

# TypeDefinition satirlari (88 bayt, v25+)
# alan sirasi: name,ns,byval,declaring,parent,elem,genericContainer | flags |
# 8 start (field,method,event,property,nested,interfaces,vtable,ifoff) |
# 8 u16 (method,property | field,event | nested,vtable | ifc,ifoff) |
# bitfield | token
type_rows = bytearray()
for (ti_seq, (name, ns, parent, flags, fs, ms, fc, mc, isvt, isenum, isifc, tok,
              gcIdx, ifcStart, ifcCount, propStart, evStart, propCount, evCount)) in enumerate(types):
    il2idx = 8 + ti_seq
    row = bytearray()
    for v in (name, ns, il2idx, -1, parent, il2idx, gcIdx):
        row += U32(v & 0xFFFFFFFF)
    row += U32(flags)
    for v in (fs, ms, evStart, propStart, 0, ifcStart, 0, 0):   # 8 start alani
        row += U32(v)
    row += U16(mc) + U16(propCount)
    row += U16(fc) + U16(evCount)
    row += U16(0) + U16(0)           # nested, vtable
    row += U16(ifcCount) + U16(0)    # ifc, ifoff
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
for (nm, ret, ps, pc, tok, fl, gcIdx) in methods:
    row = bytearray()
    row += U32(nm) + U32(0xFFFFFFFF) + U32(ret & 0xFFFFFFFF)
    row += U32(ps & 0xFFFFFFFF)
    row += U32(gcIdx & 0xFFFFFFFF)   # genericContainer
    row += U32(tok)
    row += U16(fl) + U16(0) + U16(0) + U16(pc)
    assert len(row) == 32
    method_rows += row

# Param satirlari (12 bayt): name, token, typeIdx
param_rows = bytearray()
for (nm, tok, ti) in params:
    param_rows += U32(nm) + U32(tok) + U32(ti & 0xFFFFFFFF)

# Property (20 bayt): name, get, set, attrs, token
property_rows = bytearray()
for (nm, g, st, attrs, tok) in properties:
    property_rows += U32(nm) + U32(g) + U32(st) + U32(attrs) + U32(tok)

# Event (24 bayt): name, type, add, remove, raise, token
event_rows = bytearray()
for (nm, ti, add, rem, raise_, tok) in events:
    event_rows += U32(nm) + U32(ti & 0xFFFFFFFF) + U32(add & 0xFFFFFFFF) + \
                  U32(rem & 0xFFFFFFFF) + U32(raise_ & 0xFFFFFFFF) + U32(tok)

# interfaces (4 bayt x): TypeIndex[]
interfaces_rows = b"".join(U32(v & 0xFFFFFFFF) for v in interfaces)

# genericContainers (12 bayt): owner, paramCount, paramStart
gc_rows = bytearray()
for (owner, cnt, start) in generic_containers:
    gc_rows += U32(owner & 0xFFFFFFFF) + U32(cnt) + U32(start)

# genericParameters (16 bayt): owner, nameIdx, cs i16, cc i16, num u16, flags u16
gp_rows = bytearray()
for (owner, nmIdx, cs, cc, num, flg) in generic_parameters:
    gp_rows += U32(owner & 0xFFFFFFFF) + U32(nmIdx) + U16(cs) + U16(cc) + U16(num) + U16(flg)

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
off_events          = add_section(bytes(event_rows))
off_properties      = add_section(bytes(property_rows))
off_methods         = add_section(bytes(method_rows))
off_paramDefValues  = add_section(b"")
off_fieldDefValues  = add_section(bytes(fv_rows))
off_fieldDefData    = add_section(bytes(defdata))
off_fieldMarshaled  = add_section(b"")
off_parameters      = add_section(bytes(param_rows))
off_fields          = add_section(bytes(field_rows))
off_genericParams   = add_section(bytes(gp_rows))
off_genericCons     = add_section(b"")
off_genericCont     = add_section(bytes(gc_rows))
off_nestedTypes     = add_section(b"")
off_interfaces      = add_section(bytes(interfaces_rows))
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

# 1) Il2CppType tablosu (21 tip x 12 bayt)
#    data (8B) + bits (4B: type<<16 | attrs | byref<<30 | pinned<<31)
def il2type(data, kind, byref=False, pinned=False):
    bits = ((kind & 0xFF) << 16) | (0x40000000 if byref else 0) | (0x80000000 if pinned else 0)
    return U64(data) + U32(bits)

# klass nesneleri: +0x10 namePtr, +0x18 nsPtr (gerisi 0)
klass_name = {
    "Object": "System", "Enum": "System", "ValueType": "System",
    "PlayerController": "MyGame", "Enemy": "MyGame", "Weapon": "MyGame",
    "MyFlags": "MyGame", "Vec3": "MyGame",
    "IThing": "MyGame", "Container`1": "MyGame",
}

# rodata yerlesimi (stringler)
rodata = bytearray()
def roadd(s):
    off = len(rodata)
    rodata.extend(s.encode() + b"\x00")
    return RODATA_VA + off

# stringleri rodata'ya koy (ayni adlar meta stringlerinden bagimsiz)
klass_name_va = {}
for k in klass_name:
    klass_name_va[k] = (roadd(k), roadd(klass_name[k]))

# Il2CppType VA'larini planla (data bolumu duzeni)
# sirasi: Il2CppType[21], klass[10], typesPtr[21], fieldOffsetsPtr[7],
#         fo_PC[7 i32], fo_Vec3[3 i32], genericClass, genericInst, argv,
#         arrayType, arrayBounds, methodPointers[16], stub'lar text'te,
#         CGM, MetadataRegistration
TYPE_COUNT = 21
FO_COUNT = 7
METHOD_COUNT = 16

size_types = 12 * TYPE_COUNT
off_klass = size_types
size_klass = 32 * len(klass_name)   # Il2CppClass header: 0x00-0x1F (name+0x10, ns+0x18)
off_typesptr = off_klass + size_klass
off_foptr = off_typesptr + 8 * TYPE_COUNT
off_fopc = off_foptr + 8 * FO_COUNT
off_fopc_size = 4 * 7
off_fovec = off_fopc + off_fopc_size
off_fovec_size = 4 * 3
# 8-bayt hiza pad: CGM taramasi slotlari va += pointer_size adimiyla okur;
# Il2CppGenericClass/Inst/methodPointers/CGM objeleri 8-hizali OLMALI.
_pad8 = (8 - ((off_fovec + off_fovec_size) % 8)) % 8
off_gc = off_fovec + off_fovec_size + _pad8       # Il2CppGenericClass 16B
off_ginst = off_gc + 16                       # Il2CppGenericInst 16B
off_argv = off_ginst + 16                     # argv: 1 ptr 8B
off_arrtype = off_argv + 8                    # Il2CppArrayType 24B
off_bounds = off_arrtype + 24                 # bounds: 2 x 16B
off_mp = off_bounds + 32
off_cgm = off_mp + 8 * METHOD_COUNT
off_mr = off_cgm + 0x20
assert off_gc % 8 == 0 and off_mp % 8 == 0 and off_cgm % 8 == 0, "8-hiza gereksinimi"

def va_at(base_off, off):
    return DATA_VA + base_off + off

klass_va = {k: va_at(off_klass, i * 32) for i, k in enumerate(klass_name)}
types_ptr_va = va_at(0, off_typesptr)
fo_ptr_va = va_at(0, off_foptr)
fo_pc_va = va_at(0, off_fopc)
fo_vec_va = va_at(0, off_fovec)
gc_va = va_at(0, off_gc)
ginst_va = va_at(0, off_ginst)
argv_va = va_at(0, off_argv)
arrtype_va = va_at(0, off_arrtype)
bounds_va = va_at(0, off_bounds)
mp_va = va_at(0, off_mp)
cgm_va = va_at(0, off_cgm)
mr_va = va_at(0, off_mr)

# Il2CppType icerikleri (index -> data/kind)
T_OBJECT, T_ENUM, T_VALUETYPE = 0, 1, 2
T_I4, T_R4, T_STRING, T_BOOL, T_VOID = 3, 4, 5, 6, 7
T_PC, T_ENEMY, T_WEAPON, T_MYFLAGS, T_VEC3 = 8, 9, 10, 11, 12
T_ITHING, T_CONTAINER = 13, 14
T_SZARRAY_WEAPON, T_BYREF_R4 = 15, 16
T_VAR, T_GENERIC, T_ARRAY, T_MVAR = 17, 18, 19, 20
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
    (klass_va["IThing"], 0x12),
    (klass_va["Container`1"], 0x12),
    (va_at(0, 10 * 12), 0x1D),    # SZARRAY -> Il2CppType[10] (Weapon) VA
    (0, 0x08),                    # BYREF R4: kind I4, bits'te byref biti
    (0, 0x13),                    # VAR: data = genericParameters index 0 (T)
    (gc_va, 0x15),                # GENERICINST: Il2removeClass (Container`1<I4>)
    (arrtype_va, 0x14),           # ARRAY: R4 rank 2 + bounds
    (1, 0x1E),                    # MVAR: data = genericParameters index 1 (U)
]
type_bytes = bytearray()
for i, (dva, kind) in enumerate(type_defs):
    byref = (i == T_BYREF_R4)
    bits = ((kind & 0xFF) << 16) | (0x40000000 if byref else 0)
    type_bytes += U64(dva) + U32(bits)
assert len(type_defs) == TYPE_COUNT

# klass icerikleri: +0x10 namePtr +0x18 nsPtr
klass_bytes = bytearray()
for k in klass_name:
    nva, nsva = klass_name_va[k]
    klass_bytes += U64(0) * 2 + U64(nva) + U64(nsva)  # 32 bayt / klass

# Il2CppType tablo VA -> index haritasi icin SZARRAY data dogru olmali:
# tip 15 data = va_at(0, 10*12) = tip 10 VA  ✓

# typesPtr dizisi
type_va = [va_at(0, i * 12) for i in range(TYPE_COUNT)]
types_ptr_bytes = b"".join(U64(t) for t in type_va)
# fieldOffsets: 7 tip (PC, Enemy, Weapon, MyFlags, Vec3, IThing, Container`1)
fo_pc = b"".join(U32(v) for v in (0x28, 0x30, 0x34, 0x38, 0x40, 0x48, 0x50))
fo_vec = b"".join(U32(v) for v in (0x10, 0x14, 0x18))
fo_ptr_bytes = U64(fo_pc_va) + U64(0) + U64(0) + U64(0) + U64(fo_vec_va) + U64(0) + U64(0)
# v2 generic objeler
gc_bytes = U64(klass_va["Container`1"]) + U64(ginst_va)       # type + context.class_inst
ginst_bytes = U32(1) + U32(0) + U64(argv_va)                  # count + pad + argv
argv_bytes = U64(type_va[T_I4])                               # arg 0: I4
arrtype_bytes = U64(type_va[T_R4]) + U64(2) + U64(bounds_va)  # etype + rank + bounds
bounds_bytes = U64(2) + U64(0) + U64(3) + U64(0)              # [2,0] [3,0]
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
data_bytes += b"\x00" * _pad8
data_bytes += gc_bytes
data_bytes += ginst_bytes
data_bytes += argv_bytes
data_bytes += arrtype_bytes
data_bytes += bounds_bytes
data_bytes += mp_bytes
data_bytes += cgm_bytes
data_bytes += mr
assert len(data_bytes) == off_mr + 0x70, (len(data_bytes), off_mr)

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

# stub'lar: .text'te 16 x 8 bayt dummy (methodPointer hedefleri)
stub = bytearray()
for i in range(METHOD_COUNT):
    stub += U64(0)

elf = build_elf()
with open(os.path.join(OUT, "libil2cpp.so"), "wb") as f:
    f.write(elf)

# ---------------------------------------------------------------------------
# expected.json
# ---------------------------------------------------------------------------
PC_TD_RID = 5          # <Module>=1, AddressAttribute=2, TokenAttribute=3,
                       # FieldOffsetAttribute=4, PlayerController=5 ...
ITD_RID = 10           # IThing
CTD_RID = 11           # Container`1
GET_M_RID = 19         # Get metodu (3 attr ctor + 16 = 19; son metod)
GETM_M_RID = 8         # get_Health (PC rid 4..11)
SETM_M_RID = 9
ADDM_M_RID = 10
REMM_M_RID = 11
exp = {
    "metaVersion": "27",
    "acsImage": "Assembly-CSharp.dll",
    "dllFile": "Assembly-CSharp.dll",
    "typeDefs": ["<Module>", "AddressAttribute", "TokenAttribute",
                 "FieldOffsetAttribute", "PlayerController", "Enemy",
                 "Weapon", "MyFlags", "Vec3", "IThing", "Container`1"],
    "fieldRows": 22,
    "methodRows": 19,
    "paramRows": 10,
    "memberRefRows": 2,
    "constantRows": 3,
    "assemblyRefRows": 1,
    "typeRefRows": 4,
    "typeRefNames": [["Object", "System"], ["Attribute", "System"],
                     ["Enum", "System"], ["ValueType", "System"]],
    "customAttrRows": 65,
    "enumValues": {"Red": 1, "Green": 2, "Blue": 4},
    "fieldNames": ["RVA", "Offset", "VA", "Token", "Offset",
                   "health", "name", "speed", "isAlive", "nextWeapon",
                   "inventory", "cache", "grid", "damage", "value__",
                   "Red", "Green", "Blue", "x", "y", "z", "data"],
    "methodNames": [".ctor", ".ctor", ".ctor",
                    ".ctor", "Update", "TakeDamage", "OnHit",
                    "get_Health", "set_Health", "add_Hit", "remove_Hit",
                    "Spawn", ".ctor", "GetDamage", ".ctor",
                    "Magnitude", ".ctor", ".ctor", "Get"],
    "abstractMethods": ["OnHit"],
    "fieldOffsetAttrs": {"health": "0x28", "name": "0x30", "speed": "0x34",
                         "isAlive": "0x38", "nextWeapon": "0x40",
                         "inventory": "0x48", "cache": "0x50",
                         "x": "0x10", "y": "0x14", "z": "0x18"},
    "typeTokens": {"PlayerController": "0x02000001", "Enemy": "0x02000002",
                   "Weapon": "0x02000003", "MyFlags": "0x02000004",
                   "Vec3": "0x02000005", "IThing": "0x02000006",
                   "Container`1": "0x02000007"},
    "methodTokenByGlobal": {str(i): "0x%08X" % m[4] for i, m in enumerate(methods)},
    "methodVaByGlobal": {str(i): "0x%X" % stub_va[i] for i in range(METHOD_COUNT)},
    "imageBase": 0,
    # ---- v2 dogrulamalari ------------------------------------------------
    "interfaceImplRows": 1,
    "interfaceImpl": {"classRid": PC_TD_RID,
                      "ifaceCoded": (ITD_RID << 2) | 0},
    "genericParamRows": 2,
    "genericParams": [
        {"num": 0, "flags": 0, "owner": (CTD_RID << 2) | 0, "name": "T"},
        {"num": 0, "flags": 0, "owner": (GET_M_RID << 2) | 1, "name": "U"},
    ],
    "propertyRows": 1, "propertyMapRows": 1,
    "property": {"name": "Health", "flags": 0,
                 "sig": [0x08, 0x0C],                      # PROPERTY + R4 (0x0C)
                 "mapParent": PC_TD_RID, "mapFirst": 1},
    "eventRows": 1, "eventMapRows": 1,
    "event": {"name": "Hit", "flags": 0,
              "typeCoded": (1 << 2) | 1,                    # TypeRef Object
              "mapParent": PC_TD_RID, "mapFirst": 1},
    "methodSemRows": 4,
    "methodSems": [
        {"sem": 0x0002, "method": GETM_M_RID, "assoc": (1 << 1) | 0},
        {"sem": 0x0001, "method": SETM_M_RID, "assoc": (1 << 1) | 0},
        {"sem": 0x0008, "method": ADDM_M_RID, "assoc": (1 << 1) | 1},
        {"sem": 0x0010, "method": REMM_M_RID, "assoc": (1 << 1) | 1},
    ],
    # imza bayt kontrolleri (blob ham icerigi; ECMA: R4=0x0C, I4=0x08,
    # Object = 0x12 CLASS + coded TypeRef (rid 1 -> 5))
    "fieldSigs": {
        "cache": [0x06, 0x15, (CTD_RID << 2) | 0, 0x0A, 0x01, 0x08],
        "data": [0x06, 0x13, 0x00],
        "grid": [0x06, 0x14, 0x0C, 0x02, 0x02, 0x02, 0x03, 0x00],
        # ARRAY: 14 + elem(R4=0x0C) + rank(2) + numSizes(2) + sizes(2,3)
        #        + numLo(0) - lobounds tamami 0 -> yazilmaz (dnlib kurali)
    },
    "methodSigs": {
        "Get": [0x20, 0x00, 0x1E, 0x00],                   # MVAR(0) donus
        "set_Health": [0x20, 0x01, 0x01, 0x0C],            # void value:R4
        "add_Hit": [0x20, 0x01, 0x01, 0x12, 0x05],         # void obj:Object(CLASS)
    },
}
with open(os.path.join(OUT, "expected.json"), "w") as f:
    json.dump(exp, f, indent=2, ensure_ascii=False)

print("fixture yazildi:", OUT)
print("  metadata:", len(metadata), "bayt; elf:", len(elf), "bayt")
