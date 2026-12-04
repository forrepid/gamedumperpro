#!/usr/bin/env python3
# ============================================================================
# DumperPro test - AsmWriter (DummyDll) bagimsiz dogrulayici.
#
# Uretilen managed DLL'i ECMA-335 / PE spec'e gore SIFIRDAN okur (yazicidaki
# hesaplarin aynisi BAGIMSIZ olarak yeniden yapilir) ve expected.json ile
# esleştirir:
#   1) PE: machine I386, CLR data dir (RVA/size), CLI header ILONLY flag
#   2) BSJB metadata root: magic, version, 5 stream, stream offsetleri
#   3) #~ header: HeapSizes baytlari, ValidMask, Rows
#   4) Satir boyutlari coded-index/heaps genislikleriyle BAGIMSIZ hesap, akis
#      okunur; her tablo expected ile eslesir (isimler, sayilar, coded parent)
#   5) CustomAttribute blob'lari parse edilir ([Token]/[Address]/[FieldOffset]
#      degerleri beklenen token/VA'larla karsilastirilir)
#   6) Constant tablosu enum degerleri (Red=1/Green=2/Blue=4, I4)
#   7) IL govde dogrulama: MethodDef RVA -> dosya ofseti -> small header +
#      ret (0x2A) / ldarg.0+call+ret (attribute ctor)
#
# Kullanim: asmwriter_verify.py <dll> <expected.json> [--image Adi]
# Cikis: PASS/FAIL satirlari; exit kod 0/1.
# ============================================================================
import json
import struct
import sys

try:
    import pefile
except ImportError:
    print("FAIL pefile kurulu degil (pip install pefile)")
    sys.exit(1)

dll_path, exp_path = sys.argv[1], sys.argv[2]
exp = json.load(open(exp_path, encoding="utf-8"))

fails = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)

data = open(dll_path, "rb").read()
pe = pefile.PE(dll_path)

# ---------------------------------------------------------------------------
# 1) PE / CLI
# ---------------------------------------------------------------------------
check(pe.FILE_HEADER.Machine == 0x14C, "PE Machine I386 (0x14C)")
check(pe.FILE_HEADER.Characteristics & 0x2000 != 0, "Characteristics DLL")
clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
check(clr.VirtualAddress == 0x2000, "CLR dir RVA == 0x2000")
check(clr.Size == 0x48, "CLI header boyut == 0x48")
cli_off = pe.get_offset_from_rva(clr.VirtualAddress)
cb = struct.unpack_from("<I", data, cli_off)[0]
check(cb == 0x48, "CLI cb == 0x48")
flags = struct.unpack_from("<I", data, cli_off + 16)[0]
check(flags & 1 == 1, "COMIMAGE_FLAGS_ILONLY")
meta_rva, meta_size = struct.unpack_from("<II", data, cli_off + 8)

# ---------------------------------------------------------------------------
# 2) BSJB
# ---------------------------------------------------------------------------
mo = pe.get_offset_from_rva(meta_rva)
sig, major, minor, _res, ver_len = struct.unpack_from("<IHHII", data, mo)
check(sig == 0x424A5342, "BSJB magic")
ver = data[mo + 16: mo + 16 + ver_len].rstrip(b"\x00").decode()
check(ver == "v4.0.30319", "metadata version v4.0.30319")
n_streams = struct.unpack_from("<H", data, mo + 16 + ver_len + 2)[0]
check(n_streams == 5, "stream sayisi 5")
p = mo + 16 + ver_len + 4
streams = {}
for _ in range(n_streams):
    soff, ssize = struct.unpack_from("<II", data, p)
    p += 8
    e = data.index(b"\x00", p)
    name = data[p:e].decode()
    p = e + 1
    while (p - mo) % 4:
        p += 1
    streams[name] = (soff, ssize)
check("#~" in streams and "#Strings" in streams and "#Blob" in streams and
      "#GUID" in streams and "#US" in streams,
      "stream adlari: " + ",".join(sorted(streams.keys())))

# stream mutlak offsetleri
tso, tss = streams["#~"]
tso += mo
sso, _ = streams["#Strings"]; sso += mo
bso, _ = streams["#Blob"]; bso += mo
gso, gss = streams["#GUID"]; gso += mo

def get_string(off):
    e = data.index(b"\x00", sso + off)
    return data[sso + off: e].decode("utf-8", "replace")

def read_blob(off):
    q = bso + off
    b0 = data[q]
    if b0 & 0x80 == 0:
        ln, adv = b0, 1
    elif b0 & 0xC0 == 0x80:
        ln = ((b0 & 0x3F) << 8) | data[q + 1]
        adv = 2
    else:
        ln = ((b0 & 0x1F) << 24) | (data[q + 1] << 16) | (data[q + 2] << 8) | data[q + 3]
        adv = 4
    return data[q + adv: q + adv + ln]

def parse_blob_strs(blob):
    # custom attribute value: [01 00] + SerString fixed args + NumNamed u16
    assert blob[0] == 0x01 and blob[1] == 0x00, "attr prolog"
    q = 2
    vals = []
    while q < len(blob):
        if q + 2 == len(blob):
            nn = struct.unpack_from("<H", blob, q)[0]
            check(nn == 0, "NumNamed == 0")
            break
        b0 = blob[q]
        if b0 & 0x80 == 0:
            ln, adv = b0, 1
        elif b0 & 0xC0 == 0x80:
            ln = ((b0 & 0x3F) << 8) | blob[q + 1]
            adv = 2
        else:
            ln = ((b0 & 0x1F) << 24) | (blob[q + 1] << 16) | (blob[q + 2] << 8) | blob[q + 3]
            adv = 4
        vals.append(blob[q + adv: q + adv + ln].decode("utf-8", "replace"))
        q += adv + ln
    return vals

# ---------------------------------------------------------------------------
# 3) #~ header
# ---------------------------------------------------------------------------
t_rsv, t_maj, t_min, heap_sizes, t_rsv2, valid_mask, sorted_mask = \
    struct.unpack_from("<IBBBBQQ", data, tso)
check(valid_mask & (1 << 0) != 0, "ValidMask: Module biti")
for bit, nm in [(1, "TypeRef"), (2, "TypeDef"), (4, "Field"), (6, "MethodDef"),
                (8, "Param"), (9, "InterfaceImpl"), (10, "MemberRef"),
                (11, "Constant"), (12, "CustomAttribute"),
                (18, "EventMap"), (19, "Event"), (20, "PropertyMap"),
                (21, "Property"), (22, "MethodSemantics"), (23, "AssemblyRef"),
                (42, "GenericParam")]:
    check(valid_mask & (1 << bit) != 0, "ValidMask: %s biti" % nm)
# SortedMask: sirali tablolar (InterfaceImpl/EventMap/PropertyMap/
# MethodSemantics/GenericParam) mevcutsa bitleri set olmali
exp_sorted = 0
for b in (9, 18, 20, 22, 42):
    if valid_mask & (1 << b):
        exp_sorted |= 1 << b
check(sorted_mask == exp_sorted, "SortedMask == 0x%X (sirali tablolar)" % exp_sorted)

rows = {}
p = tso + 24
bit = 0
order = []   # (bit, name)
names = {0: "Module", 1: "TypeRef", 2: "TypeDef", 4: "Field", 6: "MethodDef",
         8: "Param", 9: "InterfaceImpl", 10: "MemberRef", 11: "Constant",
         12: "CustomAttribute", 18: "EventMap", 19: "Event", 20: "PropertyMap",
         21: "Property", 22: "MethodSemantics", 23: "AssemblyRef",
         42: "GenericParam"}
for b in range(64):
    if valid_mask & (1 << b):
        order.append(b)
while order:
    b = order.pop(0)
    rows[names[b]] = struct.unpack_from("<I", data, p)[0]
    p += 4

# beklenen satir sayilari
check(rows.get("Module") == 1, "Module rows == 1")
check(rows.get("TypeRef") == exp["typeRefRows"], "TypeRef rows == %d" % exp["typeRefRows"])
check(rows.get("TypeDef") == len(exp["typeDefs"]), "TypeDef rows == %d" % len(exp["typeDefs"]))
check(rows.get("Field") == exp["fieldRows"], "Field rows == %d" % exp["fieldRows"])
check(rows.get("MethodDef") == exp["methodRows"], "MethodDef rows == %d" % exp["methodRows"])
check(rows.get("Param") == exp["paramRows"], "Param rows == %d" % exp["paramRows"])
check(rows.get("InterfaceImpl") == exp["interfaceImplRows"],
      "InterfaceImpl rows == %d" % exp["interfaceImplRows"])
check(rows.get("MemberRef") == exp["memberRefRows"], "MemberRef rows == %d" % exp["memberRefRows"])
check(rows.get("Constant") == exp["constantRows"], "Constant rows == %d" % exp["constantRows"])
check(rows.get("CustomAttribute") == exp["customAttrRows"],
      "CustomAttribute rows == %d" % exp["customAttrRows"])
check(rows.get("EventMap") == exp["eventMapRows"], "EventMap rows == %d" % exp["eventMapRows"])
check(rows.get("Event") == exp["eventRows"], "Event rows == %d" % exp["eventRows"])
check(rows.get("PropertyMap") == exp["propertyMapRows"],
      "PropertyMap rows == %d" % exp["propertyMapRows"])
check(rows.get("Property") == exp["propertyRows"], "Property rows == %d" % exp["propertyRows"])
check(rows.get("MethodSemantics") == exp["methodSemRows"],
      "MethodSemantics rows == %d" % exp["methodSemRows"])
check(rows.get("AssemblyRef") == exp["assemblyRefRows"],
      "AssemblyRef rows == %d" % exp["assemblyRefRows"])
check(rows.get("GenericParam") == exp["genericParamRows"],
      "GenericParam rows == %d" % exp["genericParamRows"])

# ---------------------------------------------------------------------------
# 4) satir akisi (bagimsiz genislik hesabi)
# ---------------------------------------------------------------------------
nTr = rows.get("TypeRef", 0); nTd = rows.get("TypeDef", 0)
nFl = rows.get("Field", 0); nMd = rows.get("MethodDef", 0)
nPr = rows.get("Param", 0); nMr = rows.get("MemberRef", 0)
nCo = rows.get("Constant", 0); nCa = rows.get("CustomAttribute", 0)
nAr = rows.get("AssemblyRef", 0)
nIfc = rows.get("InterfaceImpl", 0)
nGp = rows.get("GenericParam", 0)
nEvt = rows.get("Event", 0); nPrp = rows.get("Property", 0)
nMs = rows.get("MethodSemantics", 0)

strW = 4 if (tss if "#Strings" in streams else 0) > 0xFFFF else 2
blobW = 4 if (streams["#Blob"][1]) > 0xFFFF else 2
def wcoded(max_rid, bits):
    return 2 if max_rid <= (1 << (16 - bits)) - 1 else 4
def wrid(n):
    return 2 if n <= 0xFFFF else 4

tdorW = wcoded(max(nTd, nTr, 1), 2)
scopeW = wcoded(max(1, nAr, nTr), 2)
hasCstW = wcoded(max(nFl, nPr, 1), 2)
hasCaW = wcoded(max(nMd, nFl, nTr, nTd, nPr, nMr, 1), 5)
catW = wcoded(max(nMd, nMr, 1), 3)
mrpW = wcoded(max(nTr, 1), 3)
ifcClsW = wrid(nTd)
gpOwnW = wcoded(max(nTd, nMd, 1), 1)
hasSemW = wcoded(max(nPrp, nEvt, 1), 1)
semMdW = wrid(nMd)
pmLstW = wrid(nPrp)
emLstW = wrid(nEvt)
fW, mW, pW = wrid(nFl), wrid(nMd), wrid(nPr)

def r16(q): return struct.unpack_from("<H", data, q)[0]
def r32(q): return struct.unpack_from("<I", data, q)[0]
def rstr(q): return struct.unpack_from("<" + ("H" if strW == 2 else "I"), data, q)[0]
def rblob(q): return struct.unpack_from("<" + ("H" if blobW == 2 else "I"), data, q)[0]

def adv(q, w):
    return q + w

# --- Module (1) ---
gen = r16(p); p += 2
mod_name = get_string(rstr(p)); p += strW
p += 2 * 3  # mvid/encId/encBaseId (2 baytlik GUID offsetleri)
check(mod_name == exp["acsImage"], "Module.Name == %s" % exp["acsImage"])
check(gen == 0, "Module.Generation == 0")

# --- TypeRef ---
type_refs = []
for _ in range(nTr):
    p = adv(p, scopeW)
    nm = get_string(rstr(p)); p += strW
    ns = get_string(rstr(p)); p += strW
    type_refs.append((ns, nm))
got_trs = sorted(type_refs)
exp_trs = sorted((ns, nm) for nm, ns in exp["typeRefNames"])
check(got_trs == exp_trs, "TypeRef (ns,name) setleri eslesiyor: %s" % str(got_trs))

# --- TypeDef ---
typedefs = []
for _ in range(nTd):
    fl = r32(p); p += 4
    nm = get_string(rstr(p)); p += strW
    ns = get_string(rstr(p)); p += strW
    ext = struct.unpack_from("<" + ("H" if tdorW == 2 else "I"), data, p)[0]; p += tdorW
    flist = struct.unpack_from("<" + ("H" if fW == 2 else "I"), data, p)[0]; p += fW
    mlist = struct.unpack_from("<" + ("H" if mW == 2 else "I"), data, p)[0]; p += mW
    typedefs.append({"name": nm, "ns": ns, "flags": fl, "extends": ext,
                     "fieldList": flist, "methodList": mlist})
got_names = [t["name"] for t in typedefs]
check(got_names == exp["typeDefs"], "TypeDef isimleri sirasi eslesiyor: %s" % str(got_names))

# --- Field ---
field_names = []
field_flags = []
field_sigs = {}
for _ in range(nFl):
    fl = r16(p); p += 2
    nm = get_string(rstr(p)); p += strW
    sig = read_blob(rblob(p)); p += blobW
    field_names.append(nm)
    field_flags.append(fl)
    field_sigs[nm] = list(sig)
check(field_names == exp["fieldNames"], "Field isimleri sirasi eslesiyor")
check(field_flags[0] == 0x0006, "attribute alan flag'i public (RVA)")
for nm, expsig in exp["fieldSigs"].items():
    check(field_sigs.get(nm) == expsig,
          "Field sig %s == %s" % (nm, " ".join("%02X" % b for b in expsig)))

# --- MethodDef ---
methods = []
method_sigs = {}
for _ in range(nMd):
    rva = r32(p); p += 4
    impl = r16(p); p += 2
    fl = r16(p); p += 2
    nm = get_string(rstr(p)); p += strW
    sig = read_blob(rblob(p)); p += blobW
    plist = struct.unpack_from("<" + ("H" if pW == 2 else "I"), data, p)[0]; p += pW
    methods.append({"name": nm, "rva": rva, "flags": fl, "impl": impl})
    method_sigs[nm] = list(sig)
for nm, expsig in exp["methodSigs"].items():
    check(method_sigs.get(nm) == expsig,
          "Method sig %s == %s" % (nm, " ".join("%02X" % b for b in expsig)))
got_m = [m["name"] for m in methods]
check(got_m == exp["methodNames"], "MethodDef isimleri sirasi eslesiyor")
for m in methods:
    if m["name"] in exp["abstractMethods"]:
        check(m["rva"] == 0, "abstract metod RVA 0 (%s)" % m["name"])
        check((m["flags"] & 0x0400) != 0, "abstract flag set (%s)" % m["name"])
    else:
        check(m["rva"] != 0, "metod RVA != 0 (%s)" % m["name"])
        check(m["impl"] == 0, "ImplFlags IL+Managed (%s)" % m["name"])

# --- Param ---
param_names = []
for _ in range(nPr):
    fl = r16(p); p += 2
    seq = r16(p); p += 2
    nm = get_string(rstr(p)); p += strW
    param_names.append((seq, nm))
check([nm for _, nm in param_names][:5] == ["RVA", "Offset", "VA", "Token", "Offset"],
      "attribute ctor param adlari (Il2CppDumper semasi)")
check([(seq, nm) for (seq, nm) in param_names][:5] ==
      [(1, "RVA"), (2, "Offset"), (3, "VA"), (1, "Token"), (1, "Offset")],
      "Param Sequence metoda gore 1..n")

# --- InterfaceImpl (v2) ---
interface_impls = []
for _ in range(nIfc):
    cls = struct.unpack_from("<" + ("H" if ifcClsW == 2 else "I"), data, p)[0]; p += ifcClsW
    ifc = struct.unpack_from("<" + ("H" if tdorW == 2 else "I"), data, p)[0]; p += tdorW
    interface_impls.append((cls, ifc))
check(interface_impls == [(exp["interfaceImpl"]["classRid"],
                           exp["interfaceImpl"]["ifaceCoded"])],
      "InterfaceImpl satirlari: %s" % str(interface_impls))

# --- MemberRef ---
member_refs = []
for _ in range(nMr):
    cls = struct.unpack_from("<" + ("H" if mrpW == 2 else "I"), data, p)[0]; p += mrpW
    nm = get_string(rstr(p)); p += strW
    p += blobW
    member_refs.append((cls, nm))
check(all(nm == ".ctor" for _, nm in member_refs), "MemberRef adlari .ctor")
check(member_refs[0][0] == (1 << 3) | 1, "MemberRef 1 -> TypeRef RID 1 (System.Object)")
check(member_refs[1][0] == (2 << 3) | 1, "MemberRef 2 -> TypeRef RID 2 (System.Attribute)")

# --- Constant ---
consts = []
for _ in range(nCo):
    ty = data[p]; p += 1
    p += 1  # pad
    par = struct.unpack_from("<" + ("H" if hasCstW == 2 else "I"), data, p)[0]; p += hasCstW
    val = read_blob(rblob(p)); p += blobW
    consts.append((ty, par, val))
check(len(consts) == 3, "Constant satir sayisi 3")
for (ty, par, val), (fname, fval) in zip(consts, sorted(exp["enumValues"].items(),
                                                        key=lambda kv: kv[1])):
    check(ty == 0x08, "Constant type I4 (%s)" % fname)
    fidx = exp["fieldNames"].index(fname)
    # Field RID: enum alanlari fields dizisindeki siradan
    frid = fidx + 1
    check(par == (frid << 2) | 0, "Constant.Parent coded Field RID %d (%s)" % (frid, fname))
    check(struct.unpack("<i", val)[0] == fval, "Constant degeri %s == %d" % (fname, fval))

# --- CustomAttribute ---
attrs = []
for _ in range(nCa):
    par = struct.unpack_from("<" + ("H" if hasCaW == 2 else "I"), data, p)[0]; p += hasCaW
    ty = struct.unpack_from("<" + ("H" if catW == 2 else "I"), data, p)[0]; p += catW
    blob = read_blob(rblob(p)); p += blobW
    attrs.append((par, ty, parse_blob_strs(blob)))

token_type_coded = (2 << 3) | 1   # TokenAttribute ctor: MethodDef RID 2
addr_type_coded = (1 << 3) | 1
fo_type_coded = (3 << 3) | 1

# --- EventMap / Event / PropertyMap / Property / MethodSemantics (v2) ---
event_maps = []
for _ in range(rows.get("EventMap", 0)):
    par = struct.unpack_from("<" + ("H" if ifcClsW == 2 else "I"), data, p)[0]; p += ifcClsW
    lst = struct.unpack_from("<" + ("H" if emLstW == 2 else "I"), data, p)[0]; p += emLstW
    event_maps.append((par, lst))
events_tbl = []
for _ in range(nEvt):
    fl = r16(p); p += 2
    nm = get_string(rstr(p)); p += strW
    ty = struct.unpack_from("<" + ("H" if tdorW == 2 else "I"), data, p)[0]; p += tdorW
    events_tbl.append((fl, nm, ty))
check(event_maps == [(exp["event"]["mapParent"], exp["event"]["mapFirst"])],
      "EventMap satiri: %s" % str(event_maps))
check(events_tbl == [(exp["event"]["flags"], exp["event"]["name"],
                      exp["event"]["typeCoded"])],
      "Event satiri: %s" % str(events_tbl))

property_maps = []
for _ in range(rows.get("PropertyMap", 0)):
    par = struct.unpack_from("<" + ("H" if ifcClsW == 2 else "I"), data, p)[0]; p += ifcClsW
    lst = struct.unpack_from("<" + ("H" if pmLstW == 2 else "I"), data, p)[0]; p += pmLstW
    property_maps.append((par, lst))
property_tbl = []
for _ in range(nPrp):
    fl = r16(p); p += 2
    nm = get_string(rstr(p)); p += strW
    sig = read_blob(rblob(p)); p += blobW
    property_tbl.append((fl, nm, list(sig)))
check(property_maps == [(exp["property"]["mapParent"], exp["property"]["mapFirst"])],
      "PropertyMap satiri: %s" % str(property_maps))
check(property_tbl == [(exp["property"]["flags"], exp["property"]["name"],
                        exp["property"]["sig"])],
      "Property satiri: %s" % str(property_tbl))

sems_tbl = []
for _ in range(nMs):
    sem = r16(p); p += 2
    md = struct.unpack_from("<" + ("H" if semMdW == 2 else "I"), data, p)[0]; p += semMdW
    assoc = struct.unpack_from("<" + ("H" if hasSemW == 2 else "I"), data, p)[0]; p += hasSemW
    sems_tbl.append((sem, md, assoc))
check(sems_tbl == [(s["sem"], s["method"], s["assoc"]) for s in exp["methodSems"]],
      "MethodSemantics satirlari: %s" % str(sems_tbl))

# TokenAttribute ctor MethodDef RID 2, ctor govdesi call MemberRef 2
check(token_type_coded == attrs[0][1], "ilke CA type TokenAttribute ctor")

# beklenen Token CA'lari (TypeDef'ler)
exp_tok_type = {i: exp["typeTokens"][n] for i, n in
                enumerate(exp["typeDefs"][4:])}
found = 0
for (par, ty, vals) in attrs:
    if ty != token_type_coded or len(vals) != 1:
        continue
    if (par >> 5) & 0x1FFFFF and (par & 31) == 3:
        td_rid = par >> 5
        if 5 <= td_rid <= 4 + len(exp["typeTokens"]):
            tname = exp["typeDefs"][td_rid - 1]
            check(vals[0] == exp["typeTokens"][tname],
                  "TypeDef Token attr %s == %s" % (tname, vals[0]))
            found += 1
check(found == len(exp["typeTokens"]), "Tum TypeDef [Token] attr'lari (%d)" % found)

# beklenen MethodDef Token + Address (image metodlari: RID 4..13 -> global 0..9)
method_by_name = {m["name"]: m for m in methods}
maddr_ok = 0
maddr_total = 0
for (par, ty, vals) in attrs:
    if (par & 31) == 0:
        mrid = par >> 5
        g = mrid - 4
        if 0 <= g < 10:
            tok = exp["methodTokenByGlobal"][str(g)]
            if ty == token_type_coded:
                check(vals[0] == tok, "Method Token attr global %d == %s" % (g, tok))
            elif ty == addr_type_coded:
                maddr_total += 1
                va = int(exp["methodVaByGlobal"][str(g)], 16)
                if int(vals[2], 16) == va and int(vals[0], 16) == va:
                    maddr_ok += 1
check(maddr_total == 9, "Address attr satir sayisi 9 (abstract haric)")
check(maddr_ok == 9, "Address RVA/VA degerleri stub VA'larla eslesiyor (%d/%d)" % (maddr_ok, maddr_total))

# FieldOffset attr degerleri
fo_found = {}
for (par, ty, vals) in attrs:
    if ty == fo_type_coded and (par & 31) == 1:
        frid = par >> 5
        fo_found[exp["fieldNames"][frid - 1]] = vals[0]
check(fo_found == exp["fieldOffsetAttrs"],
      "FieldOffset degerleri: %s" % json.dumps(fo_found, sort_keys=True))

# --- AssemblyRef ---
ar_names = []
for _ in range(nAr):
    p += 8  # 4 u16 version
    p += 4  # flags
    p += blobW  # publicKey
    nm = get_string(rstr(p)); p += strW
    p += strW  # culture
    p += blobW  # hash
    ar_names.append(nm)
check(ar_names == ["mscorlib.dll"], "AssemblyRef: mscorlib.dll")

# --- GenericParam (v2) ---
gp_tbl = []
for _ in range(nGp):
    num = r16(p); p += 2
    fl = r16(p); p += 2
    owner = struct.unpack_from("<" + ("H" if gpOwnW == 2 else "I"), data, p)[0]; p += gpOwnW
    nm = get_string(rstr(p)); p += strW
    gp_tbl.append({"num": num, "flags": fl, "owner": owner, "name": nm})
check(gp_tbl == exp["genericParams"], "GenericParam satirlari: %s" % str(gp_tbl))

# ---------------------------------------------------------------------------
# 5) IL govde dogrulama
# ---------------------------------------------------------------------------
for m in methods:
    if m["rva"] == 0:
        continue
    off = pe.get_offset_from_rva(m["rva"])
    hdr = data[off]
    size = hdr >> 2
    is_small = (hdr & 3) == 2
    check(is_small, "IL small header (%s)" % m["name"])
    body = data[off + 1: off + 1 + size]
    if size == 7:
        # attribute ctor govdesi: ldarg.0; call System.Attribute::.ctor; ret
        check(body[0] == 0x02 and body[1] == 0x28 and body[-1] == 0x2A,
              "attribute ctor IL: ldarg.0; call; ret (%s)" % m["name"])
        check(struct.unpack_from("<I", body, 2)[0] == 0x0A000002,
              "attribute ctor call MemberRef RID 2 (System.Attribute::.ctor)")
    elif size == 1:
        check(body[0] == 0x2A, "ret stub IL (%s)" % m["name"])
    else:
        check(False, "beklenmeyen IL govde boyutu %d (%s)" % (size, m["name"]))

# ---------------------------------------------------------------------------
# 6) GUID heap / MVID
# ---------------------------------------------------------------------------
check(gss == 32, "#GUID 32 bayt (null + mvid)")
check(data[gso:gso + 16] == b"\x00" * 16, "#GUID offset 0 = null")
mvid = data[gso + 16: gso + 32]
check(mvid[7] & 0xF0 == 0x40, "MVID RFC4122 v4")

print("")
if fails:
    print("SONUC: %d FAIL" % len(fails))
    sys.exit(1)
print("SONUC: TUM DOGRULAMALAR PASS")
