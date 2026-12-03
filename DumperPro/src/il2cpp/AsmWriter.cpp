// ============================================================================
// DumperPro - AsmWriter.cpp
//
// ECMA-335 minimal assembly yazicisi. Tasarim ust klasordeki AsmWriter.h
// yorumlarinda; kaynak duzeni bolum bolum:
//   1. Byte/heap yazarlari (W8/W16/W32, StrHeap / BlobHeap, compressed uint)
//   2. Tablo satir struct'lari + coded index genislik hesaplari
//   3. IL stub govde uretimi (ret / ldarg.0-call-ret)
//   4. Image yazim baglami (AsmCtx): DefRef cozumu + imza yazimi + MVID
//   5. Attribute tip bildirimleri (Il2CppDummyDll namespace)
//   6. Image tipleri + enum sabitleri (Constant) + CustomAttribute satirlari
//   7. #~ tablo akisi serilestirme (iki gecisli boyut hesabi)
//   8. Metadata root (BSJB) + stream yerlesimi
//   9. PE32 + CLI header (.text) kurulumu
//  10. WriteDlls / BuildDll giris noktalari
// Referans: ECMA-335 Partition II. (Bu duzende yazilan DLL'ler dnSpy/ILSpy/
// System.Reflection.Metadata ile acilir - dogrulama: tests/asmwriter_verify.py)
// ============================================================================

#include "il2cpp/AsmWriter.h"
#include "utils/StrUtil.h"
#include "utils/Logger.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>

namespace dumper {

namespace {

// ---------------------------------------------------------------------------
// 1. byte yazicilari (LE) ve compressed degiskenler
// ---------------------------------------------------------------------------
void W8(std::vector<u8>& o, u8 v) { o.push_back(v); }
void W16(std::vector<u8>& o, u16 v) {
    o.push_back((u8)(v & 0xFF));
    o.push_back((u8)((v >> 8) & 0xFF));
}
void W32(std::vector<u8>& o, u32 v) {
    for (int i = 0; i < 4; i++) o.push_back((u8)((v >> (8 * i)) & 0xFF));
}
u32 AlignUp(u32 v, u32 a) { return (v + a - 1) / a * a; }

// compressed unsigned int (ECMA II.23.2.8)
void WriteCompressed(std::vector<u8>& o, u32 v) {
    if (v < 0x80) { o.push_back((u8)v); }
    else if (v < 0x4000) {
        o.push_back((u8)(0x80 | ((v >> 8) & 0x3F)));
        o.push_back((u8)(v & 0xFF));
    } else {
        o.push_back((u8)(0xC0 | ((v >> 24) & 0x1F)));
        o.push_back((u8)((v >> 16) & 0xFF));
        o.push_back((u8)((v >> 8) & 0xFF));
        o.push_back((u8)(v & 0xFF));
    }
}

// SerString (II.23.2.4): compressed uzunluk + UTF-8 baytlari
void WriteSerString(std::vector<u8>& o, const std::string& s) {
    WriteCompressed(o, (u32)s.size());
    for (unsigned char ch : s) o.push_back(ch);
}

// ---------------------------------------------------------------------------
// heap yazarlari
// ---------------------------------------------------------------------------
// #Strings: UTF-8 + nul; offset 0 = "" (tablo "yok" icin 0 kullanir)
struct StrHeap {
    std::map<std::string, u32> idx;
    std::vector<u8> buf;
    StrHeap() { buf.push_back(0); }
    u32 Put(const std::string& s) {
        auto it = idx.find(s);
        if (it != idx.end()) return it->second;
        const u32 off = (u32)buf.size();
        for (unsigned char ch : s) buf.push_back(ch);
        buf.push_back(0);
        idx.emplace(s, off);
        return off;
    }
};

// #Blob: compressed uzunluk + baytlar; offset 0 = bos blob
struct BlobHeap {
    std::map<std::vector<u8>, u32> idx;
    std::vector<u8> buf;
    BlobHeap() { buf.push_back(0); }
    u32 Put(const std::vector<u8>& b) {
        auto it = idx.find(b);
        if (it != idx.end()) return it->second;
        const u32 off = (u32)buf.size();
        WriteCompressed(buf, (u32)b.size());
        buf.insert(buf.end(), b.begin(), b.end());
        idx.emplace(b, off);
        return off;
    }
};

// #GUID: 16 baytlik girdiler; offset 0 = null GUID (EncId/EncBaseId)
struct GuidHeap {
    std::map<std::array<u8, 16>, u32> idx;
    std::vector<u8> buf;
    GuidHeap() { buf.assign(16, 0); }
    u32 Put(const std::array<u8, 16>& g) {
        auto it = idx.find(g);
        if (it != idx.end()) return it->second;
        const u32 off = (u32)buf.size();
        buf.insert(buf.end(), g.begin(), g.end());
        idx.emplace(g, off);
        return off;
    }
};

// ---------------------------------------------------------------------------
// 2. tablo satirlari + coded index genislikleri
// ---------------------------------------------------------------------------
struct TypeRefRow    { u32 scopeCoded = 0; u32 nameIdx = 0; u32 nsIdx = 0; };
struct TypeDefRow    { u32 flags = 0; u32 nameIdx = 0; u32 nsIdx = 0;
                       u32 extendsCoded = 0; u32 fieldFirstRow = 0; u32 methodFirstRow = 0; };
struct FieldRow      { u16 flags = 0; u32 nameIdx = 0; u32 sigBlob = 0;
                       u32 metaFieldIdx = 0xFFFFFFFFu; i32 metaTypeIdx = -1; u32 localIndex = 0; };
struct MethodRow     { u32 rva = 0; u16 implFlags = 0; u16 flags = 0;
                       u32 nameIdx = 0; u32 sigBlob = 0; u32 paramFirstRow = 0;
                       u32 metaMethodIdx = 0xFFFFFFFFu; bool hasBody = false;
                       std::vector<u8> body; };
struct ParamRow      { u16 flags = 0; u16 seq = 0; u32 nameIdx = 0; };
struct MemberRefRow  { u32 parentCoded = 0; u32 nameIdx = 0; u32 sigBlob = 0; };
struct ConstRow      { u8 type = 0; u32 parentCoded = 0; u32 valueBlob = 0; };
struct CustomAttrRow { u32 parentCoded = 0; u32 typeCoded = 0; u32 valueBlob = 0; };
struct AssemblyRefRow{ u32 nameIdx = 0; };

u32 CodedWidth(u32 maxRid, int tagBits) {
    const u32 lim = (1u << (16 - tagBits)) - 1u;
    return maxRid <= lim ? 2u : 4u;
}
u32 RidWidth(u32 rowCount) { return rowCount <= 0xFFFFu ? 2u : 4u; }

// ---------------------------------------------------------------------------
// 3. IL stub govdesi
// ---------------------------------------------------------------------------
// small header: (codeSize<<2)|0x02; govde: 0x2A (ret)
std::vector<u8> RetStub() {
    std::vector<u8> b;
    b.push_back(0x06);              // (1<<2)|2
    b.push_back(0x2A);              // ret
    return b;
}
// ldarg.0; call <MemberRef>; ret (attribute ctor govdesi)
// small header: (7<<2)|0x02 = 0x1E (codeSize 7)
std::vector<u8> CallBaseCtor(u32 memberRefRid) {
    std::vector<u8> b;
    b.push_back(0x1E);              // (7<<2)|2
    b.push_back(0x02);              // ldarg.0
    b.push_back(0x28);              // call
    W32(b, 0x0A000000u | memberRefRid);
    b.push_back(0x2A);              // ret
    return b;
}

// metadata adlari: ham ECMA adlari yazilir; "<" ile baslayanlar (<image_N>)
// bozuktur -> __anon
std::string AsmName(const std::string& raw) {
    if (raw.empty() || raw[0] == '<') return "__anon";
    return raw;
}

// ---------------------------------------------------------------------------
// 4. image yazim baglami
// ---------------------------------------------------------------------------
struct AsmCtx {
    const Il2Metadata& meta;
    const Il2BinaryResult& bin;
    const std::vector<Il2ResolvedType>& typeTable;
    const Il2ImageInfo* img = nullptr;
    u32 imgIndex = 0;
    u32 tStart = 0, tEnd = 0;

    StrHeap str;
    BlobHeap blob;
    std::array<u8, 16> mvid{};

    std::vector<TypeRefRow> typeRefs;
    std::map<std::string, u32> typeRefByKey;
    std::vector<TypeDefRow> typeDefs;
    std::vector<FieldRow> fields;
    std::vector<MethodRow> methods;
    std::vector<ParamRow> params;
    std::vector<MemberRefRow> memberRefs;
    std::map<std::string, u32> memberRefByKey;
    std::vector<ConstRow> constants;
    std::vector<CustomAttrRow> customAttrs;
    std::vector<AssemblyRefRow> assemblyRefs;
    std::map<std::string, u32> asmRefByKey;

    std::unordered_map<u32, u32> metaTiToRid;       // il2cpp tip idx -> TypeDef rid
    std::unordered_map<u32, u32> fieldRidByMetaIdx; // meta field idx -> Field rid
    std::map<std::string, u32> uniqueTypeName;      // tip adi unique etme

    // attribute RID'leri (1-based)
    u32 ctorAddrRid = 0, ctorTokenRid = 0, ctorFieldOffRid = 0;
    u32 tdAddrRid = 0, tdTokenRid = 0, tdFieldOffRid = 0;
    u32 mrObjectCtor = 0, mrAttributeCtor = 0;
    u32 arMscorlib = 0;
    u32 trObject = 0, trAttribute = 0;
    u32 blobCtorSig = 0;

    AsmCtx(const Il2Metadata& m, const Il2BinaryResult& b,
           const std::vector<Il2ResolvedType>& tt)
        : meta(m), bin(b), typeTable(tt) {}

    // --- AssemblyRef / TypeRef / MemberRef (dedupe'lu) ---
    u32 AsmRef(const std::string& name) {
        auto it = asmRefByKey.find(name);
        if (it != asmRefByKey.end()) return it->second;
        assemblyRefs.push_back(AssemblyRefRow{str.Put(name)});
        const u32 rid = (u32)assemblyRefs.size();
        asmRefByKey.emplace(name, rid);
        return rid;
    }
    // ResolutionScope coded: AssemblyRef=2
    u32 ScopeCoded(u32 asmRefRid) const { return (asmRefRid << 2) | 2u; }
    u32 TypeRef(const std::string& ns, const std::string& name, u32 scopeCoded) {
        const u32 nsIdx = ns.empty() ? 0u : str.Put(ns);
        const u32 nameIdx = str.Put(name);
        const std::string key = std::to_string(scopeCoded) + "|" +
                                std::to_string(nsIdx) + "|" + std::to_string(nameIdx);
        auto it = typeRefByKey.find(key);
        if (it != typeRefByKey.end()) return it->second;
        typeRefs.push_back(TypeRefRow{scopeCoded, nameIdx, nsIdx});
        const u32 rid = (u32)typeRefs.size();
        typeRefByKey.emplace(key, rid);
        return rid;
    }
    // TypeDefOrRef coded: TypeDef=0, TypeRef=1
    u32 DefOrRefCoded(u32 rid, bool isTypeDef) const {
        return (rid << 2) | (isTypeDef ? 0u : 1u);
    }
    u32 BlobSigCtor() {
        if (blobCtorSig) return blobCtorSig;
        std::vector<u8> s;
        s.push_back(0x20); s.push_back(0x00); s.push_back(0x01); // HASTHIS, 0 param, void
        blobCtorSig = blob.Put(s);
        return blobCtorSig;
    }
    u32 MemberRefCtor(u32 classTypeRefRid) {
        const std::string key = "c" + std::to_string(classTypeRefRid) + "|.ctor";
        auto it = memberRefByKey.find(key);
        if (it != memberRefByKey.end()) return it->second;
        memberRefs.push_back(MemberRefRow{(classTypeRefRid << 3) | 1u,
                                          str.Put(".ctor"), BlobSigCtor()});
        const u32 rid = (u32)memberRefs.size();
        memberRefByKey.emplace(key, rid);
        return rid;
    }

    // --- DefRef cozumu (CLASS/VALUETYPE) ---
    // defIndex bu image'de -> TypeDef; baska image -> AssemblyRef + TypeRef;
    // defIndex yoksa isimden TypeRef (mscorlib scope); bos ise System.Object.
    u32 ResolveDefOrRef(i32 defIndex, const std::string& fullName) {
        if (defIndex >= 0) {
            auto it = metaTiToRid.find((u32)defIndex);
            if (it != metaTiToRid.end()) return DefOrRefCoded(it->second, true);
            std::string imageRef;
            for (const Il2ImageInfo& im : meta.images) {
                if ((u64)defIndex >= im.typeStart &&
                    (u64)defIndex < (u64)im.typeStart + im.typeCount) {
                    imageRef = im.name;
                    break;
                }
            }
            if (imageRef.empty()) imageRef = "mscorlib.dll";
            const u32 ar = AsmRef(imageRef);
            std::string ns, nm;
            SplitNs(fullName, ns, nm);
            return DefOrRefCoded(TypeRef(ns, AsmName(nm), ScopeCoded(ar)), false);
        }
        std::string ns, nm;
        if (!fullName.empty()) SplitNs(fullName, ns, nm);
        else { ns = "System"; nm = "Object"; }
        return DefOrRefCoded(TypeRef(ns, AsmName(nm), ScopeCoded(arMscorlib)), false);
    }
    static void SplitNs(const std::string& full, std::string& ns, std::string& nm) {
        const size_t dot = full.rfind('.');
        if (dot == std::string::npos) { nm = full; }
        else { ns = full.substr(0, dot); nm = full.substr(dot + 1); }
    }

    // --- imza yazimi ---
    static bool IsPrimitiveKind(u32 k) {
        switch (k) {
            case 0x01: case 0x02: case 0x03: case 0x04: case 0x05:
            case 0x06: case 0x07: case 0x08: case 0x09: case 0x0A:
            case 0x0B: case 0x0C: case 0x0D: case 0x0E:
            case 0x16: case 0x18: case 0x19: case 0x1C:
                return true;
            default:
                return false;
        }
    }
    void EmitTypeSig(std::vector<u8>& sig, i32 typeIdx, int depth) {
        if (depth > 12 || typeIdx < 0 || (u32)typeIdx >= typeTable.size()) {
            sig.push_back(0x1C);
            return;
        }
        const Il2ResolvedType& rt = typeTable[(size_t)typeIdx];
        if (rt.pinned) sig.push_back(0x45);
        if (rt.byref) sig.push_back(0x10);
        if (IsPrimitiveKind(rt.kind)) { sig.push_back(rt.kind); return; }
        switch (rt.kind) {
            case 0x0F:                              // PTR
                sig.push_back(0x0F);
                EmitTypeSig(sig, rt.inner, depth + 1);
                return;
            case 0x1D:                              // SZARRAY
                sig.push_back(0x1D);
                EmitTypeSig(sig, rt.inner, depth + 1);
                return;
            case 0x11: case 0x12: {                 // VALUETYPE / CLASS
                const u32 coded = ResolveDefOrRef(rt.defIndex, rt.name);
                sig.push_back(rt.kind);
                WriteCompressed(sig, coded);
                return;
            }
            default:                                // GENERICINST/VAR/MVAR/ARRAY/FNPTR
                sig.push_back(0x1C);                // v1: System.Object fallback
                return;
        }
    }
    void EmitTypeSig(std::vector<u8>& sig, i32 typeIdx) { EmitTypeSig(sig, typeIdx, 0); }

    // FieldSig: 0x06 + Type
    u32 FieldSig(i32 typeIdx) {
        std::vector<u8> s;
        s.push_back(0x06);
        EmitTypeSig(s, typeIdx);
        return blob.Put(s);
    }
    // MethodSig: conv + compressed pCount + RetType + Param[]
    u32 MethodSig(bool hasthis, i32 retIdx, const std::vector<i32>& paramIdxs) {
        std::vector<u8> s;
        s.push_back(hasthis ? 0x20u : 0x00u);
        WriteCompressed(s, (u32)paramIdxs.size());
        EmitTypeSig(s, retIdx);
        for (i32 p : paramIdxs) EmitTypeSig(s, p);
        return blob.Put(s);
    }

    // CustomAttribute value blob: Prolog 0x0001 + SerString args + NumNamed 0
    u32 AttrBlob(const std::vector<std::string>& args) {
        std::vector<u8> b;
        b.push_back(0x01); b.push_back(0x00);
        for (const std::string& a : args) WriteSerString(b, a);
        b.push_back(0x00); b.push_back(0x00);
        return blob.Put(b);
    }
};

// ---------------------------------------------------------------------------
// 4b. deterministik MVID (ayni girdi -> ayni assembly; test kolayligi)
// ---------------------------------------------------------------------------
std::array<u8, 16> MakeMvid(const std::string& seedStr) {
    u64 h = 14695981039346656037ull;                 // FNV offset
    for (unsigned char ch : seedStr) {
        h ^= (u64)ch;
        h *= 1099511628211ull;                       // FNV prime
    }
    std::array<u8, 16> g{};
    for (int i = 0; i < 16; i++) {
        h ^= h << 13;
        h ^= h >> 7;
        h ^= h << 17;
        g[(size_t)i] = (u8)(h >> 24);
    }
    g[7] = (u8)((g[7] & 0x0F) | 0x40);               // RFC 4122 v4
    g[8] = (u8)((g[8] & 0x3F) | 0x80);
    return g;
}

// ---------------------------------------------------------------------------
// 5. attribute tip bildirimleri (her DLL'e kopyalanir - Il2CppDumper semasi)
// ---------------------------------------------------------------------------
void BuildAttributeTypes(AsmCtx& c) {
    std::string mscName = "mscorlib.dll";
    for (const Il2ImageInfo& im : c.meta.images)
        if (im.name == "mscorlib.dll") { mscName = im.name; break; }
    c.arMscorlib = c.AsmRef(mscName);
    c.trObject = c.TypeRef("System", "Object", c.ScopeCoded(c.arMscorlib));
    c.trAttribute = c.TypeRef("System", "Attribute", c.ScopeCoded(c.arMscorlib));
    c.mrObjectCtor = c.MemberRefCtor(c.trObject);
    c.mrAttributeCtor = c.MemberRefCtor(c.trAttribute);
    (void)c.mrObjectCtor;

    // <Module> TypeDef (ECMA II.22.32: ilk TypeDef satiri; field/method yok)
    {
        TypeDefRow td;
        td.flags = 0;
        td.nameIdx = c.str.Put("<Module>");     // ham ad - AsmName'e sokulmaz
        td.fieldFirstRow = (u32)c.fields.size() + 1;
        td.methodFirstRow = (u32)c.methods.size() + 1;
        c.typeDefs.push_back(td);
    }

    const u32 attrExtends = c.DefOrRefCoded(c.trAttribute, false);

    struct AttrDef { const char* name; const std::vector<const char*> fields; };
    const AttrDef defs[3] = {
        { "AddressAttribute", { "RVA", "Offset", "VA" } },
        { "TokenAttribute", { "Token" } },
        { "FieldOffsetAttribute", { "Offset" } },
    };

    for (int i = 0; i < 3; i++) {
        // TypeDef
        TypeDefRow td;
        td.flags = 0x0101;                           // Public | Sealed
        td.nsIdx = c.str.Put("Il2CppDummyDll");
        td.nameIdx = c.str.Put(defs[i].name);
        td.extendsCoded = attrExtends;
        td.fieldFirstRow = (u32)c.fields.size() + 1;
        td.methodFirstRow = (u32)c.methods.size() + 1;
        c.typeDefs.push_back(td);
        if (i == 0) c.tdAddrRid = (u32)c.typeDefs.size();
        else if (i == 1) c.tdTokenRid = (u32)c.typeDefs.size();
        else c.tdFieldOffRid = (u32)c.typeDefs.size();

        // ctor MethodDef: Public|HideBySig|SpecialName|RTSpecialName
        MethodRow mr;
        mr.flags = 0x1886;
        mr.nameIdx = c.str.Put(".ctor");
        mr.paramFirstRow = (u32)c.params.size() + 1;
        {
            std::vector<u8> sig;
            sig.push_back(0x20);                     // HASTHIS
            WriteCompressed(sig, (u32)defs[i].fields.size());
            sig.push_back(0x01);                     // void ret
            for (size_t k = 0; k < defs[i].fields.size(); k++)
                sig.push_back(0x0E);                 // string param
            mr.sigBlob = c.blob.Put(sig);
        }
        mr.hasBody = true;
        mr.body = CallBaseCtor(c.mrAttributeCtor);
        c.methods.push_back(mr);
        if (i == 0) c.ctorAddrRid = (u32)c.methods.size();
        else if (i == 1) c.ctorTokenRid = (u32)c.methods.size();
        else c.ctorFieldOffRid = (u32)c.methods.size();

        // Param satirlari (parametre adlari = alan adlari; Il2CppDumper semasi;
        // Sequence metoda gore 1..n)
        for (size_t k = 0; k < defs[i].fields.size(); k++) {
            ParamRow pr;
            pr.seq = (u16)(k + 1);
            pr.nameIdx = c.str.Put(defs[i].fields[k]);
            c.params.push_back(pr);
        }

        // string alanlari
        for (const char* fn : defs[i].fields) {
            FieldRow fr;
            fr.flags = 0x0006;                       // public
            fr.nameIdx = c.str.Put(fn);
            std::vector<u8> fsig;
            fsig.push_back(0x06);
            fsig.push_back(0x0E);
            fr.sigBlob = c.blob.Put(fsig);
            c.fields.push_back(fr);
        }
    }
}

// ---------------------------------------------------------------------------
// 6a. image tipleri
// ---------------------------------------------------------------------------
void BuildImageTypes(AsmCtx& c) {
    // ON-RID kaydi: image tipi RID'leri islenme sirasiyla typeDefs.size()+1..
    // (onemli: tipler birbirine ileri referans verir - or. Spawn -> Weapon;
    //  RID'ler yazim sirasindan bagimsiz olarak basta sabitlenir)
    for (u32 ti = c.tStart; ti < c.tEnd && ti < c.meta.types.size(); ti++)
        c.metaTiToRid.emplace(ti, (u32)c.typeDefs.size() + 1 + (ti - c.tStart));

    for (u32 ti = c.tStart; ti < c.tEnd && ti < c.meta.types.size(); ti++) {
        const Il2TypeInfo& t = c.meta.types[ti];

        // --- TypeDef ---
        TypeDefRow td;
        td.flags = t.flags;
        td.nsIdx = t.ns.empty() ? 0u : c.str.Put(t.ns);
        std::string tname = AsmName(t.name.empty()
            ? ("Type_" + std::to_string(ti)) : t.name);
        auto uit = c.uniqueTypeName.find(tname);
        if (uit != c.uniqueTypeName.end()) {
            int dup = 1;
            std::string cand;
            do { cand = tname + "_" + std::to_string(dup++); }
            while (c.uniqueTypeName.count(cand));
            tname = cand;
        }
        c.uniqueTypeName.emplace(tname, ti);
        td.nameIdx = c.str.Put(tname);
        td.fieldFirstRow = (u32)c.fields.size() + 1;
        td.methodFirstRow = (u32)c.methods.size() + 1;

        // extends: interface -> null; enum/struct/class -> parent cozumu
        if (!t.isInterface && t.parentIndex >= 0 && !c.typeTable.empty() &&
            (u32)t.parentIndex < c.typeTable.size()) {
            const Il2ResolvedType& pr = c.typeTable[(size_t)t.parentIndex];
            if (pr.kind == 0x11 || pr.kind == 0x12)
                td.extendsCoded = c.ResolveDefOrRef(pr.defIndex, pr.name);
        }
        c.typeDefs.push_back(td);
        c.metaTiToRid.emplace(ti, (u32)c.typeDefs.size());

        // --- alanlar ---
        for (u32 k = 0; k < t.fieldCount && (u64)t.fieldStart + k < c.meta.fields.size(); k++) {
            const Il2FieldInfo& f = c.meta.fields[(size_t)t.fieldStart + k];
            // il2cpp metadata'da FieldAttributes YOK (Il2CppFieldDefinition yalniz
            // nameIndex/typeIndex/token). Il2CppDumper DummyDll davranisi:
            // normal alanlar public; enum'ta value__ SpecialName+Public,
            // sabitler Public|Static|Literal. (Bilincli varsayilan - belgeli.)
            u16 fflags = 0x0006;                          // public
            if (t.isEnum)
                fflags = (f.name == "value__") ? 0x1806u : 0x0056u;
            FieldRow fr;
            fr.flags = fflags;
            fr.nameIdx = c.str.Put(f.name.empty()
                ? ("field_" + std::to_string(k)) : f.name);
            fr.sigBlob = c.FieldSig(f.typeIndex);
            fr.metaFieldIdx = (u32)t.fieldStart + k;
            fr.metaTypeIdx = (i32)ti;                      // FieldOffset icin sahibi
            fr.localIndex = k;
            c.fields.push_back(fr);
            c.fieldRidByMetaIdx.emplace(fr.metaFieldIdx, (u32)c.fields.size());
        }

        // --- metodlar ---
        for (u32 k = 0; k < t.methodCount && (u64)t.methodStart + k < c.meta.methods.size(); k++) {
            const u32 g = t.methodStart + k;
            const Il2MethodInfo& mi = c.meta.methods[g];
            MethodRow mr;
            mr.flags = mi.flags;
            mr.implFlags = 0;                        // IL + Managed
            mr.nameIdx = c.str.Put(mi.name.empty()
                ? ("method_" + std::to_string(k)) : mi.name);
            mr.paramFirstRow = (u32)c.params.size() + 1;
            mr.metaMethodIdx = g;
            const bool abstractM = (mi.flags & 0x0400u) != 0;
            mr.hasBody = !abstractM;
            if (mr.hasBody) mr.body = RetStub();

            std::vector<i32> pIdxs;
            for (u32 p = 0; p < mi.parameterCount; p++) {
                const u64 pi = (u64)mi.parameterStart + p;
                std::string pname;
                i32 ptype = -1;
                if (pi < c.meta.params.size()) {
                    pname = c.meta.params[pi].name;
                    ptype = c.meta.params[pi].typeIndex;
                }
                ParamRow pr;
                pr.seq = (u16)(p + 1);
                pr.nameIdx = c.str.Put(pname.empty()
                    ? ("arg" + std::to_string(p)) : pname);
                c.params.push_back(pr);
                pIdxs.push_back(ptype);
            }
            mr.sigBlob = c.MethodSig((mi.flags & 0x0010u) == 0, mi.returnTypeIndex, pIdxs);
            c.methods.push_back(mr);
        }
    }
}

// ---------------------------------------------------------------------------
// 6b. enum sabitleri (Constant tablosu)
// ---------------------------------------------------------------------------
void BuildConstants(AsmCtx& c) {
    if (!c.meta.hasFieldDefaults) return;
    for (const Il2FieldDefault& fv : c.meta.fieldDefaults) {
        if (fv.fieldIndex < 0) continue;
        auto rit = c.fieldRidByMetaIdx.find((u32)fv.fieldIndex);
        if (rit == c.fieldRidByMetaIdx.end()) continue;      // bu image'in alani degil
        if (fv.dataOffset < 0 ||
            (u64)fv.dataOffset >= c.meta.defaultValueData.size()) continue;
        if (fv.typeIndex < 0 || (u32)fv.typeIndex >= c.typeTable.size()) continue;
        const Il2ResolvedType& rt = c.typeTable[(size_t)fv.typeIndex];
        u32 sz = 0;
        switch (rt.kind) {
            case 0x04: case 0x05: sz = 1; break;             // I1/U1
            case 0x06: case 0x07: sz = 2; break;             // I2/U2
            case 0x08: case 0x09: case 0x0C: sz = 4; break;  // I4/U4/R4
            case 0x0A: case 0x0B: case 0x0D: sz = 8; break;  // I8/U8/R8
            default: continue;                               // sayisal degil -> atla
        }
        if ((u64)fv.dataOffset + sz > c.meta.defaultValueData.size()) continue;
        std::vector<u8> val(c.meta.defaultValueData.begin() + (ptrdiff_t)fv.dataOffset,
                            c.meta.defaultValueData.begin() + (ptrdiff_t)fv.dataOffset + (ptrdiff_t)sz);
        ConstRow cr;
        cr.type = (u8)rt.kind;
        cr.parentCoded = (rit->second << 2) | 0u;            // HasConstant: Field=0
        cr.valueBlob = c.blob.Put(val);
        c.constants.push_back(cr);
    }
}

// ---------------------------------------------------------------------------
// 6c. CustomAttribute satirlari
// ---------------------------------------------------------------------------
void BuildCustomAttributes(AsmCtx& c) {
    const u32 tokType = (c.ctorTokenRid << 3) | 1u;
    const u32 addrType = (c.ctorAddrRid << 3) | 1u;
    const u32 foType = (c.ctorFieldOffRid << 3) | 1u;
    char hex[64];

    // --- TypeDef'ler: [Token] (yalnizca image tipleri) ---
    for (const auto& kv : c.metaTiToRid) {
        const u32 ti = kv.first;
        const u32 tdr = kv.second;
        const u32 tok = ti < c.meta.types.size() ? c.meta.types[ti].token : 0u;
        snprintf(hex, sizeof(hex), "0x%08X", tok);
        c.customAttrs.push_back(CustomAttrRow{(tdr << 5) | 3u, tokType,
                                              c.AttrBlob({hex})});
    }

    // --- Alanlar: [Token] + biliniyorsa [FieldOffset] ---
    for (u32 i = 0; i < c.fields.size(); i++) {
        const FieldRow& fr = c.fields[i];
        if (fr.metaFieldIdx == 0xFFFFFFFFu) continue;        // attribute alanlari
        const u32 rid = i + 1;
        const u32 tok = fr.metaFieldIdx < c.meta.fields.size()
                        ? c.meta.fields[fr.metaFieldIdx].token : 0u;
        snprintf(hex, sizeof(hex), "0x%08X", tok);
        c.customAttrs.push_back(CustomAttrRow{(rid << 5) | 1u, tokType,
                                              c.AttrBlob({hex})});
        // alan ofseti: sahibi tipin fieldOffsets[i][localIndex]
        const i32 tIdx = fr.metaTypeIdx;
        if (tIdx >= 0) {
            auto fit = c.bin.fieldOffsets.find((u32)tIdx);
            if (fit != c.bin.fieldOffsets.end() &&
                fr.localIndex < fit->second.size() && fit->second[fr.localIndex] > 0) {
                snprintf(hex, sizeof(hex), "0x%02X", (unsigned)fit->second[fr.localIndex]);
                c.customAttrs.push_back(CustomAttrRow{(rid << 5) | 1u, foType,
                                                      c.AttrBlob({hex})});
            }
        }
    }

    // --- Metodlar: [Token] + biliniyorsa [Address] ---
    for (u32 i = 0; i < c.methods.size(); i++) {
        const MethodRow& mr = c.methods[i];
        if (mr.metaMethodIdx == 0xFFFFFFFFu) continue;       // attribute ctor'lari
        const u32 rid = i + 1;
        const u32 tok = mr.metaMethodIdx < c.meta.methods.size()
                        ? c.meta.methods[mr.metaMethodIdx].token : 0u;
        snprintf(hex, sizeof(hex), "0x%08X", tok);
        c.customAttrs.push_back(CustomAttrRow{(rid << 5) | 0u, tokType,
                                              c.AttrBlob({hex})});
        auto ait = c.bin.methodAddresses.find(mr.metaMethodIdx);
        if (ait != c.bin.methodAddresses.end()) {
            char hex2[64];
            snprintf(hex, sizeof(hex), "0x%08X", ait->second.rva);
            snprintf(hex2, sizeof(hex2), "0x%llX", (unsigned long long)ait->second.va);
            std::string offStr = (ait->second.fileOffset == 0xFFFFFFFFull)
                                 ? "0x0"
                                 : ([&]() {
                                       char b[32];
                                       snprintf(b, sizeof(b), "0x%llX",
                                                (unsigned long long)ait->second.fileOffset);
                                       return std::string(b);
                                   })();
            c.customAttrs.push_back(CustomAttrRow{(rid << 5) | 0u, addrType,
                                                  c.AttrBlob({hex, offStr, hex2})});
        }
    }
}

// ---------------------------------------------------------------------------
// 7. #~ tablo akisi serilestirme (iki gecis: boyutlar -> satirlar)
// ---------------------------------------------------------------------------
void SerializeTables(AsmCtx& c, std::vector<u8>& tables) {
    const u32 nTyR = (u32)c.typeRefs.size();
    const u32 nTyD = (u32)c.typeDefs.size();
    const u32 nFl = (u32)c.fields.size();
    const u32 nMd = (u32)c.methods.size();
    const u32 nPr = (u32)c.params.size();
    const u32 nMr = (u32)c.memberRefs.size();
    const u32 nCo = (u32)c.constants.size();
    const u32 nCa = (u32)c.customAttrs.size();
    const u32 nAr = (u32)c.assemblyRefs.size();

    // heap genislikleri
    const u32 strW = c.str.buf.size() > 0xFFFFu ? 4u : 2u;
    const u32 blobW = c.blob.buf.size() > 0xFFFFu ? 4u : 2u;
    const u32 guidW = 2u;                            // heap: null + mvid = 32 bayt

    // coded genislikler
    const u32 tdorW   = CodedWidth(std::max({nTyD, nTyR, 1u}), 2);
    const u32 scopeW  = CodedWidth(std::max({1u, nAr, nTyR}), 2);
    const u32 hasCstW = CodedWidth(std::max({nFl, nPr, 1u}), 2);
    const u32 hasCaW  = CodedWidth(std::max({nMd, nFl, nTyR, nTyD, nPr, nMr, 1u}), 5);
    const u32 catW    = CodedWidth(std::max({nMd, nMr, 1u}), 3);
    const u32 mrpW    = CodedWidth(std::max({nTyR, 1u}), 3);

    // satir akisi (mask bit sirasi: 0,1,2,4,6,8,10,11,12,23)
    auto WStr = [&](std::vector<u8>& o, u32 off) { if (strW == 2) W16(o, (u16)off); else W32(o, off); };
    auto WBlb = [&](std::vector<u8>& o, u32 off) { if (blobW == 2) W16(o, (u16)off); else W32(o, off); };
    auto WGu  = [&](std::vector<u8>& o, u32 off) { if (guidW == 2) W16(o, (u16)off); else W32(o, off); };
    auto WC   = [&](std::vector<u8>& o, u32 v, u32 w) { if (w == 2) W16(o, (u16)v); else W32(o, v); };
    auto WR   = [&](std::vector<u8>& o, u32 rid, u32 w) { if (w == 2) W16(o, (u16)rid); else W32(o, rid); };

    // Module (0x00)
    {
        W16(tables, 0);                              // Generation
        const u32 nameIdx = c.str.Put(c.img->name.empty()
            ? ("__image_" + std::to_string(c.imgIndex)) : c.img->name);
        WStr(tables, nameIdx);
        WGu(tables, 16u);                            // Mvid (GUID heap: null sonrasi)
        WGu(tables, 0u);                             // EncId (null)
        WGu(tables, 0u);                             // EncBaseId (null)
    }
    // TypeRef (0x01)
    for (const TypeRefRow& r : c.typeRefs) {
        WC(tables, r.scopeCoded, scopeW);
        WStr(tables, r.nameIdx);
        WStr(tables, r.nsIdx);
    }
    // TypeDef (0x02)
    for (const TypeDefRow& r : c.typeDefs) {
        W32(tables, r.flags);
        WStr(tables, r.nameIdx);
        WStr(tables, r.nsIdx);
        WC(tables, r.extendsCoded, tdorW);
        WR(tables, r.fieldFirstRow, RidWidth(nFl));
        WR(tables, r.methodFirstRow, RidWidth(nMd));
    }
    // Field (0x04)
    for (const FieldRow& r : c.fields) {
        W16(tables, r.flags);
        WStr(tables, r.nameIdx);
        WBlb(tables, r.sigBlob);
    }
    // MethodDef (0x06)
    for (const MethodRow& r : c.methods) {
        W32(tables, r.rva);
        W16(tables, r.implFlags);
        W16(tables, r.flags);
        WStr(tables, r.nameIdx);
        WBlb(tables, r.sigBlob);
        WR(tables, r.paramFirstRow, RidWidth(nPr));
    }
    // Param (0x08)
    for (const ParamRow& r : c.params) {
        W16(tables, r.flags);
        W16(tables, r.seq);
        WStr(tables, r.nameIdx);
    }
    // MemberRef (0x0A)
    for (const MemberRefRow& r : c.memberRefs) {
        WC(tables, r.parentCoded, mrpW);
        WStr(tables, r.nameIdx);
        WBlb(tables, r.sigBlob);
    }
    // Constant (0x0B)
    for (const ConstRow& r : c.constants) {
        W8(tables, r.type);
        W8(tables, 0);                               // pad
        WC(tables, r.parentCoded, hasCstW);
        WBlb(tables, r.valueBlob);
    }
    // CustomAttribute (0x0C)
    for (const CustomAttrRow& r : c.customAttrs) {
        WC(tables, r.parentCoded, hasCaW);
        WC(tables, r.typeCoded, catW);
        WBlb(tables, r.valueBlob);
    }
    // AssemblyRef (0x23)
    for (const AssemblyRefRow& r : c.assemblyRefs) {
        W16(tables, 0); W16(tables, 0); W16(tables, 0); W16(tables, 0);
        W32(tables, 0);                              // Flags
        WBlb(tables, 0);                             // PublicKey (bos)
        WStr(tables, r.nameIdx);
        WStr(tables, 0);                             // Culture
        WBlb(tables, 0);                             // HashValue
    }

    // --- header (bastan doldur) ---
    u64 validMask = 0;
    if (1)        validMask |= 1ull << 0;            // Module (hep 1 satir)
    if (nTyR)     validMask |= 1ull << 1;
    if (nTyD)     validMask |= 1ull << 2;
    if (nFl)      validMask |= 1ull << 4;
    if (nMd)      validMask |= 1ull << 6;
    if (nPr)      validMask |= 1ull << 8;
    if (nMr)      validMask |= 1ull << 10;
    if (nCo)      validMask |= 1ull << 11;
    if (nCa)      validMask |= 1ull << 12;
    if (nAr)      validMask |= 1ull << 23;

    std::vector<u8> hdr;
    W32(hdr, 0);                                     // Reserved
    W8(hdr, 2); W8(hdr, 0);                          // MajorVersion/MinorVersion
    const u8 heapBits = (u8)((strW == 4 ? 0x01u : 0u) | (blobW == 4 ? 0x04u : 0u));
    W8(hdr, heapBits);                               // HeapSizes
    W8(hdr, 0);                                      // Reserved
    // ValidMask (LE 8 bayt)
    for (int i = 0; i < 8; i++) hdr.push_back((u8)((validMask >> (8 * i)) & 0xFF));
    for (int i = 0; i < 8; i++) hdr.push_back(0);    // SortedMask = 0
    auto wCount = [&](u32 n) { W32(hdr, n); };
    wCount(1);                                       // Module
    if (nTyR) wCount(nTyR);
    if (nTyD) wCount(nTyD);
    if (nFl)  wCount(nFl);
    if (nMd)  wCount(nMd);
    if (nPr)  wCount(nPr);
    if (nMr)  wCount(nMr);
    if (nCo)  wCount(nCo);
    if (nCa)  wCount(nCa);
    if (nAr)  wCount(nAr);

    tables.insert(tables.begin(), hdr.begin(), hdr.end());
}

// ---------------------------------------------------------------------------
// 8. metadata root (BSJB) + streamler
// ---------------------------------------------------------------------------
void BuildMetadataRoot(AsmCtx& c, const std::vector<u8>& tables,
                       std::vector<u8>& root) {
    const char* kVersion = "v4.0.30319";
    const size_t verLen = std::strlen(kVersion);
    const u32 verAlloc = AlignUp((u32)verLen + 1, 4);

    // stream header boyutlari (8 + ad + null + 4-align pad) - offsetler
    // stream header'larinin SONRASINDAN baslar (II.24.2.2)
    auto streamHdrSize = [](const char* name) -> u32 {
        return AlignUp(8u + (u32)std::strlen(name) + 1u, 4u);
    };
    const u32 headersSize = streamHdrSize("#~") + streamHdrSize("#Strings") +
                            streamHdrSize("#US") + streamHdrSize("#GUID") +
                            streamHdrSize("#Blob");

    // stream offsetleri (root basina gore; sirasi: #~, #Strings, #US, #GUID, #Blob)
    const u32 offTables = 16 + verAlloc + 2 + 2 + headersSize;
    u32 cur = offTables + AlignUp((u32)tables.size(), 4);
    const u32 offStrings = cur;
    cur += AlignUp((u32)c.str.buf.size(), 4);
    const u32 offUs = cur;
    cur += 4;                                        // #US: 4 bos bayt
    const u32 offGuid = cur;
    cur += 32;                                       // #GUID: null + mvid (zaten 16 hizali)
    const u32 offBlob = cur;
    cur += AlignUp((u32)c.blob.buf.size(), 4);
    (void)cur;                                       // metaSize = cur; root.size() ile ayni

    W32(root, 0x424A5342u);                          // "BSJB"
    W16(root, 1); W16(root, 1);                      // 1.1
    W32(root, 0);                                    // Reserved
    W32(root, verAlloc);
    for (u32 i = 0; i < verAlloc; i++)
        root.push_back(i < verLen ? (u8)kVersion[i] : 0);
    W16(root, 0);                                    // Flags
    W16(root, 5);                                    // stream sayisi

    auto streamHdr = [&](u32 soff, u32 ssize, const char* name) {
        W32(root, soff);
        W32(root, ssize);
        const size_t nlen = std::strlen(name);
        for (size_t i = 0; i <= nlen; i++) root.push_back((u8)name[i]);
        while (root.size() % 4) root.push_back(0);
    };
    streamHdr(offTables, (u32)tables.size(), "#~");
    streamHdr(offStrings, (u32)c.str.buf.size(), "#Strings");
    streamHdr(offUs, 4, "#US");
    streamHdr(offGuid, 32, "#GUID");
    streamHdr(offBlob, (u32)c.blob.buf.size(), "#Blob");

    // stream icerikleri (streamHdr sirasiyla; offsetler yukarida hesapli)
    root.insert(root.end(), tables.begin(), tables.end());
    while (root.size() % 4) root.push_back(0);
    root.insert(root.end(), c.str.buf.begin(), c.str.buf.end());
    while (root.size() % 4) root.push_back(0);
    root.push_back(0); root.push_back(0); root.push_back(0); root.push_back(0); // #US
    // GUID heap icerigi: 16 null + mvid (GuidHeap ile ayni duzen)
    {
        std::array<u8, 16> zeros{};
        root.insert(root.end(), zeros.begin(), zeros.end());
        root.insert(root.end(), c.mvid.begin(), c.mvid.end());
    }
    root.insert(root.end(), c.blob.buf.begin(), c.blob.buf.end());
    while (root.size() % 4) root.push_back(0);
}

// ---------------------------------------------------------------------------
// 9. PE32 + CLI
// ---------------------------------------------------------------------------
void BuildPe(const std::vector<u8>& bodies, const std::vector<u8>& metaRoot,
             u32 metaRva, std::vector<u8>& pe) {
    // .text icerigi: CLI header + IL govde byte'lari + metadata root
    std::vector<u8> text;
    // CLI header (IMAGE_COR20_HEADER, 72 bayt)
    W32(text, 0x48);                                 // cb
    W16(text, 2); W16(text, 5);                      // runtime 2.5
    W32(text, metaRva);
    W32(text, (u32)metaRoot.size());
    W32(text, 0x00000001u);                          // ILONLY
    W32(text, 0);                                    // EntryPointToken
    W32(text, 0); W32(text, 0);                      // Resources
    W32(text, 0); W32(text, 0);                      // StrongNameSignature
    W32(text, 0); W32(text, 0);                      // CodeManagerTable
    W32(text, 0); W32(text, 0);                      // VTableFixups
    W32(text, 0); W32(text, 0);                      // ExportAddressTableJumps
    W32(text, 0); W32(text, 0);                      // ManagedNativeHeader
    text.insert(text.end(), bodies.begin(), bodies.end());
    while (text.size() % 4) text.push_back(0);
    text.insert(text.end(), metaRoot.begin(), metaRoot.end());

    const u32 textRva = 0x2000;
    const u32 textRawOff = 0x200;
    const u32 textRaw = AlignUp((u32)text.size(), 0x200);
    const u32 textVirt = (u32)text.size();
    const u32 sizeOfImage = AlignUp(textRva + textVirt, 0x2000);

    // --- dosya ---
    pe.assign(0x200, 0);
    // DOS header
    pe[0] = 'M'; pe[1] = 'Z';
    auto P16 = [&](size_t at, u16 v) {
        pe[at] = (u8)(v & 0xFF); pe[at + 1] = (u8)((v >> 8) & 0xFF);
    };
    auto P32 = [&](size_t at, u32 v) {
        for (int i = 0; i < 4; i++) pe[at + (size_t)i] = (u8)((v >> (8 * i)) & 0xFF);
    };
    P16(2, 0x0090); P16(4, 0x0003); P16(8, 0x0004);
    P16(0x0C, 0xFFFF); P16(0x10, 0x00B8); P16(0x14, 0x0100);
    P16(0x18, 0x0040); P32(0x3C, 0x80);
    // PE sig
    pe[0x80] = 'P'; pe[0x81] = 'E'; pe[0x82] = 0; pe[0x83] = 0;
    // COFF
    P16(0x84, 0x014C);                               // I386
    P16(0x86, 1);                                    // NumberOfSections
    P32(0x88, 0);                                    // TimeDateStamp (deterministik)
    P32(0x8C, 0); P32(0x90, 0);                      // symbol table
    P16(0x94, 0xE0);                                 // SizeOfOptionalHeader
    P16(0x96, 0x2102);                               // DLL | 32BIT | EXECUTABLE_IMAGE
    // Optional header (PE32)
    P16(0x98, 0x010B);                               // PE32
    pe[0x9A] = 8; pe[0x9B] = 0;                      // linker 8.0
    P32(0x9C, textRaw);                              // SizeOfCode
    P32(0xA0, 0);                                    // SizeOfInitializedData
    P32(0xA4, 0);                                    // SizeOfUninitializedData
    P32(0xA8, 0);                                    // AddressOfEntryPoint
    P32(0xAC, textRva);                              // BaseOfCode
    P32(0xB0, textRva);                              // BaseOfData
    P32(0xB4, 0x00400000u);                          // ImageBase
    P32(0xB8, 0x2000);                               // SectionAlignment
    P32(0xBC, 0x200);                                // FileAlignment
    P16(0xC0, 4); P16(0xC2, 0);                      // OSVersion
    P16(0xC4, 0); P16(0xC6, 0);                      // ImageVersion
    P16(0xC8, 4); P16(0xCA, 0);                      // SubsystemVersion
    P32(0xCC, 0);                                    // Win32Version
    P32(0xD0, sizeOfImage);
    P32(0xD4, 0x200);                                // SizeOfHeaders
    P32(0xD8, 0);                                    // CheckSum
    P16(0xDC, 3);                                    // Subsystem (CUI)
    P16(0xDE, 0x0400);                               // DllCharacteristics (NO_SEH)
    P32(0xE0, 0x100000); P32(0xE4, 0x1000);          // stack
    P32(0xE8, 0x100000); P32(0xEC, 0x1000);          // heap
    P32(0xF0, 0);                                    // LoaderFlags
    P32(0xF4, 16);                                   // NumberOfRvaAndSizes
    // data directories (16 x 8): index 14 = CLR
    P32(0xF8 + 14 * 8, textRva);
    P32(0xF8 + 14 * 8 + 4, 0x48);
    // section header @0x178
    const u8 secName[8] = {'.', 't', 'e', 'x', 't', 0, 0, 0};
    std::memcpy(&pe[0x178], secName, 8);
    P32(0x180, textVirt);                            // VirtualSize
    P32(0x184, textRva);
    P32(0x188, textRaw);
    P32(0x18C, textRawOff);
    P32(0x190, 0); P32(0x194, 0);
    P16(0x198, 0); P16(0x19A, 0);
    P32(0x19C, 0x60000020u);                         // CODE|EXEC|READ

    pe.resize(textRawOff + textRaw, 0);
    std::memcpy(pe.data() + textRawOff, text.data(), text.size());
}

} // namespace

// ---------------------------------------------------------------------------
// 10. BuildDll: image -> tam PE dosya
// ---------------------------------------------------------------------------

bool Il2CppAsmWriter::BuildDll(const Il2Metadata& meta, const Il2BinaryResult& bin,
                               const std::vector<Il2ResolvedType>& typeTable,
                               u32 imageIndex, std::vector<u8>& outBytes,
                               std::string& outImageName, std::string& outLastError) {
    outBytes.clear();
    if (!meta.valid || imageIndex >= meta.images.size()) {
        outLastError = "metadata/image gecersiz";
        return false;
    }
    const Il2ImageInfo& img = meta.images[imageIndex];
    if (img.typeCount == 0) {
        outLastError = "image'de tip yok (atlanir)";
        return false;
    }

    AsmCtx c(meta, bin, typeTable);
    c.img = &img;
    c.imgIndex = imageIndex;
    c.tStart = img.typeStart;
    c.tEnd = img.typeStart + img.typeCount;
    c.mvid = MakeMvid(img.name + "|" + meta.versionStr + "|asmwriter");
    outImageName = img.name;

    // GUID heap: null + mvid (Mvid offset hep 16)
    GuidHeap guid;
    const u32 mvidOff = guid.Put(c.mvid);
    if (mvidOff != 16u) { outLastError = "guid heap hizalama bozuk"; return false; }

    // satirlar
    BuildAttributeTypes(c);
    BuildImageTypes(c);
    BuildConstants(c);
    BuildCustomAttributes(c);

    // --- IL govde yerlesimi ---
    // .text: CLI header (0x48) -> govde byte'lari (4 hizali) -> metadata root
    // RVA'lar bodies buffer'indaki konum + baslangictan hesaplanir.
    std::vector<u8> bodies;
    {
        const u32 base = AlignUp(0x2000 + 0x48, 4);
        u32 running = 0;
        for (MethodRow& mr : c.methods) {
            if (!mr.hasBody || mr.body.empty()) { mr.rva = 0; continue; }
            running = AlignUp(running, 4);
            mr.rva = base + running;
            running += (u32)mr.body.size();
        }
        // bodies buffer: ayni duzenle byte'lari dizer
        u32 fill = 0;
        for (const MethodRow& mr : c.methods) {
            if (!mr.hasBody || mr.body.empty()) continue;
            fill = AlignUp(fill, 4);
            const u32 target = mr.rva - base;
            while (bodies.size() < (size_t)fill) bodies.push_back(0);
            (void)target;
            bodies.insert(bodies.end(), mr.body.begin(), mr.body.end());
            fill += (u32)mr.body.size();
        }
    }

    // --- serilestirme ---
    std::vector<u8> tables;
    SerializeTables(c, tables);

    std::vector<u8> metaRoot;
    BuildMetadataRoot(c, tables, metaRoot);

    const u32 metaRva = AlignUp(AlignUp(0x2000 + 0x48, 4) + (u32)bodies.size(), 4);
    BuildPe(bodies, metaRoot, metaRva, outBytes);
    return !outBytes.empty();
}

u32 Il2CppAsmWriter::WriteDlls(const Il2Metadata& meta, const Il2BinaryResult& bin,
                               const u8* binData, size_t binSize,
                               const fs::path& dummyDir) {
    if (!meta.valid || !bin.valid) {
        Log::Warn("AsmWriter: metadata/binary eslestirmesi gecersiz - gercek DLL uretimi atlandi");
        return 0;
    }
    std::vector<Il2ResolvedType> table;
    if (!Il2CppBinaryMatch::ResolveTypeTable(meta, bin, binData, binSize, table)) {
        Log::Warn("AsmWriter: Il2CppType tablosu cozulemedi - gercek DLL uretimi atlandi");
        return 0;
    }

    std::error_code ec;
    fs::create_directories(dummyDir, ec);

    u32 written = 0;
    for (u32 im = 0; im < meta.images.size(); im++) {
        std::vector<u8> out;
        std::string name, err;
        if (!BuildDll(meta, bin, table, im, out, name, err)) continue;
        const fs::path p = dummyDir / (str::SanitizeIdent(name.empty()
            ? ("image_" + std::to_string(im)) : name) + ".dll");
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        if (!f) {
            Log::Warn("AsmWriter: dosya acilamadi: %s", p.string().c_str());
            continue;
        }
        f.write((const char*)out.data(), (std::streamsize)out.size());
        written++;
    }
    if (written) Log::Ok("AsmWriter: %u gercek managed DLL uretildi -> %s",
                         written, dummyDir.string().c_str());
    return written;
}

} // namespace dumper
