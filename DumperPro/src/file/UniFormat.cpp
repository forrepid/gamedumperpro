// ============================================================================
// DumperPro - UniFormat.cpp
// ELF + DEX parsing, UE version-string scanning, magic sniffing.
// Tamamen portable: tum okumalar sinir kontrollu, bozuk dosyalarda
// kismi sonuc + invalid=false doner, crash olmaz.
// ============================================================================

#include "file/UniFormat.h"
#include "file/MachO.h"
#include "file/PakLister.h"

namespace dumper {

namespace {

u16 Rd16LE(const u8* p) { return (u16)(p[0] | (p[1] << 8)); }
u32 Rd32LE(const u8* p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
u64 Rd64LE(const u8* p) { return (u64)Rd32LE(p) | ((u64)Rd32LE(p + 4) << 32); }
u16 Rd16BE(const u8* p) { return (u16)((p[0] << 8) | p[1]); }
u32 Rd32BE(const u8* p) { return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3]; }
u64 Rd64BE(const u8* p) { return (u64)Rd32BE(p) << 32 | Rd32BE(p + 4); }

std::string MachineName(u32 m) {
    switch (m) {
        case 0x03: return "x86";
        case 0x08: return "MIPS";
        case 0x14: return "PowerPC";
        case 0x28: return "ARM";
        case 0x3E: return "x86-64";
        case 0xB7: return "AArch64";
        case 0xF3: return "RISC-V";
        default:   return Hex32(m);
    }
}

std::string ElfTypeName(u16 t) {
    switch (t) {
        case 1: return "REL";
        case 2: return "EXEC";
        case 3: return "DYN";
        case 4: return "CORE";
        default: return Hex32(t);
    }
}

std::string ShTypeName(u32 t) {
    switch (t) {
        case 0: return "NULL";
        case 1: return "PROGBITS";
        case 2: return "SYMTAB";
        case 3: return "STRTAB";
        case 4: return "RELA";
        case 5: return "HASH";
        case 6: return "DYNAMIC";
        case 7: return "NOTE";
        case 8: return "NOBITS";
        case 9: return "REL";
        case 11: return "DYNSYM";
        case 14: return "INIT_ARRAY";
        case 15: return "FINI_ARRAY";
        default: return Hex32(t);
    }
}

// safe C-string copy from buffer
std::string SafeCStr(const u8* d, size_t sz, size_t off, size_t cap = 128) {
    if (off >= sz) return "";
    size_t end = off;
    while (end < sz && d[end] != 0 && end - off < cap) end++;
    return std::string((const char*)d + off, end - off);
}

// MUTF-8 (DEX) -> UTF-8 best-effort. 0xC0 0x80 -> NUL; uc baytlik surrogate
// ciftleri birlestirilir; gecersiz baytlar atlanir.
bool DecodeMutf8(const u8* d, size_t sz, size_t off, size_t utf16Units,
                 size_t* outEnd, std::string& out) {
    out.clear();
    size_t p = off;
    size_t units = 0;
    u32 pendingSurrogate = 0;
    auto Emit = [&](u32 cp) {
        if (cp >= 0xD800 && cp <= 0xDBFF) { pendingSurrogate = cp; return; }
        if (cp >= 0xDC00 && cp <= 0xDFFF && pendingSurrogate) {
            cp = 0x10000 + ((pendingSurrogate - 0xD800) << 10) + (cp - 0xDC00);
            pendingSurrogate = 0;
        }
        if (cp == 0) { out += '\0'; units++; return; }
        char b[4];
        int n = 0;
        if (cp < 0x80) { b[n++] = (char)cp; }
        else if (cp < 0x800) { b[n++] = (char)(0xC0 | (cp >> 6)); b[n++] = (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { b[n++] = (char)(0xE0 | (cp >> 12)); b[n++] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (char)(0x80 | (cp & 0x3F)); }
        else { b[n++] = (char)(0xF0 | (cp >> 18)); b[n++] = (char)(0x80 | ((cp >> 12) & 0x3F)); b[n++] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (char)(0x80 | (cp & 0x3F)); }
        out.append(b, (size_t)n);
        units++;
    };
    while (p < sz && units < utf16Units) {
        const u8 c = d[p];
        if (c == 0) { p++; break; }                     // string_data_item sonlandiricisi
        if (c == 0xC0 && p + 1 < sz && d[p + 1] == 0x80) { Emit(0); p += 2; continue; }
        if (c < 0x80) { Emit(c); p += 1; }
        else if ((c & 0xE0) == 0xC0 && p + 1 < sz) {
            const u8 c2 = d[p + 1];
            if ((c2 & 0xC0) == 0x80) { Emit(((c & 0x1F) << 6) | (c2 & 0x3F)); p += 2; }
            else { p++; break; }
        } else if ((c & 0xF0) == 0xE0 && p + 2 < sz) {
            const u8 c2 = d[p + 1], c3 = d[p + 2];
            if ((c2 & 0xC0) == 0x80 && (c3 & 0xC0) == 0x80) {
                Emit(((c & 0x0F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F)); p += 3;
            } else { p++; break; }
        } else { p++; break; }
    }
    if (outEnd) *outEnd = p;
    return !out.empty();
}

} // namespace

// ---------------------------------------------------------------------------
bool UniFormat::ParseElf(const u8* d, size_t sz, ElfInfo& out) {
    out = ElfInfo{};
    if (!d || sz < 52 || memcmp(d, "\x7f" "ELF", 4) != 0) return false;

    const u8 eiClass = d[4];   // 1=32, 2=64
    const u8 eiData  = d[5];   // 1=LE, 2=BE
    if (eiClass != 1 && eiClass != 2) return false;
    if (eiData != 1 && eiData != 2) return false;

    out.bits = eiClass == 2 ? 64 : 32;
    out.endian = eiData == 2 ? "BE" : "LE";
    out.valid = true;

    auto Rd16 = eiData == 2 ? Rd16BE : Rd16LE;
    auto Rd32 = eiData == 2 ? Rd32BE : Rd32LE;
    auto Rd64 = eiData == 2 ? Rd64BE : Rd64LE;

    const u16 eType = Rd16(d + 16);
    const u16 eMachine = Rd16(d + 18);
    out.type = ElfTypeName(eType);
    out.machine = MachineName(eMachine);
    out.entryPoint = out.bits == 64 ? Rd64(d + 24) : Rd32(d + 24);
    out.sectionCount = Rd16(d + (out.bits == 64 ? 0x3C : 0x30)); // e_shnum

    if (out.sectionCount == 0) return true; // stripped section table

    const u64 shOff = out.bits == 64 ? Rd64(d + 0x28) : Rd32(d + 0x20);
    const u16 shEntSize = Rd16(d + (out.bits == 64 ? 0x3A : 0x2E));
    const u16 shStrNdx = Rd16(d + (out.bits == 64 ? 0x3E : 0x32));
    if (shOff == 0 || shEntSize == 0) return true;

    // section header string table
    u64 shstrOff = 0, shstrSize = 0;
    if (shStrNdx < out.sectionCount) {
        const u64 shBase = shOff + (u64)shStrNdx * shEntSize;
        if (shBase + shEntSize <= sz) {
            const u8* sh = d + shBase;
            shstrOff = out.bits == 64 ? Rd64(sh + 0x18) : Rd32(sh + 0x10);
            shstrSize = out.bits == 64 ? Rd64(sh + 0x20) : Rd32(sh + 0x14);
        }
    }

    const u32 cap = std::min<u32>(out.sectionCount, 64);
    for (u32 i = 0; i < cap; i++) {
        const u64 shBase = shOff + (u64)i * shEntSize;
        if (shBase + shEntSize > sz) break;
        const u8* sh = d + shBase;
        ElfSection s;
        const u32 nameOff = Rd32(sh + 0x00);
        s.typeName = ShTypeName(Rd32(sh + 0x04));
        if (out.bits == 64) {
            s.flags  = Rd32(sh + 0x08);
            s.addr   = Rd64(sh + 0x10);
            s.offset = Rd64(sh + 0x18);
            s.size   = Rd64(sh + 0x20);
        } else {
            s.flags  = Rd32(sh + 0x0C);
            s.addr   = Rd32(sh + 0x14);
            s.offset = Rd32(sh + 0x18);
            s.size   = Rd32(sh + 0x20);
        }
        s.exec  = (s.flags & 0x4u) != 0;   // SHF_EXECINSTR
        s.write = (s.flags & 0x1u) != 0;   // SHF_WRITE
        s.alloc = (s.flags & 0x2u) != 0;   // SHF_ALLOC
        if (nameOff < shstrSize && shstrOff + nameOff < sz)
            s.name = SafeCStr(d, sz, shstrOff + nameOff);
        out.sections.push_back(std::move(s));
    }
    return true;
}

// ---------------------------------------------------------------------------
bool UniFormat::ParseDex(const u8* d, size_t sz, DexInfo& out) {
    out = DexInfo{};
    if (!d || sz < 0x70) return false;
    if (memcmp(d, "dex\n", 4) != 0) return false;
    out.valid = true;
    out.version = std::string((const char*)d + 4, 3);
    auto Rd32 = [d](size_t off) -> u32 { return Rd32LE(d + off); };
    out.stringIdsSize  = Rd32(0x38);
    out.typeIdsSize    = Rd32(0x40);
    out.protoIdsSize   = Rd32(0x48);
    out.fieldIdsSize   = Rd32(0x50);
    out.methodIdsSize  = Rd32(0x58);
    out.classDefsSize  = Rd32(0x60);
    // A-6 (0.7.0): offset alanlari (sayilar sacma olsa bile ham okunur;
    // tuketici tarafindan sinir kontrolu yapilir)
    out.stringIdsOff   = Rd32(0x3C);
    out.typeIdsOff     = Rd32(0x44);
    out.protoIdsOff    = Rd32(0x4C);
    out.fieldIdsOff    = Rd32(0x54);
    out.methodIdsOff   = Rd32(0x5C);
    out.classDefsOff   = Rd32(0x64);
    out.dataSize       = Rd32(0x68);
    out.dataOff        = Rd32(0x6C);
    return true;
}

// ---------------------------------------------------------------------------
std::vector<UeVersionHit> UniFormat::UeVersionStrings(const u8* d, size_t sz, size_t cap) {
    std::vector<UeVersionHit> hits;
    if (!d || sz < 8) return hits;
    const char needle[] = "++UE";
    const size_t nlen = 4;

    for (size_t i = 0; i + nlen <= sz && hits.size() < cap; i++) {
        if (memcmp(d + i, needle, nlen) != 0) continue;
        // parse: ++UE4+Release-4.27.2-0.0  (++UE5+Main olabilir)
        const size_t maxTok = 64;
        std::string tok((const char*)d + i, std::min(maxTok, sz - i));
        // tok'u gecerli karakterler disinda kes
        size_t t = 0;
        while (t < tok.size() && (isalnum((u8)tok[t]) || tok[t] == '+' || tok[t] == '-' || tok[t] == '.')) t++;
        tok = tok.substr(0, t);
        if (tok.size() < 10) continue;

        UeVersionHit h;
        h.raw = tok;
        const size_t rel = tok.find("Release-");
        if (rel != std::string::npos) {
            std::string v = tok.substr(rel + 8);
            h.version = v;
        } else if (tok.find("+Main") != std::string::npos) {
            h.version = "Main (custom build)";
        } else {
            continue; // tam eslesme yok
        }
        hits.push_back(std::move(h));
        i += tok.size() - 1;
    }
    return hits;
}

// ---------------------------------------------------------------------------
// YENI: ELF dynamic symbol tablosu (.dynsym + .dynstr)
// ---------------------------------------------------------------------------
u32 UniFormat::ParseElfDynSym(const u8* d, size_t sz, const ElfInfo& elf,
                              std::vector<ElfDynSym>& out, size_t cap) {
    out.clear();
    if (!d || sz < 16 || !elf.valid) return 0;

    // DYNSYM bolumunu bul (ParseElf zaten SHT_DYNSYM etiketli)
    const ElfSection* symSec = nullptr;
    const ElfSection* strSec = nullptr;
    for (const ElfSection& s : elf.sections) {
        if (s.typeName == "DYNSYM") { symSec = &s; break; }
    }
    if (!symSec) return 0;

    // sh_link yerine STRTAB arama: .dynstr veya DYNSYM'in hemen ardindaki STRTAB
    u64 strOff = 0, strSize = 0;
    for (const ElfSection& s : elf.sections) {
        if (s.typeName == "STRTAB") {
            if (s.name == ".dynstr" || s.name == ".dstr") { strSec = &s; break; }
            // yedek: dynsym offsetine yakin olan strtab
            if (!strSec && s.offset >= symSec->offset &&
                s.offset < symSec->offset + symSec->size + 0x100) strSec = &s;
        }
    }
    if (strSec) { strOff = strSec->offset; strSize = strSec->size; }

    const bool is64 = elf.bits == 64;
    const size_t ent = is64 ? 24 : 16;
    u64 symOff = symSec->offset;
    u64 symSize = symSec->size;
    if (symOff == 0 || symSize < ent) return 0;
    if (symOff + symSize > sz) symSize = sz > symOff ? sz - symOff : 0;

    const u32 total = (u32)(symSize / ent);
    const u32 capN = std::min<u32>(total, 65536);
    for (u32 i = 0; i < capN; i++) {
        const u8* e = d + symOff + (size_t)i * ent;
        u32 stName; u32 stInfo; u64 stValue; u64 stSize;
        if (is64) {
            stName = Rd32LE(e);
            stInfo = e[4];
            stValue = Rd64LE(e + 8);
            stSize = Rd64LE(e + 16);
        } else {
            stName = Rd32LE(e);
            stValue = Rd32LE(e + 4);
            stSize = Rd32LE(e + 8);
            stInfo = e[12];
        }
        const u32 bind = stInfo >> 4;
        const u32 type = stInfo & 0xF;
        // sadece disa aktarilanlar: GLOBAL(1)/WEAK(2) + FUNC(2)/OBJECT(1), value != 0
        if (bind != 1 && bind != 2) continue;
        if (type != 1 && type != 2) continue;
        if (!stValue) continue;

        ElfDynSym s;
        s.bind = bind == 1 ? "GLOBAL" : "WEAK";
        s.type = type == 2 ? "FUNC" : "OBJECT";
        s.value = stValue;
        s.size = stSize;
        if (stName && strOff + stName < sz && stName < strSize)
            s.name = SafeCStr(d, sz, strOff + stName, 256);
        if (out.size() < cap) out.push_back(std::move(s));
        else return total;
    }
    return total;
}

// ---------------------------------------------------------------------------
// A-2 (0.6.8): mapped (canli snapshot) ELF hatti
// Section header tablosu mapped bellekte YOK; program header + PT_DYNAMIC
// (DT_SYMTAB/DT_STRTAB/DT_HASH/DT_GNU_HASH) uzerinden calisir.
// ---------------------------------------------------------------------------

namespace {

std::string PhTypeName(u32 t) {
    switch (t) {
        case 0:  return "NULL";
        case 1:  return "LOAD";
        case 2:  return "DYNAMIC";
        case 3:  return "INTERP";
        case 4:  return "NOTE";
        case 6:  return "PHDR";
        case 7:  return "TLS";
        case 0x6474e550: return "GNU_EH_FRAME";
        case 0x6474e551: return "GNU_STACK";
        case 0x6474e552: return "GNU_RELRO";
        case 0x6474e553: return "GNU_PROPERTY";
        default: return Hex32(t);
    }
}

} // namespace

bool UniFormat::ParseElfMapped(const u8* d, size_t sz, ElfMappedInfo& out, u64 bias) {
    out = ElfMappedInfo{};
    if (!d || sz < 64 || memcmp(d, "\x7f" "ELF", 4) != 0) return false;

    const u8 eiClass = d[4];   // 1=32, 2=64
    const u8 eiData  = d[5];   // 1=LE, 2=BE
    if (eiClass != 1 && eiClass != 2) return false;
    if (eiData != 1 && eiData != 2) return false;

    out.bits = eiClass == 2 ? 64 : 32;
    out.endian = eiData == 2 ? "BE" : "LE";
    out.valid = true;

    auto Rd16 = eiData == 2 ? Rd16BE : Rd16LE;
    auto Rd32 = eiData == 2 ? Rd32BE : Rd32LE;
    auto Rd64 = eiData == 2 ? Rd64BE : Rd64LE;

    out.type = ElfTypeName(Rd16(d + 16));
    out.machine = MachineName(Rd16(d + 18));
    out.entryPoint = out.bits == 64 ? Rd64(d + 24) : Rd32(d + 24);

    const u16 ePhentsize = Rd16(d + (out.bits == 64 ? 0x36 : 0x2A));
    const u16 ePhnum = Rd16(d + (out.bits == 64 ? 0x38 : 0x2C));
    const u64 ePhoff = out.bits == 64 ? Rd64(d + 0x20) : Rd32(d + 0x1C);
    if (!ePhnum || !ePhentsize || ePhoff == 0) return true; // gecerli ama phdr yok
    out.phdrCount = ePhnum;

    const u32 phCap = std::min<u32>(ePhnum, 32);
    for (u32 i = 0; i < phCap; i++) {
        const u64 phBase = ePhoff + (u64)i * ePhentsize;
        if (phBase + (out.bits == 64 ? 56 : 32) > sz) break;
        const u8* p = d + phBase;

        ElfPhdr ph;
        u32 pType; u32 pFlags = 0; u64 pVaddr, pFilesz, pMemsz;
        if (out.bits == 64) {
            pType   = Rd32(p + 0);
            pFlags  = Rd32(p + 4);
            pVaddr  = Rd64(p + 16);
            pFilesz = Rd64(p + 24);
            pMemsz  = Rd64(p + 32);
        } else {
            pType   = Rd32(p + 0);
            pVaddr  = Rd32(p + 8);
            pFilesz = Rd32(p + 16);
            pMemsz  = Rd32(p + 20);
            pFlags  = Rd32(p + 24);
        }
        ph.typeName = PhTypeName(pType);
        ph.flags = pFlags;
        ph.va = pVaddr;
        ph.off = (pVaddr >= bias) ? pVaddr - bias : pVaddr; // mapped uniform offset
        ph.filesz = pFilesz;
        ph.memsz = pMemsz;
        ph.exec  = (pFlags & 0x1) != 0;
        ph.write = (pFlags & 0x2) != 0;
        ph.read  = (pFlags & 0x4) != 0;
        out.phdrs.push_back(std::move(ph));

        // PT_DYNAMIC icerigi (mapped uniform: dynamic dizisi snapshot'ta
        // p_vaddr - bias offsetinde yasar)
        if (pType == 2 /*PT_DYNAMIC*/) {
            out.hasDynamic = true;
            const u64 dynOff = ph.off;
            const size_t ent = out.bits == 64 ? 16 : 8;
            const u64 maxEntries = pFilesz / ent;
            for (u64 k = 0; k < maxEntries && dynOff + (k + 1) * ent <= sz; k++) {
                const u8* e = d + dynOff + (size_t)k * ent;
                const u64 tag = out.bits == 64 ? Rd64(e + 0) : Rd32(e + 0);
                const u64 val = out.bits == 64 ? Rd64(e + 8) : Rd32(e + 4);
                if (tag == 0 /*DT_NULL*/) break;
                out.dynamicCount++;
                const u64 v = (val >= bias) ? val - bias : val; // raw VA -> snapshot offset
                switch (tag) {
                    case 4:  out.hasDtHash = true;  out.hashOff = v; break;      // DT_HASH
                    case 5:  out.strTabOff = v; break;                           // DT_STRTAB
                    case 6:  out.symTabOff = v; break;                           // DT_SYMTAB
                    case 10: out.strTabSize = val; break;                        // DT_STRSZ (boyut, VA degil)
                    case 11: out.symEntSize = (u32)val; break;                   // DT_SYMENT (boyut)
                    case 0x6ffffef5: out.hasDtGnuHash = true; out.gnuHashOff = v; break; // DT_GNU_HASH
                    default: break;
                }
            }
        }
    }
    return true;
}

u32 UniFormat::ParseElfDynSymMapped(const u8* d, size_t sz, const ElfMappedInfo& mi,
                                    std::vector<ElfDynSym>& out, size_t cap,
                                    u32* total, size_t sampleCap) {
    out.clear();
    if (total) *total = 0;
    if (!d || sz < 16 || !mi.valid || !mi.symTabOff) return 0;

    const bool is64 = mi.bits == 64;
    const auto Rd32x = mi.endian == "BE" ? Rd32BE : Rd32LE;
    const auto Rd64x = mi.endian == "BE" ? Rd64BE : Rd64LE;
    const size_t ent = mi.symEntSize ? mi.symEntSize : (is64 ? 24 : 16);

    // --- toplam sembol sayisi ------------------------------------------------
    u32 totalN = 0;
    bool haveTotal = false;
    // 1) DT_HASH: nchain = toplam sembol sayisi (en guvenilir)
    if (mi.hasDtHash && mi.hashOff && mi.hashOff + 8 <= sz) {
        const u32 nchain = Rd32x(d + mi.hashOff + 4);
        if (nchain) { totalN = nchain; haveTotal = true; }
    }
    // 2) DT_GNU_HASH: bucket/chain yuruyusu (yalnizca hashtabloda olanlar; en
    //    buyuk chain sonu = toplam sayi - 1)
    if (!haveTotal && mi.hasDtGnuHash && mi.gnuHashOff && mi.gnuHashOff + 16 <= sz) {
        const u32 nbucket = Rd32x(d + mi.gnuHashOff + 0);
        const u32 symoffset = Rd32x(d + mi.gnuHashOff + 4);
        const u32 bloomSize = Rd32x(d + mi.gnuHashOff + 8);
        const size_t bloomEnt = is64 ? 8 : 4;
        const u64 bucketsOff = mi.gnuHashOff + 16 + (u64)bloomSize * bloomEnt;
        const u64 chainsOff = bucketsOff + (u64)nbucket * 4;
        if (nbucket && bucketsOff + (u64)nbucket * 4 <= sz) {
            u32 last = symoffset ? symoffset - 1 : 0;
            bool walked = false;
            for (u32 b = 0; b < nbucket; b++) {
                const u32 sym = Rd32x(d + bucketsOff + (size_t)b * 4);
                if (!sym || sym < symoffset) continue;
                walked = true;
                u32 i = sym;
                // chain tabanina tasirma korumali yuruyus (cap 1M)
                for (u32 guard = 0; guard < 1024 * 1024; guard++) {
                    const u64 chainEnt = chainsOff + (u64)(i - symoffset) * 4;
                    if (chainEnt + 4 > sz) { walked = false; break; }
                    if (Rd32x(d + chainEnt) & 1) { last = std::max(last, i); break; }
                    i++;
                    last = std::max(last, i);
                }
            }
            if (walked) { totalN = last + 1; haveTotal = true; }
        }
    }
    // 3) sezgisel: symtab'in sonuna kadar tarar (symEnt boyutu gecerliyse)
    if (!haveTotal) {
        const u64 avail = sz > mi.symTabOff ? sz - mi.symTabOff : 0;
        totalN = (u32)std::min<u64>(avail / ent, 65536);
        haveTotal = totalN > 0;
    }
    if (total) *total = haveTotal ? totalN : 0;
    if (!haveTotal) return 0;

    const size_t sampleN = sampleCap ? std::min(sampleCap, (size_t)totalN) : (size_t)totalN;
    u32 emitted = 0;
    for (size_t i = 0; i < totalN && emitted < cap && i < sampleN + 4096; i++) {
        const u64 recOff = mi.symTabOff + i * ent;
        if (recOff + ent > sz) break;
        const u8* e = d + recOff;
        u32 stName; u32 stInfo; u64 stValue; u64 stSize;
        if (is64) {
            stName  = Rd32x(e + 0);
            stInfo  = e[4];
            stValue = Rd64x(e + 8);
            stSize  = Rd64x(e + 16);
        } else {
            stName  = Rd32x(e + 0);
            stValue = Rd32x(e + 4);
            stSize  = Rd32x(e + 8);
            stInfo  = e[12];
        }
        // gecerlilik kapisi: strtab disina tasan ilk isimde dur (hashtabsiz
        // tahmini sayida bodrum kaymasini engeller)
        if (stName >= mi.strTabSize && mi.strTabSize) break;
        if (stName && mi.strTabOff && mi.strTabOff + stName < sz) {
            ElfDynSym s;
            const u32 bind = stInfo >> 4;
            const u32 type = stInfo & 0xF;
            s.bind = bind == 0 ? "LOCAL" : bind == 1 ? "GLOBAL" : bind == 2 ? "WEAK" : Hex32(bind);
            s.type = type == 0 ? "NOTYPE" : type == 1 ? "OBJECT" : type == 2 ? "FUNC"
                   : type == 6 ? "TLS" : Hex32(type);
            s.value = stValue;
            s.size = stSize;
            s.name = SafeCStr(d, sz, mi.strTabOff + stName, 256);
            out.push_back(std::move(s));
            emitted++;
        }
    }
    return emitted;
}

// ---------------------------------------------------------------------------
// YENI: DEX string havuzu (string_data_item, MUTF-8)
// ---------------------------------------------------------------------------
bool UniFormat::ParseDexStrings(const u8* d, size_t sz, DexStrings& out,
                                size_t sampleCap, size_t scanCap) {
    out = DexStrings{};
    if (!d || sz < 0x70 || memcmp(d, "dex\n", 4) != 0) return false;

    const u32 idsSize = Rd32LE(d + 0x38);
    const u32 idsOff  = Rd32LE(d + 0x3C);
    if (!idsSize || !idsOff || idsOff >= sz) return false;
    out.totalStrings = idsSize;

    const u32 n = std::min<u32>(idsSize, (u32)scanCap);
    auto AddHint = [&](const std::string& s) {
        if (out.hints.size() >= 32) return;
        bool dup = false;
        for (const std::string& h : out.hints) if (h == s) { dup = true; break; }
        if (!dup) out.hints.push_back(s);
    };

    for (u32 i = 0; i < n; i++) {
        const u64 idOff = idsOff + (u64)i * 4;
        if (idOff + 4 > sz) break;
        const u32 dataOff = Rd32LE(d + idOff);
        if (!dataOff || dataOff >= sz) continue;
        // uleb128 utf16_size
        size_t p = dataOff;
        u64 units = 0; int shift = 0;
        while (p < sz && shift <= 28) {
            const u8 b = d[p++];
            units |= (u64)(b & 0x7F) << shift;
            if (!(b & 0x80)) break;
            shift += 7;
        }
        if (units == 0 || units > 8192) continue;
        std::string decoded;
        size_t endP = 0;
        if (!DecodeMutf8(d, sz, p, (size_t)units, &endP, decoded)) continue;
        out.decoded++;
        if (out.sample.size() < sampleCap && !decoded.empty() && decoded.size() >= 4)
            out.sample.push_back(decoded);
        // ipuclari: paket/motor stringleri (Lcom/xxx/yyy; veya com.xxx.yyy)
        if (!decoded.empty()) {
            std::string low = decoded;
            for (char& c : low) c = (char)tolower((u8)c);
            if (low.rfind("lcom/", 0) == 0 || low.rfind("com.", 0) == 0) AddHint(decoded);
            else if (low.find("unity") != std::string::npos || low.find("unreal") != std::string::npos ||
                     low.find("epicgames") != std::string::npos || low.find("il2cpp") != std::string::npos ||
                     low.find("tencent") != std::string::npos || low.find("supercell") != std::string::npos ||
                     low.find("godot") != std::string::npos)
                AddHint(decoded);
        }
    }
    return out.decoded > 0;
}

// ---------------------------------------------------------------------------
// A-6 (0.7.0): DEX method_ids cozumu (cagri grafigi isimleri)
// ---------------------------------------------------------------------------
namespace {

// string_ids[idx] -> string_data_item (uleb utf16_len + MUTF-8)
bool DexStringAt(const u8* d, size_t sz, u32 idsOff, u32 idsSize, u32 idx, std::string& out) {
    out.clear();
    if (idx >= idsSize || !idsOff) return false;
    const u64 idOff = idsOff + (u64)idx * 4;
    if (idOff + 4 > sz) return false;
    const u32 dataOff = Rd32LE(d + idOff);
    if (!dataOff || dataOff >= sz) return false;
    // uleb128 utf16_size
    size_t p = dataOff;
    u64 units = 0; int shift = 0;
    while (p < sz && shift <= 28) {
        const u8 b = d[p++];
        units |= (u64)(b & 0x7F) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    if (units == 0 || units > 8192) return false;
    size_t endP = 0;
    return DecodeMutf8(d, sz, p, (size_t)units, &endP, out);
}

// type_ids[idx] -> tip tanimlayicisi ("Lcom/foo/Bar;")
bool DexTypeDescAt(const u8* d, size_t sz, const DexInfo& dx, u32 idx, std::string& out) {
    if (idx >= dx.typeIdsSize || !dx.typeIdsOff) return false;
    const u64 tOff = dx.typeIdsOff + (u64)idx * 4;
    if (tOff + 4 > sz) return false;
    const u32 descIdx = Rd32LE(d + tOff);
    return DexStringAt(d, sz, dx.stringIdsOff, dx.stringIdsSize, descIdx, out);
}

// proto_ids[protoIdx] -> "(param;param)ret" (parameters type_list + return)
std::string DexProtoAt(const u8* d, size_t sz, const DexInfo& dx, u32 protoIdx) {
    if (protoIdx >= dx.protoIdsSize || !dx.protoIdsOff) return "";
    const u64 pOff = dx.protoIdsOff + (u64)protoIdx * 12;   // {shortyIdx, returnTypeIdx, parametersOff}
    if (pOff + 12 > sz) return "";
    const u32 retIdx = Rd32LE(d + pOff + 4);
    const u32 paramsOff = Rd32LE(d + pOff + 8);
    std::string out = "(";
    if (paramsOff && paramsOff + 4 <= sz) {
        const u32 n = Rd32LE(d + paramsOff);
        const u32 capN = std::min<u32>(n, 32);   // prototip param kepeni
        for (u32 k = 0; k < capN; k++) {
            const u64 eOff = paramsOff + 4 + (u64)k * 2;
            if (eOff + 2 > sz) break;
            const u32 tIdx = Rd16LE(d + eOff);
            std::string td;
            if (DexTypeDescAt(d, sz, dx, tIdx, td)) out += td;
            else out += "?";
        }
        if (n > capN) out += "...";
    }
    out += ")";
    std::string ret;
    if (DexTypeDescAt(d, sz, dx, retIdx, ret)) out += ret;
    else out += "?";
    return out;
}

} // namespace

u32 UniFormat::ParseDexMethodIds(const u8* d, size_t sz, const DexInfo& dx,
                                 std::vector<DexMethodRef>& out, size_t cap) {
    out.clear();
    if (!d || sz < 0x70 || !dx.valid) return 0;
    if (!dx.methodIdsSize || !dx.methodIdsOff || dx.methodIdsOff >= sz) return 0;
    if (cap == 0 || cap > 200000) cap = 200000;   // A-6 method kepeni

    const u32 n = std::min<u32>(dx.methodIdsSize, (u32)cap);
    out.resize(n);
    u32 resolved = 0;
    for (u32 i = 0; i < n; i++) {
        const u64 mOff = dx.methodIdsOff + (u64)i * 8;  // method_id_item: u16 classIdx, u16 protoIdx, u32 nameIdx
        if (mOff + 8 > sz) break;
        const u32 classIdx = Rd16LE(d + mOff);
        const u32 protoIdx = Rd16LE(d + mOff + 2);
        const u32 nameIdx  = Rd32LE(d + mOff + 4);
        DexMethodRef& r = out[i];
        DexTypeDescAt(d, sz, dx, classIdx, r.cls);
        DexStringAt(d, sz, dx.stringIdsOff, dx.stringIdsSize, nameIdx, r.name);
        r.proto = DexProtoAt(d, sz, dx, protoIdx);
        r.ok = !r.cls.empty() && !r.name.empty();
        if (r.ok) resolved++;
    }
    return resolved;
}

// ---------------------------------------------------------------------------
std::string UniFormat::SniffMagic(const u8* d, size_t sz) {
    if (!d || sz < 4) return "unknown";
    if (d[0] == 'M' && d[1] == 'Z') return "pe";
    if (d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') return "elf";
    if (memcmp(d, "dex\n", 4) == 0) return "dex";
    if (d[0] == 'P' && d[1] == 'K') return "zip";
    if (d[0] == 'a' && d[1] == 'r' && d[2] == 't' && d[3] == '\n') return "oat";
    if (memcmp(d, "vdex", 4) == 0) return "vdex";
    if (memcmp(d, "cdex", 4) == 0) return "cdex";
    // YENI: Mach-O + FAT universal binary (Java class CAFEBABE ayrimi dahil)
    {
        const std::string m = MachO::Sniff(d, sz);
        if (!m.empty()) return m;   // "macho" | "macho-fat"
    }
    // IL2CPP metadata: sanity 0xFAB11BAF (LE: AF 1B B1 FA) + makul surum
    if (sz >= 8 && d[0] == 0xAF && d[1] == 0x1B && d[2] == 0xB1 && d[3] == 0xFA) {
        const i32 ver = (i32)((u32)d[4] | ((u32)d[5] << 8) | ((u32)d[6] << 16) | ((u32)d[7] << 24));
        if (ver >= 16 && ver <= 31) return "il2cpp";
    }
    // UE paketleri: .utoc (IoStore Zen TOC, basta "-==--==--==--==-") ve
    // .pak (FPakInfo footer magic 0x5A6F12E1, son 300 bayt)
    if (PakLister::LooksLikeUtoc(d, sz)) return "utoc";
    if (PakLister::LooksLikePak(d, sz)) return "pak";
    return "unknown";
}

} // namespace dumper
