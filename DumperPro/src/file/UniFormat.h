// ============================================================================
// DumperPro - UniFormat.h
//
// Portable binary format helpers:
//   - ELF (32/64, LE/BE) header + section table  (TIS ELF / System V ABI spec)
//   - DEX header + counts                        (AOSP dex-format.md)
//   - UE version string scan ("++UE4+Release-4.27-0.0", "++UE5+Release-5.3.2")
//
// No external dependency, no windows.h - compiles everywhere C++20 does.
// ============================================================================
#pragma once
#include "../framework.h"

namespace dumper {

struct ElfSection {
    std::string name;
    std::string typeName;
    u64 addr = 0;              // sanal adres (PIE'da image-base goreli)
    u64 offset = 0;            // DOSYADAKI raw ofset (sh_offset)
    u64 size = 0;
    u32 flags = 0;             // sh_flags (exec/writable/alloc tespiti icin)
    bool exec = false;         // SHF_EXECINSTR
    bool write = false;        // SHF_WRITE
    bool alloc = false;        // SHF_ALLOC
};

struct ElfInfo {
    bool valid = false;
    int bits = 0;              // 32 | 64
    std::string endian;        // LE | BE
    std::string machine;       // "x86-64", "AArch64", "ARM", ...
    std::string type;          // "EXEC", "DYN", "REL", "CORE"
    u64 entryPoint = 0;
    u32 sectionCount = 0;
    std::vector<ElfSection> sections; // cap 64
};

// minimal DEX facts (counts only; string scan stays in StaticAnalyzer)
struct DexInfo {
    bool valid = false;
    std::string version;   // "035".."039"
    u32 stringIdsSize = 0, typeIdsSize = 0, protoIdsSize = 0;
    u32 fieldIdsSize = 0, methodIdsSize = 0, classDefsSize = 0;
    // A-6 (0.7.0): header offset alanlari (cagri grafigi tablo yuruyusleri;
    // dex_format.md header_layout: string_ids_off@0x3C, type_ids@0x44,
    // proto_ids@0x4C, field_ids@0x54, method_ids@0x5C, class_defs@0x64,
    // data@0x6C)
    u32 stringIdsOff = 0, typeIdsOff = 0, protoIdsOff = 0;
    u32 fieldIdsOff = 0, methodIdsOff = 0, classDefsOff = 0;
    u32 dataOff = 0, dataSize = 0;
};

// A-6 (0.7.0): method_ids girdisinin cozumu (cagri grafigi dugum/kenar
// adlandirmasi). cls = "Lcom/foo/Bar;" tip tanimlayicisi, name = metod adi,
// proto = "(I)V" (parameters type_list + return type). ok = sinif+adi
// cozuldu (proto cozulemese bile cagri kenari uretilebilir).
struct DexMethodRef {
    std::string cls;
    std::string name;
    std::string proto;
    bool ok = false;

    // smali bicimli tam ad: "Lcom/foo/Bar;->baz(I)V"
    std::string Full() const {
        std::string s = cls.empty() ? "?" : cls;
        s += "->";
        s += name.empty() ? "?" : name;
        s += proto;
        return s;
    }
};

struct UeVersionHit {
    std::string raw;     // "++UE5+Release-5.3.2-0.0"
    std::string version; // "5.3.2"
};

// --- yeni arama/cikarma veri tipleri ---------------------------------------
// ELF dynamic symbol (.dynsym) kaydi
struct ElfDynSym {
    std::string name;
    std::string type;     // FUNC | OBJECT | ...
    std::string bind;     // GLOBAL | WEAK | LOCAL
    u64 value = 0;        // sanal adres
    u64 size = 0;
};

// DEX string havuzu sonuclari (MUTF-8 cozumlu)
struct DexStrings {
    u32 totalStrings = 0;             // string_ids_size
    std::vector<std::string> sample;  // ilk N string (cap)
    std::vector<std::string> hints;   // motor/paket ipucu stringleri (com.*, unity, ...)
    u32 decoded = 0;                  // cozulen string sayisi (cap uzeri sayilir)
};

class UniFormat {
public:
    static bool ParseElf(const u8* d, size_t sz, ElfInfo& out);
    static bool ParseDex(const u8* d, size_t sz, DexInfo& out);

    // --- yeni: dynamic symbol tablosu (.dynsym + .dynstr) ---
    // elf.sections'dan DYNSYM bolumunu kullanir; out.exports = GLOBAL/WEAK
    // FUNC/OBJECT sembolleri (cap). Dondurulen deger: toplam dynsym girdisi.
    static u32 ParseElfDynSym(const u8* d, size_t sz, const ElfInfo& elf,
                              std::vector<ElfDynSym>& out, size_t cap = 128);

    // --- A-2 (0.6.8): mapped (canli snapshot) ELF hatti -----------------------
    // Canli proses snapshot'inda section header tablosu YOKTUR (yuklenmez);
    // bilgi program header'lari (PT_LOAD/PT_DYNAMIC) ve dynamic dizisinden
    // (DT_SYMTAB/DT_STRTAB/DT_HASH/DT_GNU_HASH) cikarilir.
    struct ElfPhdr {
        std::string typeName;  // LOAD | DYNAMIC | INTERP | NOTE | GNU_STACK | ...
        u32    flags = 0;      // PF_X=4, PF_W=2, PF_R=1
        u64    va = 0;         // p_vaddr (ham; DYN icin image-relative)
        u64    off = 0;        // mapped snapshot offset = p_vaddr - bias
        u64    filesz = 0;
        u64    memsz = 0;
        bool   exec = false;
        bool   write = false;
        bool   read = false;
    };

    struct ElfMappedInfo {
        bool valid = false;
        int  bits = 0;              // 32 | 64
        std::string endian;         // LE | BE
        std::string machine;        // "x86-64", "AArch64", ...
        std::string type;           // EXEC | DYN | ...
        u64  entryPoint = 0;
        u32  phdrCount = 0;
        std::vector<ElfPhdr> phdrs; // cap 32
        bool hasDynamic = false;
        u32  dynamicCount = 0;
        u64  symTabOff = 0;         // snapshot offset (raw - bias)
        u64  strTabOff = 0;
        u64  strTabSize = 0;
        u32  symEntSize = 0;        // DT_SYMENT (0 = varsayilan)
        bool hasDtHash = false;     // DT_HASH (nchain = toplam sembol)
        bool hasDtGnuHash = false;  // DT_GNU_HASH (bucket/chain yuruyusu)
        u64  hashOff = 0;
        u64  gnuHashOff = 0;
    };

    // bias: EXEC (non-PIE) hedeflerde calisma-zamani taban adresi (d_val ham
    // mutlak VA'dir); DYN (.so/PIE) icin 0 (d_val zaten image-relative).
    static bool ParseElfMapped(const u8* d, size_t sz, ElfMappedInfo& out, u64 bias = 0);

    // mapped dynsym cikarimi: toplam sayi DT_HASH nchain > DT_GNU_HASH yuruyusu
    // > sezgisel tarama sirasiyla bulunur; out cap ile sinirli, total toplam.
    // symTabOff/strTabOff snapshot offset'i; value = ham st_value (DYN:
    // image-relative -> calisma VA = base + st_value; EXEC: zaten mutlak).
    static u32 ParseElfDynSymMapped(const u8* d, size_t sz, const ElfMappedInfo& mi,
                                    std::vector<ElfDynSym>& out, size_t cap,
                                    u32* total = nullptr, size_t sampleCap = 0);

    // --- yeni: DEX string havuzu (string_data_item + MUTF-8) ---
    static bool ParseDexStrings(const u8* d, size_t sz, DexStrings& out,
                                size_t sampleCap = 40, size_t scanCap = 4096);

    // --- A-6 (0.7.0): DEX method_ids -> cagri grafigi isimleri --------------
    // method_ids tablosunu coz: her girdi {classIdx u16, protoIdx u16,
    // nameIdx u32} -> (sinif tanimlayicisi, metod adi, prototip). cozulemeyen
    // girdiler ok=false ile doldurulur (sessiz tahmin yok: cagiran hatti
    // cozulemeyen adlari atlar). Donus: cozulen (ok=true) girdi sayisi.
    // cap: ust sinir (default 200000 - A-6 method kepeni).
    static u32 ParseDexMethodIds(const u8* d, size_t sz, const DexInfo& dx,
                                 std::vector<DexMethodRef>& out, size_t cap = 200000);

    // scan a buffer for UE build markers ("++UE4+Release-4.27-0.0", ...)
    static std::vector<UeVersionHit> UeVersionStrings(const u8* d, size_t sz, size_t cap = 16);

    // format sniff (PE/ELF/DEX/ZIP/OAT/VDEX/CDEX/IL2CPP-metadata/Mach-O/FAT/unknown)
    // using magic bytes
    static std::string SniffMagic(const u8* d, size_t sz);
};

} // namespace dumper
