// ============================================================================
// DumperPro - AsmTool.h
//
// --asm modu: Zydis tabanli gercek x86/x86-64 ayristirici (D-2 faz 2).
//
// Vendor: vendor/zydis (Zydis v4.1.1 + Zycore, MIT - VENDOR.md). HexTool'un
// "code view" i heuristik uzunluk cozumuydu; bu modul gercek decoder kullanir:
//   - x86-64 (long mode, 64-bit stack width), Intel syntax
//   - tum uretilmis tablolar (EVEX/VEX/3DNow/... dahil) Zydis decoder'indan
//   - cozumlenemeyen baytlarda "db 0xXX" fallback ile linear sweep bozulmaz
//
// Kullanim (main.cpp ile birlesik):
//   DumperPro --asm <file> [offset] [len] [--asm-json <out>]
//   - varsayilan offset 0, len dosya sonuna kadar (giris capi 1 MiB)
//   - listing satiri: 0xRVA  <hex baytlar (12'ye kadar)>  <mnemonik> <operandlar>
//   - run basina 8192 talimat kepeni (--asm-json da ayni kepeni yansitir)
//
// Adresleme: giris ham dosya oldugu icin listing adresi = istenen dosya
// offset'i + talimat ofseti (RVA gorevimis gibi gosterilir; PE/ELF section
// eslemesi bu modulun kapsami disidir).
// ============================================================================

#pragma once
#include "../framework.h"

namespace dumper {
namespace asmtool {

struct AsmInstr {
    u64 addr = 0;           // base + talimat ofseti (listing RVA'si)
    u64 offset = 0;         // base'e gore talimat ofseti
    u32 length = 0;         // talimat uzunlugu (bayt)
    std::string bytes;      // hex baytlar ("E8 00 01 00 00", 12 bayta kadar)
    std::string text;       // "call 0x1100" (Intel syntax)
    bool bad = false;       // cozumlenemedi -> "db 0xXX" fallback satiri
};

struct AsmListing {
    bool ok = false;
    std::string lastError;
    u64 baseAddr = 0;       // listing tabani (istenen dosya offset'i)
    u64 rangeLen = 0;       // ayristirilan bayt sayisi
    size_t decoded = 0;     // toplam talimat sayisi (bad satirlari haric)
    size_t badCount = 0;    // "db" fallback satirlari
    bool truncated = false; // kMaxInstrs kepeni vuruldu
    std::vector<AsmInstr> instrs;
};

class AsmTool {
public:
    static constexpr u64 kMaxBytes = 1024ull * 1024;    // giris kepeni: 1 MiB
    static constexpr size_t kMaxInstrs = 8192;          // listing kepeni
    static constexpr size_t kMaxHexBytes = 12;          // satir basina hex bayt

    // dosyadan [offset, offset+len) okur (len=0 -> dosya sonuna kadar, cap 1 MiB)
    static bool LoadRange(const fs::path& file, u64 offset, u64 len,
                          std::vector<u8>& out, u64& realOffset, std::string& err);

    // buffer'i x86-64 (long mode) + Intel syntax ile ayristirir
    static AsmListing Disassemble(const u8* data, size_t size, u64 baseAddr);

    // metin listing (satirlar + sonunda toplam talimat sayisi)
    static std::string BuildReport(const AsmListing& l, const std::string& label);

    // minimal JSON cikti (--asm-json); offset/bayt hex/metin alanlari
    static std::string BuildJson(const AsmListing& l, const std::string& label,
                                 u64 fileOffset, u64 reqLen);

    // "0x1FA0" / "1FA0" / "4096" -> u64 (base 0 otomatik taban)
    static bool ParseNum(const std::string& s, u64& out);
};

} // namespace asmtool
} // namespace dumper
