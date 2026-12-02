// ============================================================================
// DumperPro - CDO varsayilan deger cikarimi (ClassDefaultObject scraper)
//
// REFERENCES 12.4: UClass::ClassDefaultObject zaten keif ediliyor (class.cdo,
// RF_ClassDefaultObject = 0x01000000) ama *icerigi* hic kullanilmiyordu. Bu
// modul her UClass'in CDO bellekini, SDK header'larinda gosterilen ayni
// member offset'leri uzerinden tipli deger olarak okur ve iki yan dosya
// uretir:
//
//   <game>_defaults.txt   insan-okur ozet (sinif -> member = deger (tip))
//   <game>_defaults.json  makine-okur karsiligi (dumperpro-cdo-defaults)
//
// Ayrica SDKGenerator, opt_.cdoDefaults uzerinden bu sonuca erisip sinif
// basina en fazla 3 ornek yorum satiri uretir ("// default: Member = deger").
//
// Guven kurallari:
//   * CDO dogrulanmadan deger yayinlanmaz: objFlagsOff icinde
//     RF_ClassDefaultObject (kCDOFlag) biti SET ve CDO->Class == sahibi
//     UClass olmali; aksi halde sinif "cdo_eslesmedi" ile atlanir.
//   * class.cdo offseti bu kosmada bilinmiyorsa (0) sinif sessizce sayilir
//     ("cdo_offset_bilinmiyor"); kosulama ASLA hata ile sonlanmaz.
//   * Karmasik tipler (Struct/Array/Map/Set/Delegate/Interface/Text/Str)
//     toplanmaz, yalnizca sayilir; Bool/Int*/Uint*/Float/Double/FName/
//     Enum/Byte/Object degerleri yayinlanir.
//   * Tum okumalar IMemoryReader uzerinden sinir kontroluyle yapilir; sinif
//     basina 512 uyelik, CDO bellek penceresi 0x10000 bayt sert sinirdir.
//   * Uygun CDO'su hicbir sinif yoksa Collect bos sonuc dondurur ve
//     WriteFiles hic dosya olusturmaz (sifir maliyetli basarisizlik modu).
// ============================================================================

#pragma once
#include "../framework.h"
#include "ue/UEObject.h"

namespace dumper {

// tek bir CDO uyeligi (property) icin duz veri kaydi
struct CdoMember {
    std::string name;       // property adi
    std::string type;       // property tipi ("IntProperty", "FloatProperty", ...)
    std::string value;      // bicimli deger ("42", "3.75", "true", "Class'Yol'")
    std::string raw;        // okunan baytlar hex ("2A 00 00 00")
    std::string note;       // opsiyonel: enum uyesi, uyari notu ("NaN/Inf", ...)
};

// okunamayan / limit disi kalan uyelik kaydi
struct CdoSkippedMember {
    std::string name;
    std::string reason;     // "okuma basarisiz", "offset 0x10000 sinir asildi", ...
};

// bir sinifin CDO cikarim sonucu
struct CdoClassData {
    std::string name;       // UClass adi (engine adi)
    u64 clsAddr = 0;        // UClass VA
    u64 cdoAddr = 0;        // CDO VA (dogrulanmis)
    std::vector<CdoMember> members;             // <= 512 (kMaxMembersPerClass)
    std::vector<CdoSkippedMember> skippedMems;  // tek tek raporlanan atlamalar
    size_t skippedComplex = 0;                  // karmasik tip nedeniyle sayilan uyelik
    size_t warnings = 0;                        // nanoplanlanabilirlik uyari sayisi
    bool truncated = false;                     // 512 uyelik siniri kesildi
};

// degeri cikarilamayan sinif kaydi
struct CdoSkip {
    std::string name;
    std::string reason;     // "cdo_yok", "cdo_eslesmedi", "cdo_offset_bilinmiyor"
};

// toplu sonuc (dosya yazma ve SDK yorumlari bu yapiyi tuketir)
struct CdoResult {
    std::vector<CdoClassData> classes;
    std::vector<CdoSkip> skipped;

    bool Empty() const { return classes.empty(); }
    size_t MemberCount() const;     // tum siniflardaki yayinlanan uyelik toplami
};

class CdoScraper {
public:
    // GObjects uzerinden tum UClass CDO'larini toplar (dosya yazmaz).
    // ObjectArray hazir degilse / okunabilir sinif yoksa bos sonuc doner.
    static CdoResult Collect(UEContext& ctx);

    // Sonucu <game>_defaults.txt + <game>_defaults.json olarak outDir'e yazar.
    // classes bos ise HICBIR dosya olusturmaz ve false doner.
    static bool WriteFiles(const CdoResult& res, const std::string& game,
                           const fs::path& outDir);

    // yan dosya adlari ("<game>_defaults.txt" / "<game>_defaults.json");
    // manifest kaydi icin main.cpp kullanir
    static std::string TxtName(const std::string& game);
    static std::string JsonName(const std::string& game);

    // ada gore sinif bul (SDK header yorumlari icin; ilk eslesen doner)
    static const CdoClassData* FindClass(const CdoResult& res, const std::string& className);
};

} // namespace dumper
