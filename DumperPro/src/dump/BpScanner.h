// ============================================================================
// DumperPro - Blueprint yuzey taramasi (BpScanner)
//
// REFERENCES 12.5: "Even a shallow pass (flag + name level) would materially
// help modding tooling." Bu modul TAM OLARAK o shallow pass'i uygular:
// flag + isim duzeyi tespit ve raporlama. Bytecode (FKismetBytecode) ve
// node graf ayristirma BILINCI OLARAK kapsam disidir (sonraki adim).
//
// Tespit mantigi:
//   * BP uretilmis sinif: UClass ClassFlags icinde CLASS_CompiledFromBlueprint
//     biti. Ofset tablosunda class-flags alani YOK (UEOffsets'e yeni alan
//     eklenmedi); bunun yerine sinif nesnesinin ilk 0x100 bayti 4 bayt
//     hizali u32 okumalarla "bicim taramasi" (shape scan) ile taranir -
//     projenin var olan probe/bicim dogrulama felsefesiyle uyumlu.
//     UObject basligi (0x00-0x2F: ObjectFlags/InternalIndex/Class/Name/Outer)
//     tarama disidir: InternalIndex dev oyunlarda 4M'i asabilir ve
//     yanlis pozitif uretebilir; ClassFlags zaten UStruct seviyesi bir alandir.
//     Birden fazla aday bulunursa >= 0x70 olan tercih edilir (UE4.25+/UE5
//     x64 ta ClassFlags bu bolgede: ClassConfigName sonrasi ~0x78).
//   * "_C" ad son eki SADECE ikincil kanittir, raporda gosterilir; tespit
//     karari asla isimden türetilmez (yalnizca flag'e dayanir).
//   * BP fonksiyon: UFunction FunctionFlags icinde en az bir BP biti
//     (BlueprintCallable / BlueprintEvent / BlueprintPure). Flag'ler
//     UEOffsets::fnFlagsOff (0x3C) uzerinden okunur (UEObject::GetFunctions).
//
// Flag degerleri - dogrulanmis kaynaklar (fetch dogrulamasi 2025-12):
//   * Dumper-7 (aktif halefi Fischsalat/Dumper-7; orijinal Perfare/Dumper-7
//     deposu su an cevrimdisi -> raw.githubusercontent 404), Dosya:
//     Dumper/Engine/Public/Unreal/Enums.h
//       https://github.com/Fischsalat/Dumper-7
//       EClassFlags::CompiledFromBlueprint       = 0x00040000
//       EFunctionFlags::BlueprintCallable        = 0x04000000
//       EFunctionFlags::BlueprintEvent           = 0x08000000
//       EFunctionFlags::BlueprintPure            = 0x10000000
//     (EFunctionFlags degerleri Dumper-7 OffsetFinder tarafindan canli
//      oyun belleginde es-deger aramasiyla dogrulanir; yol:
//      OffsetFinder::FindFunctionFlagsOffset - "ToggleSpeaking"/"SwitchLevel"
//      Exec|Native|Public sablonu. EClassFlags canli okunmaz, uretilen SDK
//      basliklarina aynen yazilir.)
//   * Capraz kontrol: RE-UE4SS (UE4SS-RE/RE-UE4SS) UE4SS/src/JMapGenerator/
//     JMapGenerator.cpp s_class_flag_defs / s_function_flag_defs tablolari
//     ayni degerleri verir (CLASS_CompiledFromBlueprint 0x00040000,
//     FUNC_BlueprintCallable 0x04000000 ...). FUNC_Exec = 0x00000200 degeri
//     bu repodaki docs/REFERENCES.md 9. bolumle de tutarlidir.
//   * NOT: gorev metninde 0x00400000 varsayilmisti (eski Perfare donemi
//     tahmini). Dogrulama farkli deger buldugundan DOGRULANMIS deger
//     kullanilir; tek adlandirilmis sabittir, gerektiginde tek satirda
//     duzeltilebilir. FUNC_Native icin UEOffsets::kFuncNative (0x400)
//     aynen kullanilir (iki kaynak da ayni biti verir).
//
// Cikti: <game>_blueprints.txt (yalnizca txt; json yok - CdoScraper'daki
// json uretimi BP icin gerekli gorulmedi). BP uretilmis sinif yoksa HICBIR
// dosya yazilmaz (sifir maliyetli mod) ve main.cpp Log::Info verir.
//
// SDK entegrasyonu (eklemeli, kucuk): SDKOptions::bpInfo dolu ise
//   - BP uretilmis sinif baslik yorumuna "// Blueprint uretimi (BP fonksiyon: N)"
//   - o sinifin BP flag'li fonksiyonlarinin bildirim satirina "// BP: <flagler>"
// yazilir (mevcut SDKGenerator yorum stiliyle).
// ============================================================================

#pragma once
#include "../framework.h"
#include "ue/UEObject.h"

namespace dumper {

// tek bir BP uretimi fonksiyon kaydi (yalnizca flag + isim; bytecode YOK)
struct BpFuncInfo {
    std::string name;
    u32 flags = 0;          // EFunctionFlags (ham, fnFlagsOff okumasi)
    bool callable = false;  // FUNC_BlueprintCallable
    bool pure     = false;  // FUNC_BlueprintPure
    bool event    = false;  // FUNC_BlueprintEvent
    bool native   = false;  // FUNC_Native
};

// bir BP uretilmis sinifin yuzey taramasi sonucu
struct BpClassData {
    std::string name;       // UClass adi (orn. "BP_Widget_C")
    std::string package;    // en ust Outer adi (paket); bos ise "?"
    u64 clsAddr = 0;        // UClass VA
    u32 classFlags = 0;     // bicim taramasinda bulunan aday deger
    u32 classFlagsOff = 0;  // adayin ofseti (0x30..0x100 araligi, 4 hizali)
    bool nameSuffixC = false;   // ikincil kanit: ad "_C" ile bitiyor
    std::vector<BpFuncInfo> bpFuncs;  // BP flag'li fonksiyonlar (<= kMaxFuncsPerClass)
    size_t otherFuncs = 0;            // BP flag'siz fonksiyon sayisi (yalnizca sayim)
};

// toplu sonuc (dosya yazma ve SDK yorumlari bu yapiyi tuketir)
struct BpResult {
    std::vector<BpClassData> classes;
    size_t classesScanned = 0;   // taranan toplam UClass sayisi (ozet icin)

    bool Empty() const { return classes.empty(); }
    size_t BpFunctionCount() const;   // tum siniflardaki BP fonksiyon toplami
};

class BpScanner {
public:
    // ---- dogrulanmis flag bitleri (kaynak: dosya basindaki not) ----
    static constexpr u32 kClassCompiledFromBlueprint = 0x00040000; // EClassFlags
    static constexpr u32 kFuncBlueprintCallable      = 0x04000000; // EFunctionFlags
    static constexpr u32 kFuncBlueprintEvent         = 0x08000000;
    static constexpr u32 kFuncBlueprintPure          = 0x10000000;
    // FUNC_Native (0x400) icin UEOffsets::kFuncNative kullanilir

    // GObjects uzerinden tum UClass'leri tarar (dosya yazmaz).
    // ObjectArray hazir degilse / okunabilir sinif yoksa bos sonuc doner.
    static BpResult Collect(UEContext& ctx);

    // Sonucu <game>_blueprints.txt olarak outDir'e yazar.
    // classes bos ise HICBIR dosya olusturmaz ve false doner.
    static bool WriteFiles(const BpResult& res, const std::string& game,
                           const fs::path& outDir);

    // yan dosya adi ("<game>_blueprints.txt"); main.cpp manifest kaydi icin
    static std::string TxtName(const std::string& game);

    // ada gore sinif bul (SDK header yorumlari icin; ilk eslesen doner)
    static const BpClassData* FindClass(const BpResult& res, const std::string& className);

    // flag -> "Callable|Pure|Event|Native" bicimli kisa ad (txt + SDK yorumu ortak)
    static std::string FuncFlagNames(u32 flags);

    // fonksiyon flag'leri BP tarafindan mi isaretli (Callable/Pure/Event herhangi biri)
    static bool IsBpFunction(u32 flags);
};

} // namespace dumper
