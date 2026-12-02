// DumperPro - auto sig-finder with hit validation + heuristic struct scan fallback
#pragma once
#include "../framework.h"
#include "ue/Offsets.h"

namespace dumper {

class IMemoryReader;
class ModuleImage;
class NameArray;
class Config;

struct SigHit {
    u64 va = 0;
    size_t hitOffset = 0;    // RVA of pattern hit inside module image
    std::string pattern;     // primary sig used
    std::string extended;    // 16-byte context version for robustness
    std::string via;         // "config" | "sig" | "heuristic" | "shape scan (...)"
};

// ---------------------------------------------------------------------------
// ShapeSpec: patternsleuth tarzi genel "sekil dogrulayici" tarifi.
// Data-section qword'leri taranir; isaret eden her aday, maliyet sirasina
// gore dogrulayicilardan gecirilir ve oylama ile tek hedef secilir.
// Detay: docs/REFERENCES.md 12.3
// ---------------------------------------------------------------------------
struct ShapeSpec {
    const char* className = nullptr;    // zorunlu: target->Class->FName adi bu olmali
    const char* superHint = nullptr;    // ops.: class Super zinciri (stSuperOff) bu adi icermeli
    bool outerChainPlausible = false;   // obj->Outer 8 seviyeye kadar gezilir:
                                        // null veya {heap ptr + gecerli ad idx}; uzunluk <= 8
    bool persistentLevel = false;       // [obj+0x28, obj+0x180) penceresinde bir slot ->
                                        // heap ptr ve sinif adi "Level" olmali (UWorld)
    const char* slotBackrefHint = nullptr; // ops.: ayni pencerede bir slot -> sinif adi
                                        // bunu icermeli (orn. World'un OwningGameInstance
                                        // slotu -> "GameInstance"); kanit bonusu, sart degil
};

class SigFinder {
public:
    SigFinder(IMemoryReader& r, ModuleImage& img, UEOffsets& off, const UEVersion& v,
              const NameArray* names, Config& cfg);

    u64 FindGNames(std::string* via = nullptr);   // names first: object validation needs name count
    u64 FindGObjects(std::string* via = nullptr);
    u64 FindGWorld(std::string* via = nullptr);     // shape scan (World); requires names ready
    u64 FindGEngine(std::string* via = nullptr);    // shape scan (GameEngine), superHint: Engine
    u64 FindGInstance(std::string* via = nullptr);  // shape scan (GameInstance)
    // resolution internals; the public wrappers additionally wire the resolved
    // candidate VA into off_.GNamesVA / off_.GObjectsVA so TryInit() can parse
    u64 FindGNamesImpl(std::string* via);
    u64 FindGObjectsImpl(std::string* via);

    SigHit GObjectsHit;
    SigHit GNamesHit;
    SigHit GWorldHit;
    SigHit GEngineHit;
    SigHit GInstanceHit;

    // Genel sekil-tarama motoru (patternsleuth tarzi). Public: tests/sig_shape_harness
    // ve gelecekteki ozel taramalar ayni ShapeSpec tarifini kullanabilir.
    // Donus: hedef nesne VA'si (isaret edilen obje; basarisizlikta 0).
    u64 HeuristicScan_Shape(const ShapeSpec& spec, SigHit& hit, std::string* via);

private:
    IMemoryReader& r_;
    ModuleImage& img_;
    UEOffsets& off_;
    const UEVersion& ver_;
    const NameArray* names_;
    Config& cfg_;

    struct SigCand {
        const char* pat;
        int dispPos;    // byte offset of disp32 inside the pattern
        int instLen;    // total instruction length (bytes from pattern start)
        const char* note;
    };
    static const std::vector<SigCand>& GObjectsSigs();
    static const std::vector<SigCand>& GNamesSigs();

    u64 TryPatternList(const std::vector<SigCand>& list,
                       bool (*validate)(IMemoryReader&, UEOffsets&, const UEVersion&, u64, i32, std::string*),
                       bool usesNames, const char* what, SigHit& hit, std::string* via);
    u64 TryConfigPattern(const std::string& key, bool (*validate)(IMemoryReader&, UEOffsets&, const UEVersion&, u64, i32, std::string*),
                         bool usesNames, const char* what, SigHit& hit, std::string* via);
    u64 FromConfigAddress(const std::string& key,
                          bool (*validate)(IMemoryReader&, UEOffsets&, const UEVersion&, u64, i32, std::string*),
                          const char* what, SigHit& hit, std::string* via);

    u64 HeuristicScan_GObjects(SigHit& hit, std::string* via);
    u64 HeuristicScan_GNames(SigHit& hit, std::string* via);
    u64 HeuristicScan_GWorld(SigHit& hit, std::string* via);   // World ShapeSpec'i ile motoru surer

    // shape dogrulama ici yapilari
    struct ShapeEvidence {
        bool superOk = false;
        bool outerOk = false;
        bool levelOk = false;
        bool backrefOk = false;
        u32 levelSlotOff = 0;    // nesne-goreli slot ofseti (kanit)
        u32 backrefSlotOff = 0;
    };
    bool ShapeValidateTarget(u64 target, const ShapeSpec& spec, ShapeEvidence& ev) const;
    std::string ReadNameAt(u64 addr) const;   // i32 FName indeksi -> isim ("" = gecersiz)

    SigHit MakeHit(size_t hitOffset, int dispPos, int instLen, const std::string& pat, const char* via);
};

} // namespace dumper
