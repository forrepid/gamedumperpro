// ============================================================================
// DumperPro - tests/bp_harness.cpp
//
// Blueprint yuzey taramasi (BpScanner) dogrulama kosucusu (task 7 / roadmap
// 2.2 - REFERENCES 12.5 shallow pass). CMake HEDEFINE DEGILDIR; yalnizca
// manuel derlenir ve calistirilir (cdo_harness.cpp ile ayni stil):
//
//   python3 tests/bp_fixture.py            (sentetik PE'yi uretir)
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/bp_harness tests/bp_harness.cpp src/dump/BpScanner.cpp
//       src/dump/CdoScraper.cpp src/dump/SDKGenerator.cpp
//       src/ue/Offsets.cpp src/ue/UEVersion.cpp src/ue/UEObject.cpp
//       src/ue/NameArray.cpp src/ue/ObjectArray.cpp
//       src/core/MemoryReader.cpp src/core/FileReader.cpp src/core/PEFile.cpp
//       src/core/DataType.cpp src/utils/Logger.cpp src/utils/Progress.cpp
//
//   ./build/bp_harness tests/bp_test.dll tests/bp_test.layout /tmp/bpharness
//
// Akis (gercek pipeline bilesenleri): FileReader -> ModuleImage ->
// NameArray TryInit (sentetik FNamePool) -> ObjectArray TryInit (sentetik
// GObjects chunked array) -> BpScanner::Collect -> BpScanner::WriteFiles ->
// SDKGenerator (bpInfo ile). Fikstur tests/bp_fixture.py 4 senaryo kurar:
//   (a) BP_Widget_C  : ClassFlags'te CompiledFromBlueprint var, 4 fonksiyon
//                      (2 Callable, 1 Pure, 1 Callable+Native, +1 Event
//                      kapsanir) -> RAPORLANMALI
//   (b) NativeWidget : normal motor sinifi, BP biti yok           -> RAPORLANMAMALI
//   (c) FakeSuffix_C : ad "_C" ile bitiyor AMA flag yok           -> RAPORLANMAMALI
//   (d) HeaderDecoy_C: UObject basliginda (+0x0C InternalIndex) bit benziyor
//                      veri var; tarama basligi atlamali           -> RAPORLANMAMALI
// Tum dogrulamalar gecerse cikis kodu 0.
//   0 = PASS, 1 = dogrulama hatasi, 2 = kullanim hatasi
// ============================================================================

#include "../src/dump/BpScanner.h"
#include "../src/dump/CdoScraper.h"
#include "../src/dump/SDKGenerator.h"
#include "../src/core/MemoryReader.h"
#include "../src/ue/NameArray.h"
#include "../src/ue/ObjectArray.h"
#include "../src/ue/Offsets.h"
#include "../src/ue/UEVersion.h"
#include "../src/utils/Logger.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace dumper;

namespace {

bool strEndsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && 0 == s.compare(s.size() - suffix.size(), suffix.size(), suffix);
}

// yerel yardimci: BpScanner.cpp icindeki anonim HexW harnesa gorunmez
std::string HexW(u64 v, int width) {
    char b[32];
    snprintf(b, sizeof(b), "0x%0*X", width, (unsigned)v);
    return b;
}

struct Layout {
    u64 gnamesVa = 0;
    u64 gobjectsVa = 0;
    int namesCount = 0;
    int numObjects = 0;
};

bool LoadLayout(const char* path, Layout& l) {
    std::ifstream in(path);
    if (!in.good()) return false;
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = line.substr(0, eq);
        const u64 val = std::strtoull(line.c_str() + eq + 1, nullptr, 16);
        if (key == "gnames_va")    l.gnamesVa = val;
        else if (key == "gobjects_va") l.gobjectsVa = val;
        else if (key == "names_count") l.namesCount = (int)val;
        else if (key == "num_objects") l.numObjects = (int)val;
    }
    return l.gnamesVa != 0 && l.gobjectsVa != 0;
}

int gFailures = 0;

void CheckTrue(const char* what, bool ok, const std::string& detail = "") {
    std::printf("[%s] %s%s%s\n", ok ? "PASS" : "FAIL", what,
                ok ? "" : " | ", ok ? "" : detail.c_str());
    if (!ok) gFailures++;
}

void CheckStr(const char* what, const std::string& got, const std::string& want) {
    const bool ok = (got == want);
    std::printf("[%s] %-46s got='%s' want='%s'\n", ok ? "PASS" : "FAIL", what,
                got.c_str(), want.c_str());
    if (!ok) gFailures++;
}

void CheckContains(const char* what, const std::string& hay, const std::string& needle) {
    const bool ok = hay.find(needle) != std::string::npos;
    std::printf("[%s] %-46s '%s' %s\n", ok ? "PASS" : "FAIL", what,
                needle.c_str(), ok ? "bulundu" : "YOK");
    if (!ok) gFailures++;
}

void CheckNotContains(const char* what, const std::string& hay, const std::string& needle) {
    const bool ok = hay.find(needle) == std::string::npos;
    std::printf("[%s] %-46s '%s' %s\n", ok ? "PASS" : "FAIL", what,
                needle.c_str(), ok ? "yok (dogru)" : "BULUNDU (hata)");
    if (!ok) gFailures++;
}

size_t CountOccurrences(const std::string& hay, const std::string& needle) {
    size_t n = 0, pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) { n++; pos += needle.size(); }
    return n;
}

const BpFuncInfo* FindFunc(const BpClassData& cls, const char* fn) {
    for (const BpFuncInfo& f : cls.bpFuncs) {
        if (f.name == fn) return &f;
    }
    return nullptr;
}

std::string ReadFileOrEmpty(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in.good()) return "";
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::fprintf(stderr, "kullanim: bp_harness <pe_dosyasi> <layout_dosyasi> <cikti_dizini>\n");
        return 2;
    }
    Log::SetVerbose(true);   // Debug satirlari da gorunsun (kalite kontrol icin)

    const fs::path peFile = argv[1];
    const fs::path outDir = argv[3];
    Layout lay;
    if (!LoadLayout(argv[2], lay)) {
        std::fprintf(stderr, "layout okunamadi: %s\n", argv[2]);
        return 2;
    }
    std::error_code ec;
    fs::create_directories(outDir, ec);

    // ---- gercek pipeline bilesenleri: FileReader + ModuleImage ----
    std::unique_ptr<IMemoryReader> reader = CreateFileReader(peFile);
    if (!reader || !reader->IsOK()) {
        std::fprintf(stderr, "reader acilamadi: %s\n",
                     reader ? reader->LastError().c_str() : "yok");
        return 1;
    }
    ModuleImage mod;
    if (!mod.LoadFromFile(peFile)) {
        std::fprintf(stderr, "module image yuklenemedi: %s\n", peFile.string().c_str());
        return 1;
    }

    UEVersion ver{4, 27};          // FField modeli (UE4.25+)
    UEOffsets off;
    off.SetDefaultsFor(ver);       // fnFlagsOff = 0x3C varsayilan gelir
    // games.ini profili tarzi global adresler (fikstur layout'uyla eslesir)
    off.GNamesVA   = lay.gnamesVa;
    off.GObjectsVA = lay.gobjectsVa;

    NameArray names;
    ObjectArray objects;

    UEContext ctx;
    ctx.reader  = reader.get();
    ctx.mod     = &mod;
    ctx.ver     = ver;
    ctx.off     = off;
    ctx.objects = &objects;
    ctx.names   = &names;

    {
        std::string err;
        if (!names.TryInit(*reader, ctx.off, ver, &err)) {
            std::fprintf(stderr, "[FAIL] NameArray init: %s\n", err.c_str());
            return 1;
        }
        CheckTrue("NameArray hazir", names.Num() == lay.namesCount,
                  "names=" + std::to_string(names.Num()));
    }
    {
        std::string err;
        if (!objects.TryInit(*reader, ctx.off, ver, ctx.names, &err)) {
            std::fprintf(stderr, "[FAIL] ObjectArray init: %s\n", err.c_str());
            return 1;
        }
        CheckTrue("ObjectArray hazir", objects.Num() == lay.numObjects,
                  "num=" + std::to_string(objects.Num()));
    }

    // ---- 1) BpScanner::Collect (gercek yuzey taramasi) ----
    BpResult res = BpScanner::Collect(ctx);

    // dogrulama 0: tarama sayilari
    CheckTrue("Collect: 7 UClass tarandi", res.classesScanned == 7,
              "classesScanned=" + std::to_string(res.classesScanned));

    // dogrulama 1: BP sinif sayisi == 1, adi BP_Widget_C
    CheckTrue("Collect: tek BP sinif", res.classes.size() == 1,
              "classes=" + std::to_string(res.classes.size()));
    const BpClassData* bp = res.classes.empty() ? nullptr : &res.classes[0];
    CheckTrue("BP sinif bulundu", bp != nullptr);
    if (bp) {
        CheckStr("BP sinif adi", bp->name, "BP_Widget_C");
        CheckStr("BP sinif paketi", bp->package, "TestPaketi");
        CheckTrue("ClassFlags aday ofseti 0x78", bp->classFlagsOff == 0x78,
                  "off=" + HexW(bp->classFlagsOff, 2));
        CheckTrue("ClassFlags CompiledFromBlueprint biti",
                  (bp->classFlags & BpScanner::kClassCompiledFromBlueprint) != 0,
                  "flags=" + HexW(bp->classFlags, 8));
        CheckTrue("ikincil kanit: ad _C ile bitiyor", bp->nameSuffixC);

        // dogrulama 2: BP fonksiyon flag'leri (2 Callable, 1 Pure, 1 Callable+Native)
        CheckTrue("BP fonksiyon sayisi 4", bp->bpFuncs.size() == 4,
                  "bpFuncs=" + std::to_string(bp->bpFuncs.size()));
        CheckTrue("BP flag'siz fonksiyon yok", bp->otherFuncs == 0,
                  "otherFuncs=" + std::to_string(bp->otherFuncs));

        size_t nCallable = 0, nPure = 0, nEvent = 0, nNative = 0;
        for (const BpFuncInfo& f : bp->bpFuncs) {
            if (f.callable) nCallable++;
            if (f.pure)     nPure++;
            if (f.event)    nEvent++;
            if (f.native)   nNative++;
        }
        auto cnt = [](size_t v) { return std::to_string(v); };
        CheckTrue("2 Callable", nCallable == 2, "callable=" + cnt(nCallable));
        CheckTrue("1 Pure", nPure == 1, "pure=" + cnt(nPure));
        CheckTrue("1 Event", nEvent == 1, "event=" + cnt(nEvent));
        CheckTrue("1 Native (BP fonksiyonlar arasinda)", nNative == 1,
                  "native=" + cnt(nNative));

        const BpFuncInfo* fUygula = FindFunc(*bp, "Uygula");
        CheckTrue("Uygula bulundu", fUygula != nullptr);
        if (fUygula) CheckStr("Uygula flag adi", BpScanner::FuncFlagNames(fUygula->flags), "Callable");

        const BpFuncInfo* fPuan = FindFunc(*bp, "Puan");
        CheckTrue("Puan bulundu", fPuan != nullptr);
        if (fPuan) CheckStr("Puan flag adi", BpScanner::FuncFlagNames(fPuan->flags), "Pure");

        const BpFuncInfo* fTetikle = FindFunc(*bp, "Tetikle");
        CheckTrue("Tetikle bulundu", fTetikle != nullptr);
        if (fTetikle) CheckStr("Tetikle flag adi", BpScanner::FuncFlagNames(fTetikle->flags), "Event");

        const BpFuncInfo* fNatif = FindFunc(*bp, "NatifVurus");
        CheckTrue("NatifVurus bulundu", fNatif != nullptr);
        if (fNatif) {
            CheckStr("NatifVurus flag adi", BpScanner::FuncFlagNames(fNatif->flags),
                     "Callable|Native");
            CheckTrue("NatifVurus callable+native", fNatif->callable && fNatif->native);
        }
    }

    // dogrulama 3: negatif senaryolar raporlanmali DEGIL
    CheckTrue("NativeWidget raporlanmadi", BpScanner::FindClass(res, "NativeWidget") == nullptr);
    CheckTrue("FakeSuffix_C raporlanmadi (ad tek basina yeterli degil)",
              BpScanner::FindClass(res, "FakeSuffix_C") == nullptr);
    CheckTrue("HeaderDecoy_C raporlanmadi (baslik tarama disi)",
              BpScanner::FindClass(res, "HeaderDecoy_C") == nullptr);

    // ---- 2) WriteFiles -> <game>_blueprints.txt ----
    const fs::path txtFile = outDir / BpScanner::TxtName("TestGame");
    {
        const bool ok = BpScanner::WriteFiles(res, "TestGame", outDir);
        CheckTrue("WriteFiles true dondu", ok);
        CheckTrue("blueprints.txt olustu", fs::exists(txtFile));
    }
    {
        const std::string txt = ReadFileOrEmpty(txtFile);
        CheckContains("txt: sinif blogu", txt,
                      "BP_Widget_C (paket TestPaketi, 4 fonksiyon / 4 BP)");
        CheckContains("txt: ClassFlags satiri", txt, "ClassFlags 0x00040800 @ 0x78");
        CheckContains("txt: ad son eki notu", txt, "ad _C ile bitiyor");
        CheckContains("txt: Uygula [Callable]", txt, "Fonksiyon Uygula [Callable]");
        CheckContains("txt: Puan [Pure]", txt, "Fonksiyon Puan [Pure]");
        CheckContains("txt: Tetikle [Event]", txt, "Fonksiyon Tetikle [Event]");
        CheckContains("txt: NatifVurus [Callable|Native]", txt,
                      "Fonksiyon NatifVurus [Callable|Native]");
        CheckContains("txt: ozet satiri", txt, "1 uretilmis / 7 taranan, BP fonksiyon: 4");
        CheckContains("txt: sonraki adim notu", txt, "FKismetBytecode");
        CheckNotContains("txt: NativeWidget yok", txt, "NativeWidget");
        CheckNotContains("txt: FakeSuffix_C yok", txt, "FakeSuffix_C");
        CheckNotContains("txt: HeaderDecoy_C yok", txt, "HeaderDecoy_C");
    }

    // ---- 3) sifir maliyetli mod: bos sonuc -> dosya yok ----
    {
        BpResult empty;
        CheckTrue("bos sonuc Empty", empty.Empty());
        const fs::path emptyTxt = outDir / BpScanner::TxtName("BosOyun");
        const bool wrote = BpScanner::WriteFiles(empty, "BosOyun", outDir);
        CheckTrue("bos sonuc: dosya yazilmadi", !wrote && !fs::exists(emptyTxt));
    }

    // ---- 4) SDK header entegrasyonu: BP isaretleri ----
    {
        SDKOptions so;
        so.outDir = outDir / "SDK";
        so.bpInfo = &res;
        SDKGenerator gen(ctx, so);
        const bool ok = gen.Generate();
        CheckTrue("SDKGenerator Generate", ok);

        size_t markerCount = 0, bpCommentCount = 0;
        bool markerSeen = false;
        bool pureSeen = false, eventSeen = false, callableNativeSeen = false;
        std::string hitFile;
        for (const fs::path& p : fs::directory_iterator(outDir / "SDK", ec)) {
            if (!strEndsWith(p.string(), "_classes.h")) continue;
            const std::string body = ReadFileOrEmpty(p);
            if (body.find("// Blueprint uretimi (BP fonksiyon: 4)") != std::string::npos) {
                markerSeen = true;
                markerCount++;
                hitFile = fs::path(p).filename().string();
            }
            bpCommentCount += CountOccurrences(body, "// BP: ");
            if (body.find("// BP: Pure") != std::string::npos) pureSeen = true;
            if (body.find("// BP: Event") != std::string::npos) eventSeen = true;
            if (body.find("// BP: Callable|Native") != std::string::npos) callableNativeSeen = true;
        }
        CheckTrue("SDK header 'Blueprint uretimi' isareti (1 sinif)", markerSeen && markerCount == 1,
                  hitFile.empty() ? "hicbir *_classes.h icinde yok" : hitFile);
        CheckTrue("SDK header '// BP:' yorum sayisi 4", bpCommentCount == 4,
                  "sayi=" + std::to_string(bpCommentCount));
        CheckTrue("SDK header '// BP: Pure' satiri", pureSeen);
        CheckTrue("SDK header '// BP: Event' satiri", eventSeen);
        CheckTrue("SDK header '// BP: Callable|Native' satiri", callableNativeSeen);
    }

    std::printf("SONUC: %s (%d hata)\n", gFailures ? "FAIL" : "PASS", gFailures);
    return gFailures ? 1 : 0;
}
