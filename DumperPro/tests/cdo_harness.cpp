// ============================================================================
// DumperPro - tests/cdo_harness.cpp
//
// CDO deger cikarimi dogrulama kosucusu (task 6 / roadmap 2.2). CMake
// HEDEFINE DEGILDIR; yalnizca manuel derlenir ve calistirilir:
//
//   python3 tests/cdo_fixture.py            (sentetik PE'yi uretir)
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/cdo_harness tests/cdo_harness.cpp src/dump/CdoScraper.cpp
//       src/dump/SDKGenerator.cpp src/dump/BpScanner.cpp src/ue/Offsets.cpp src/ue/UEVersion.cpp
//       src/ue/UEObject.cpp src/ue/NameArray.cpp src/ue/ObjectArray.cpp
//       src/core/MemoryReader.cpp src/core/FileReader.cpp src/core/PEFile.cpp
//       src/core/DataType.cpp src/utils/Logger.cpp src/utils/Progress.cpp
//
//   ./build/cdo_harness tests/cdo_test.dll tests/cdo_test.layout /tmp/cdoharness
//   python3 -m json.tool /tmp/cdoharness/TestGame_defaults.json  (JSON dogrulama)
//
// Akis (gercek pipeline bilesenleri): FileReader -> ModuleImage ->
// NameArray TryInit (sentetik FNamePool) -> ObjectArray TryInit (sentetik
// GObjects chunked array) -> CdoScraper::Collect -> CdoScraper::WriteFiles ->
// SDKGenerator (cdoDefaults ile). Beklenen degerler cdo_fixture.py'nin
// yazdigi layout dosyasindan okunur; tum dogrulamalar gecerse cikis kodu 0.
//   0 = PASS, 1 = dogrulama hatasi, 2 = kullanim hatasi
// ============================================================================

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

struct Layout {
    u64 imageBase = 0;
    u64 gnamesVa = 0;
    u64 gobjectsVa = 0;
    u64 testClassVa = 0;
    u64 testCdoVa = 0;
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
        if (key == "image_base")        l.imageBase = val;
        else if (key == "gnames_va")    l.gnamesVa = val;
        else if (key == "gobjects_va")  l.gobjectsVa = val;
        else if (key == "test_class_va") l.testClassVa = val;
        else if (key == "test_cdo_va")  l.testCdoVa = val;
        else if (key == "names_count")  l.namesCount = (int)val;
        else if (key == "num_objects")  l.numObjects = (int)val;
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

const CdoMember* FindMember(const CdoResult& res, const char* cls, const char* mem) {
    const CdoClassData* cd = CdoScraper::FindClass(res, cls);
    if (!cd) return nullptr;
    for (const CdoMember& m : cd->members) {
        if (m.name == mem) return &m;
    }
    return nullptr;
}

std::string FindSkipReason(const CdoResult& res, const char* cls) {
    for (const CdoSkip& s : res.skipped) {
        if (s.name == cls) return s.reason;
    }
    return "<yok>";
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
        std::fprintf(stderr, "kullanim: cdo_harness <pe_dosyasi> <layout_dosyasi> <cikti_dizini>\n");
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
    off.SetDefaultsFor(ver);
    // games.ini profili tarzi ek ofsetler (fikstur layout'uyla eslesir)
    off.GNamesVA         = lay.gnamesVa;
    off.GObjectsVA       = lay.gobjectsVa;
    off.clsCDOOff        = 0x50;   // UClass::ClassDefaultObject
    off.enumPropEnumOff  = 0x50;   // FEnumProperty::Enum / FByteProperty::Enum
    off.objPropClassOff  = 0x50;   // FObjectPropertyBase::PropertyClass
    off.boolByteMaskOff  = 0x70;
    off.boolFieldMaskOff = 0x74;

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

    // ---- 1) CdoScraper::Collect (gercek CDO cikarimi) ----
    CdoResult res = CdoScraper::Collect(ctx);

    CheckTrue("Collect: tek sinif toplandi",
              res.classes.size() == 1 && !res.classes.empty() &&
              res.classes[0].name == "TestClass",
              "classes=" + std::to_string(res.classes.size()));

    // -- 1a) bit-ayrintili skaler degerler --
    {
        const CdoMember* m = FindMember(res, "TestClass", "Health");
        CheckTrue("Health bulundu", m != nullptr);
        if (m) CheckStr("Health degeri", m->value, "42");
        if (m) CheckStr("Health tipi", m->type, "IntProperty");
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "Speed");
        CheckTrue("Speed bulundu", m != nullptr);
        if (m) CheckStr("Speed degeri", m->value, "3.75");
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "bEnabled");
        CheckTrue("bEnabled bulundu (boolFieldMask bit cikarma)", m != nullptr);
        if (m) CheckStr("bEnabled degeri", m->value, "true");
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "Nickname");
        CheckTrue("Nickname bulundu (FName cozumu)", m != nullptr);
        if (m) CheckStr("Nickname degeri", m->value, "SelamNesi");
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "MyEnumVar");
        CheckTrue("MyEnumVar bulundu (enum tablosu)", m != nullptr);
        if (m) {
            CheckStr("MyEnumVar degeri", m->value, "2");
            CheckContains("MyEnumVar enum uyesi", m->note, "EMyTest::Blue");
        }
    }

    // -- 1b) nanoplanlanabilirlik uyarilari (deger yine de raporlanir) --
    {
        const CdoMember* m = FindMember(res, "TestClass", "Junk");
        CheckTrue("Junk bulundu (NaN float)", m != nullptr);
        if (m) {
            CheckStr("Junk degeri (NaN raporlanir)", m->value, "NaN");
            CheckContains("Junk NaN uyari notu", m->note, "uyari: NaN");
        }
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "Corrupt");
        CheckTrue("Corrupt bulundu (0xCCCCCCCC)", m != nullptr);
        if (m) {
            CheckStr("Corrupt degeri", m->value, "-858993460");
            CheckContains("Corrupt sointu desen uyari", m->note, "uyari: sointu desen");
        }
    }
    {
        const CdoMember* m = FindMember(res, "TestClass", "LateFloat");
        CheckTrue("LateFloat bulundu (propsSize disi ama okunur)", m != nullptr);
        if (m) CheckContains("LateFloat propsSize uyari", m->note, "uyari: offset propsSize");
    }

    // -- 1c) nesne referansi (ObjectProperty) --
    {
        const CdoMember* m = FindMember(res, "TestClass", "Target");
        CheckTrue("Target bulundu (ObjectProperty)", m != nullptr);
        if (m) CheckStr("Target degeri (Class'Yol')", m->value,
                        "TestClass'TestPaketi/HedefNesne'");
    }

    // -- 1d) atlanan uyelikler --
    {
        const CdoClassData* cd = CdoScraper::FindClass(res, "TestClass");
        CheckTrue("TestClass verisi var", cd != nullptr);
        if (cd) {
            CheckTrue("Vec+Data karmasik tip sayildi (2)", cd->skippedComplex == 2,
                      "skippedComplex=" + std::to_string(cd->skippedComplex));
            bool outOfRangeSkipped = false;
            for (const CdoSkippedMember& s : cd->skippedMems) {
                if (s.name == "OutOfRange" && s.reason == "okuma basarisiz")
                    outOfRangeSkipped = true;
            }
            CheckTrue("OutOfRange 'okuma basarisiz' ile atlandi", outOfRangeSkipped);
            CheckTrue("uyelik cap'i tetiklenmedi", !cd->truncated);
        }
    }

    // ---- 2) atlanan siniflar (cdo_eslesmedi / cdo_yok) ----
    CheckStr("BadClass atlama sebebi", FindSkipReason(res, "BadClass"), "cdo_eslesmedi");
    CheckStr("BadFlagsClass atlama sebebi", FindSkipReason(res, "BadFlagsClass"), "cdo_eslesmedi");
    CheckStr("NoCdoClass atlama sebebi", FindSkipReason(res, "NoCdoClass"), "cdo_yok");

    // ---- 3) WriteFiles -> <game>_defaults.txt + .json ----
    const fs::path txtFile = outDir / CdoScraper::TxtName("TestGame");
    const fs::path jsonFile = outDir / CdoScraper::JsonName("TestGame");
    {
        const bool ok = CdoScraper::WriteFiles(res, "TestGame", outDir);
        CheckTrue("WriteFiles true dondu", ok);
        CheckTrue("defaults.txt olustu", fs::exists(txtFile));
        CheckTrue("defaults.json olustu", fs::exists(jsonFile));
    }
    {
        const std::string txt = ReadFileOrEmpty(txtFile);
        CheckContains("txt: sinif basligi", txt, "TestClass (CDO @");
        CheckContains("txt: Health satiri", txt, "Health = 42 (IntProperty)");
        CheckContains("txt: Speed satiri", txt, "Speed = 3.75 (FloatProperty)");
        CheckContains("txt: bEnabled satiri", txt, "bEnabled = true (BoolProperty)");
        CheckContains("txt: enum uyesi", txt, "[EMyTest::Blue]");
        CheckContains("txt: NaN uyari", txt, "uyari: NaN");
        CheckContains("txt: sointu uyari", txt, "uyari: sointu desen");
        CheckContains("txt: BadClass footer", txt, "BadClass: cdo_eslesmedi");
        CheckContains("txt: atlanan uyelik", txt, "atlandi: OutOfRange - okuma basarisiz");
    }
    {
        const std::string js = ReadFileOrEmpty(jsonFile);
        CheckContains("json: format", js, "\"format\": \"dumperpro-cdo-defaults\"");
        CheckContains("json: Health kaydi", js, "\"value\": \"42\"");
        CheckContains("json: raw alan", js, "\"raw\": \"2A 00 00 00\"");
        CheckContains("json: skipped kaydi", js, "\"reason\": \"cdo_eslesmedi\"");
    }

    // ---- 4) sifir maliyetli mod: clsCDOOff = 0 -> dosya yok ----
    {
        ctx.off.clsCDOOff = 0;      // keif edilmemis kosma simulasyonu
        CdoResult res2 = CdoScraper::Collect(ctx);
        CheckTrue("offsetsiz kosma: bos sonuc", res2.Empty());
        CheckTrue("offsetsiz kosma: tum siniflar sayildi",
                  res2.skipped.size() >= 6 &&
                  FindSkipReason(res2, "TestClass") == "cdo_offset_bilinmiyor",
                  "skipped=" + std::to_string(res2.skipped.size()));
        const bool wrote = CdoScraper::WriteFiles(res2, "TestGame2", outDir);
        CheckTrue("offsetsiz kosma: dosya yazilmadi", !wrote &&
                  !fs::exists(outDir / CdoScraper::TxtName("TestGame2")) &&
                  !fs::exists(outDir / CdoScraper::JsonName("TestGame2")));
        ctx.off.clsCDOOff = 0x50;   // geri yukle
    }

    // ---- 5) SDK header entegrasyonu: "// default:" yorumlari ----
    {
        SDKOptions so;
        so.outDir = outDir / "SDK";
        so.cdoDefaults = &res;
        SDKGenerator gen(ctx, so);
        const bool ok = gen.Generate();
        CheckTrue("SDKGenerator Generate", ok);

        // tum *_classes.h dosyalarinda "default: Health = 42" satirini ara
        bool found = false;
        std::string hitFile;
        for (const fs::path& p : fs::directory_iterator(outDir / "SDK", ec)) {
            if (!strEndsWith(p.string(), "_classes.h")) continue;
            const std::string body = ReadFileOrEmpty(p);
            if (body.find("// default: Health = 42") != std::string::npos) {
                found = true;
                hitFile = fs::path(p).filename().string();
                break;
            }
        }
        CheckTrue("SDK header 'default: Health = 42' yorumu", found,
                  hitFile.empty() ? "hicbir *_classes.h icinde yok" : hitFile);
    }

    std::printf("SONUC: %s (%d hata)\n", gFailures ? "FAIL" : "PASS", gFailures);
    return gFailures ? 1 : 0;
}
