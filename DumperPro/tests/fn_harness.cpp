// ============================================================================
// DumperPro - tests/fn_harness.cpp
//
// Kapali (sifreli) FName havuzu dogrulama kosucusu (roadmap 2.3 - RESEARCH.md
// bolum 3). CMake HEDEFINE DEGILDIR; yalnizca manuel derlenir:
//
//   python3 tests/fn_fixture.py --out tests/
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/fn_harness tests/fn_harness.cpp src/ue/NameArray.cpp
//       src/ue/Offsets.cpp src/ue/UEVersion.cpp src/ue/UEObject.cpp
//       src/core/MemoryReader.cpp src/core/FileReader.cpp src/core/PEFile.cpp
//       src/utils/Logger.cpp src/utils/Progress.cpp
//
//   ./build/fn_harness tests/ /tmp/fnharness
//   (fixture klasoru + cikti klasoru; tum dogrulamalar gecerse cikis kodu 0)
//
// Uc varyant (fn_fixture.py uretir):
//   plain   : sifresiz havuz -> TryInit OK, isimler birebir, enc bayraklari
//             temiz (regresyon: davranis degismedi)
//   xor32   : veri baytlari dword-hizali XOR'lu (header korunur) -> "None"
//             anchor'dan anahtar kurtarilir, havuz anahtarla tam okunur,
//             EncPoolRecovered + key dogru
//   unknown : header'lar makul, veri rastgele (kurtarilamaz sifreleme) ->
//             TryInit FALSE, EncPoolDetected TRUE, isim cikisi 0
//             (sessiz bozuk isim uretme YOK)
// ============================================================================

#include "../src/ue/NameArray.h"
#include "../src/ue/Offsets.h"
#include "../src/ue/UEVersion.h"
#include "../src/core/MemoryReader.h"
#include "../src/utils/Logger.h"

#include <cstdio>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

using namespace dumper;

namespace {

int gFails = 0;

void Check(const std::string& name, bool ok, const std::string& detail = "") {
    printf("  %-52s : %s%s%s\n", name.c_str(), ok ? "PASS" : "FAIL",
           ok ? "" : "  ", ok ? "" : detail.c_str());
    if (!ok) gFails++;
}

bool StrContains(const std::string& hay, const std::string& needle) {
    return !needle.empty() && hay.find(needle) != std::string::npos;
}

struct Layout {
    fs::path pe;
    u64 gnamesVa = 0;
    std::string expect;
    u32 key = 0;
    int count = 0;
    std::vector<std::string> names;
};

bool LoadLayout(const fs::path& p, Layout& lay) {
    std::ifstream in(p);
    if (!in.good()) return false;
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq);
        const std::string v = line.substr(eq + 1);
        if (k == "pe") lay.pe = v;
        else if (k == "gnames") lay.gnamesVa = std::stoull(v, nullptr, 16);
        else if (k == "expect") lay.expect = v;
        else if (k == "key") lay.key = (u32)std::stoull(v, nullptr, 16);
        else if (k == "count") lay.count = std::stoi(v);
        else if (k == "name") lay.names.push_back(v);
    }
    return !lay.pe.empty() && lay.gnamesVa != 0;
}

bool RunVariant(const fs::path& fixtureDir, const std::string& kind) {
    Layout lay;
    if (!LoadLayout(fixtureDir / ("fn_" + kind + ".layout"), lay)) {
        printf("[FAIL] %s: layout okunamadi\n", kind.c_str());
        gFails++;
        return false;
    }

    std::unique_ptr<IMemoryReader> reader = CreateFileReader(fixtureDir / lay.pe);
    if (!reader || !reader->IsOK()) {
        printf("[FAIL] %s: reader acilamadi\n", kind.c_str());
        gFails++;
        return false;
    }

    UEVersion ver{4, 27};
    UEOffsets off;
    off.SetDefaultsFor(ver);
    off.GNamesVA = lay.gnamesVa;

    NameArray names;
    std::string err;
    const bool ok = names.TryInit(*reader, off, ver, &err);
    const std::string mode = names.ModeInfo();

    printf("[%s]\n", kind.c_str());
    if (kind == "plain") {
        Check("TryInit OK", ok, err);
        Check("isim sayisi", names.Num() == lay.count,
              std::to_string(names.Num()) + " != " + std::to_string(lay.count));
        Check("ilk isim None", !names.All().empty() && names.All()[0] == "None",
              names.All().empty() ? "(bos)" : names.All()[0]);
        bool allEq = names.Num() == (int)lay.names.size();
        for (size_t i = 0; allEq && i < lay.names.size(); i++)
            allEq = names.All()[i] == lay.names[i];
        Check("isimler birebir", allEq);
        Check("enc bayraklari temiz", !names.EncPoolDetected() && !names.EncPoolRecovered());
        Check("ModeInfo normal (xor etiketi yok)", !StrContains(mode, "xor32"));
    } else if (kind == "xor32") {
        Check("TryInit OK (kurtarilmis havuz)", ok, err);
        Check("EncPoolRecovered", names.EncPoolRecovered());
        Check("kurtarilan anahtar dogru",
              names.EncPoolKey() == lay.key,
              "got=0x" + std::to_string(names.EncPoolKey()));
        Check("ModeInfo xor32 etiketi", StrContains(mode, "xor32-recovered"), mode);
        Check("isim sayisi", names.Num() == lay.count, std::to_string(names.Num()));
        bool allEq = names.Num() == (int)lay.names.size();
        for (size_t i = 0; allEq && i < lay.names.size(); i++)
            allEq = names.All()[i] == lay.names[i];
        Check("cozulmus isimler birebir", allEq);
        Check("ilk cozulmus isim None", !names.All().empty() && names.All()[0] == "None",
              names.All().empty() ? "(bos)" : names.All()[0]);
    } else { // unknown
        Check("TryInit FALSE (kurtarilamaz)", !ok, err.empty() ? "(hata yok)" : err);
        Check("EncPoolDetected", names.EncPoolDetected());
        Check("EncPoolRecovered false", !names.EncPoolRecovered());
        Check("isim cikisi 0 (sessiz bozuk isim YOK)", names.Num() == 0,
              "num=" + std::to_string(names.Num()));
        Check("ModeInfo SIFRELI etiketi", StrContains(mode, "SIFRELI"), mode);
        Check("hata mesaji 'sifreli havuz' iceriyor", StrContains(err, "sifreli havuz"),
              err);
    }
    printf("\n");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "kullanim: fn_harness <fixture_klasoru> <cikti_klasoru>\n");
        return 2;
    }
    Log::SetVerbose(true);
    const fs::path fixtureDir = argv[1];
    fs::create_directories(fs::path(argv[2]));

    RunVariant(fixtureDir, "plain");
    RunVariant(fixtureDir, "xor32");
    RunVariant(fixtureDir, "unknown");

    if (gFails) {
        printf("\nSONUC: FAIL (%d hata)\n", gFails);
        return 1;
    }
    printf("SONUC: PASS (0 hata)\n");
    return 0;
}
