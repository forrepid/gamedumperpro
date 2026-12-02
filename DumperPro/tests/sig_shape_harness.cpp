// ============================================================================
// DumperPro - tests/sig_shape_harness.cpp
//
// Shape-validator dogrulama kosucusu (task 5 / roadmap 2.2). CMake HEDEFINE
// DEGILDIR; yalnizca manuel derlenir ve calistirilir:
//
//   python3 tests/sig_shape_fixture.py          (sentetik PE'leri uretir)
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/sig_shape_harness tests/sig_shape_harness.cpp
//       src/sig/SigFinder.cpp src/ue/Offsets.cpp src/ue/UEVersion.cpp
//       src/ue/NameArray.cpp src/ue/ObjectArray.cpp src/core/MemoryReader.cpp
//       src/core/FileReader.cpp src/core/PEFile.cpp src/core/Pattern.cpp
//       src/config/Config.cpp src/utils/Logger.cpp src/utils/Progress.cpp
//
//   ./build/sig_shape_harness tests/sig_shape_test.dll tests/sig_shape_test.layout
//   ./build/sig_shape_harness tests/sig_shape_ambiguous.dll tests/sig_shape_ambiguous.layout
//
// Akis: FileMemoryReader (FileReader) -> ModuleImage -> FindGNames (heuristic
// keif; sentetik FNamePool'u bulur ve off.GNamesVA'ya kablolar) -> NameArray
// TryInit -> FindGWorld / FindGEngine / FindGInstance. Beklenen VA'lar
// layout dosyasindan okunur; tum dogrulamalar gecerse cikis kodu 0.
//   0 = PASS, 1 = dogrulama hatasi, 2 = kullanim hatasi
// ============================================================================

#include "../src/sig/SigFinder.h"
#include "../src/core/MemoryReader.h"
#include "../src/ue/NameArray.h"
#include "../src/ue/Offsets.h"
#include "../src/ue/UEVersion.h"
#include "../src/config/Config.h"
#include "../src/utils/Logger.h"

#include <cstdio>
#include <cstdlib>

using namespace dumper;

namespace {

struct Layout {
    u64 imageBase = 0;
    u64 gnamesVa = 0;
    u64 gworldVa = 0;
    u64 gengineVa = 0;
    u64 ginstanceVa = 0;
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
        if (key == "image_base")     l.imageBase = val;
        else if (key == "gnames_va")    l.gnamesVa = val;
        else if (key == "gworld_va")    l.gworldVa = val;
        else if (key == "gengine_va")   l.gengineVa = val;
        else if (key == "ginstance_va") l.ginstanceVa = val;
    }
    return l.gnamesVa != 0;
}

int gFailures = 0;

void Check(const char* what, u64 got, u64 want, const char* via) {
    const bool ok = (got == want);
    std::printf("[%s] %-10s got=0x%llX want=0x%llX via='%s'\n",
                ok ? "PASS" : "FAIL", what,
                (unsigned long long)got, (unsigned long long)want,
                via ? via : "");
    if (!ok) gFailures++;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "kullanim: sig_shape_harness <pe_dosyasi> <layout_dosyasi>\n");
        return 2;
    }
    Log::SetVerbose(true);   // Debug satirlari da gorunsun (kalite kontrol icin)

    const fs::path peFile = argv[1];
    Layout lay;
    if (!LoadLayout(argv[2], lay)) {
        std::fprintf(stderr, "layout okunamadi: %s\n", argv[2]);
        return 2;
    }

    // ---- dosya modlu okuyucu + modul imaji (gercek pipeline bilesenleri) ----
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

    UEVersion ver{4, 21};          // pool modu secimi 4.21 yoluyla da dogrulanir
    UEOffsets off;
    off.SetDefaultsFor(ver);
    Config cfg;                    // ini yok: hicbir config adresi/pattern devrede degil
    NameArray names;
    SigFinder sf(*reader, mod, off, ver, &names, cfg);

    // ---- 1) GNames kefi (heuristic struct scan) ----
    {
        std::string via;
        const u64 gn = sf.FindGNames(&via);
        Check("GNames", gn, lay.gnamesVa, via.c_str());
    }

    // ---- 2) NameArray parse (sentetik FNamePool) ----
    {
        std::string err;
        if (names.TryInit(*reader, off, ver, &err)) {
            std::printf("[PASS] NameArray   names=%d mode='%s'\n",
                        names.Num(), names.ModeInfo().c_str());
        } else {
            std::printf("[FAIL] NameArray   err='%s'\n", err.c_str());
            gFailures++;
        }
    }

    // ---- 3) shape finders ----
    {
        std::string viaW, viaE, viaI;
        const u64 gw = sf.FindGWorld(&viaW);
        const u64 ge = sf.FindGEngine(&viaE);
        const u64 gi = sf.FindGInstance(&viaI);
        Check("GWorld", gw, lay.gworldVa, viaW.c_str());
        Check("GEngine", ge, lay.gengineVa, viaE.c_str());
        Check("GInstance", gi, lay.ginstanceVa, viaI.c_str());
    }

    // ---- 4) SigHit ozeti (signatures.txt primary() ciktisi ayni kaynaktan) ----
    {
        const SigHit* hits[3] = {&sf.GWorldHit, &sf.GEngineHit, &sf.GInstanceHit};
        const char* names3[3] = {"GWorld", "GEngine", "GInstance"};
        for (int i = 0; i < 3; i++) {
            std::printf("[INFO] %-9s hitOffset=RVA 0x%X extended='%s'\n",
                        names3[i], (unsigned)hits[i]->hitOffset, hits[i]->extended.c_str());
        }
    }

    std::printf("SONUC: %s (%d hata)\n", gFailures ? "FAIL" : "PASS", gFailures);
    return gFailures ? 1 : 0;
}
