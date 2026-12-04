// ============================================================================
// DumperPro - tests/rsp_harness.cpp
//
// ELF canli destek (RspReader / GDB RSP istemcisi) dogrulama kosucusu
// (roadmap 2.2 / RESEARCH.md bolum 2 yol (a)). CMake HEDEFINE DEGILDIR;
// yalnizca manuel derlenir ve calistirilir:
//
//   python3 tests/rsp_fixture.py --port 0 --layout /tmp/rsp_test.layout --harness ./build/rsp_harness
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/rsp_harness tests/rsp_harness.cpp src/core/RspReader.cpp
//       src/core/MemoryReader.cpp src/core/PEFile.cpp src/utils/Logger.cpp
//       src/utils/Progress.cpp
//
//   (rsp_fixture.py sentez RSP sunucusunu baslatir, layout'u yazar, harness'i
//    port ile calistirir; tum dogrulamalar gecerse cikis kodu 0)
//   0 = PASS, 1 = dogrulama hatasi, 2 = kullanim hatasi
//
// Kapsam: qSupported/QStartNoAckMode el sikisma, m paketi hex + RLE/escape
// cozumu, qXfer:libraries-svr4 parcali (m/l) XML akisi + escape'li modul adlari,
// qOffsets ana modul, ELF program header boyut sondasi (1 ve 2 PT_LOAD),
// IMemoryReader sozlesmesi (Read/Write/Modules/MainModuleBase/TargetName/
// IsLiveProcess/IsOK/LastError), write->readback, eslezik/hata yollari (E14).
// ============================================================================

#include "../src/core/RspReader.h"
#include "../src/core/MemoryReader.h"
#include "../src/utils/Logger.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace dumper;

namespace {

int gFailures = 0;

void CheckTrue(const char* what, bool ok, const std::string& detail = "") {
    std::printf("[%s] %s%s%s\n", ok ? "PASS" : "FAIL", what,
                ok ? "" : " | ", ok ? "" : detail.c_str());
    if (!ok) gFailures++;
}

void CheckU64(const char* what, u64 got, u64 want) {
    const bool ok = (got == want);
    std::printf("[%s] %-44s got=0x%llx want=0x%llx\n", ok ? "PASS" : "FAIL", what,
                (unsigned long long)got, (unsigned long long)want);
    if (!ok) gFailures++;
}

struct Layout {
    u64 mainBase = 0, libBase = 0;
    std::string libName;
    u64 mainSize = 0, libSize = 0;
    u64 dataVa = 0, u32Val = 0, u64Val = 0;
    std::string strVal, str16Val;
    u64 rleVa = 0, rleByte = 0;
    u64 rleLen = 0, chunkVa = 0, chunkSize = 0, scratchVa = 0, unmappedVa = 0;
    u32 f32Raw = 0;
    u64 f64Raw = 0;
};

bool LoadLayout(const char* path, Layout& l) {
    std::ifstream in(path);
    if (!in.good()) return false;
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        const u64 num = std::strtoull(val.c_str(), nullptr, 16);
        if      (key == "main_base")   l.mainBase = num;
        else if (key == "lib_base")    l.libBase = num;
        else if (key == "lib_name")    l.libName = val;
        else if (key == "main_size")   l.mainSize = num;
        else if (key == "lib_size")    l.libSize = num;
        else if (key == "data_va")     l.dataVa = num;
        else if (key == "u32_val")     l.u32Val = num;
        else if (key == "u64_val")     l.u64Val = num;
        else if (key == "str_val")     l.strVal = val;
        else if (key == "str16_val")   l.str16Val = val;
        else if (key == "rle_va")      l.rleVa = num;
        else if (key == "rle_byte")    l.rleByte = num;
        else if (key == "rle_len")     l.rleLen = num;
        else if (key == "chunk_va")    l.chunkVa = num;
        else if (key == "chunk_size")  l.chunkSize = num;
        else if (key == "scratch_va")  l.scratchVa = num;
        else if (key == "unmapped_va") l.unmappedVa = num;
        else if (key == "f32_raw")     l.f32Raw = (u32)num;
        else if (key == "f64_raw")     l.f64Raw = num;
    }
    return l.mainBase && l.libBase && l.dataVa;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "kullanim: rsp_harness <port> [layout=/tmp/rsp_test.layout]\n");
        return 2;
    }
    const std::string port = argv[1];
    const char* layoutPath = argc > 2 ? argv[2] : "/tmp/rsp_test.layout";
    Layout lay;
    if (!LoadLayout(layoutPath, lay)) {
        std::fprintf(stderr, "layout okunamadi: %s\n", layoutPath);
        return 2;
    }

    // ---- 1) fabrika + baglanti + el sikisma ----
    std::unique_ptr<IMemoryReader> r = TryCreateRspReader("127.0.0.1:" + port);
    CheckTrue("TryCreateRspReader baglanti+handshake", r != nullptr);
    if (!r) return 1;
    CheckTrue("IsOK", r->IsOK());
    CheckTrue("IsLiveProcess", r->IsLiveProcess());
    CheckTrue("TargetName", r->TargetName() == "rsp://127.0.0.1:" + port,
              r->TargetName());

    // ---- 2) moduller: qOffsets ana + qXfer XML lib (escape'li ad) ----
    {
        const std::vector<ModuleInfo> mods = r->Modules();
        CheckTrue("modul sayisi 2 (main + lib)", mods.size() == 2,
                  "size=" + std::to_string(mods.size()));
        bool haveMain = false, haveLib = false;
        for (const ModuleInfo& m : mods) {
            if (m.base == lay.mainBase) {
                haveMain = true;
                CheckU64("main modul ELF boyut sondasi", m.size, lay.mainSize);
            }
            if (m.base == lay.libBase) {
                haveLib = true;
                CheckTrue("lib modul adi (escape/RLE cozulmus)", m.name == lay.libName,
                          "got='" + m.name + "' want='" + lay.libName + "'");
                CheckU64("lib modul ELF boyut sondasi (2 PT_LOAD)", m.size, lay.libSize);
            }
        }
        CheckTrue("main modul kaydi (qOffsets)", haveMain);
        CheckTrue("lib modul kaydi (qXfer XML)", haveLib);
    }
    CheckU64("MainModuleBase (qOffsets Text)", r->MainModuleBase(), lay.mainBase);

    // ---- 3) tipli okumalar (m paketi + hex cozumu) ----
    u32 u32v = 0;
    CheckTrue("ReadU32", r->ReadU32(lay.dataVa, u32v) && u32v == lay.u32Val,
              "got=0x" + std::to_string(u32v));
    u64 u64v = 0;
    CheckTrue("ReadU64", r->ReadU64(lay.dataVa + 8, u64v) && u64v == lay.u64Val,
              "got=0x" + std::to_string(u64v));
    float f32v = 0;
    CheckTrue("ReadF32", r->ReadF32(lay.dataVa + 16, f32v),
              r->LastError());
    {
        u32 bits = 0;
        std::memcpy(&bits, &f32v, 4);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%08x", bits);
        CheckTrue("ReadF32 bit-eslesme", bits == lay.f32Raw, std::string(buf));
    }
    double f64v = 0;
    {
        u64 bits = 0;
        CheckTrue("ReadF64", r->ReadF64(lay.dataVa + 24, f64v), r->LastError());
        std::memcpy(&bits, &f64v, 8);
        CheckTrue("ReadF64 bit-eslesme", bits == lay.f64Raw);
    }
    {
        const std::string s = r->ReadCString(lay.dataVa + 32, 64);
        CheckTrue("ReadCString", s == lay.strVal, "got='" + s + "'");
    }
    {
        const std::string s = r->ReadWideString(lay.dataVa + 64, 32);
        CheckTrue("ReadWideString (UTF-16)", s == lay.str16Val, "got='" + s + "'");
    }

    // ---- 4) RLE bolgesi: 0xAA x 200 (hex yanit sikistirilmis gelir) ----
    {
        std::vector<u8> buf(200);
        const bool ok = r->Read(lay.rleVa, buf.data(), buf.size());
        CheckTrue("RLE bolgesi okuma (200 bayt)", ok, r->LastError());
        if (ok) {
            bool all = true;
            for (const u8 b : buf) if (b != (u8)lay.rleByte) { all = false; break; }
            CheckTrue("RLE cozumu: 200 x 0xAA", all);
        }
    }

    // ---- 5) parcali buyuk okuma (m paketleri zinciri) ----
    {
        const size_t n = (size_t)lay.chunkSize;
        std::vector<u8> buf(n);
        const bool ok = r->Read(lay.chunkVa, buf.data(), n);
        CheckTrue("8 KB parcali okuma", ok, r->LastError());
        if (ok) {
            bool all = true;
            for (size_t i = 0; i < n; ++i) {
                if (buf[i] != (u8)((i * 7 + 3) & 0xFF)) { all = false; break; }
            }
            CheckTrue("8 KB desen birebir", all);
        }
    }

    // ---- 6) write -> readback (M paketi) ----
    {
        const u8 pat[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                             0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
        u8 back[16] = {};
        const bool w = r->Write(lay.scratchVa, pat, sizeof(pat));
        CheckTrue("Write (M paketi) OK", w, r->LastError());
        const bool ok = w && r->Read(lay.scratchVa, back, sizeof(back)) &&
                        0 == std::memcmp(pat, back, sizeof(pat));
        CheckTrue("write->readback eslesme", ok);
        // buyuk yazma (write chunk'i): 256 x 'A5' deseni
        u8 big[256];
        for (size_t i = 0; i < sizeof(big); ++i) big[i] = (u8)(0xA0 + (i & 0xF));
        u8 bigBack[256] = {};
        const bool w2 = r->Write(lay.scratchVa + 0x20, big, sizeof(big));
        const bool ok2 = w2 && r->Read(lay.scratchVa + 0x20, bigBack, sizeof(bigBack)) &&
                         0 == std::memcmp(big, bigBack, sizeof(big));
        CheckTrue("256 bayt yazma->geri okuma", ok2, r->LastError());
    }

    // ---- 7) eslezik / hata yollari ----
    {
        u64 v = 0;
        const bool ok = r->ReadU64(lay.unmappedVa, v);
        CheckTrue("eslezik okuma BASARISIZ olmali", !ok);
        CheckTrue("LastError RSP E-hatasi tasir", r->LastError().find("RSP E-hatasi") != std::string::npos,
                  r->LastError());
        // sinir: bolge sonuna tasan okuma tumuyle hatali (kismi veri YOK)
        u8 tail[16] = {};
        const bool ok2 = r->Read(lay.chunkVa + lay.chunkSize - 8, tail, sizeof(tail));
        CheckTrue("sinir tasmasi tumuyle hatali", !ok2);
        // RSP E hatasi toparlanabilir: IsOK true kalmali
        CheckTrue("E-hatasi sonrasi IsOK true", r->IsOK());
        // MaxAddress: RSP katmani rapor etmez
        CheckTrue("MaxAddress 0 (bilinmiyor)", r->MaxAddress() == 0);
    }

    // ---- 8) tam-modul snapshot (LoadFromReader'in veri evresi birebir) ----
    // Not: ModuleImage::LoadFromReader sonrasi PEFile::Parse yalnizca PE kabul
    // eder (Windows hatti); ELF moduller static-analiz hattina (UniFormat) girer.
    // Burada okuyucu duzeyinde tam snapshot dogrulanir: boyut sondali tek okuma.
    {
        const std::vector<ModuleInfo> mods = r->Modules();
        const ModuleInfo* lib = nullptr;
        for (const ModuleInfo& m : mods) if (m.base == lay.libBase) lib = &m;
        if (lib && lib->size) {
            std::vector<u8> img(lay.libSize);
            const bool ok = r->Read(lib->base, img.data(), img.size());
            CheckTrue("tam-modul snapshot (0x2800 bayt, RSP parcali)", ok,
                      r->LastError());
            if (ok) {
                CheckTrue("snapshot ELF magic (0x7F 'E' 'L' 'F')",
                          img.size() > 4 && img[0] == 0x7F && img[1] == 'E' &&
                          img[2] == 'L' && img[3] == 'F');
                CheckU64("snapshot boyut", img.size(), lay.libSize);
            }
        } else {
            CheckTrue("snapshot hatti (lib boyutu sifir degil)", false,
                      "lib->size=0");
        }
    }

    std::printf("SONUC: %s (%d hata)\n", gFailures ? "FAIL" : "PASS", gFailures);
    return gFailures ? 1 : 0;
}
