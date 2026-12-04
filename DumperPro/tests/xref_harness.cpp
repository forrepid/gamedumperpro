// ============================================================================
// DumperPro - xref_harness.cpp
//
// String/API xref ters indeks (Xref) unit/e2e testi (0.6.7; B-5 + A-4).
//
// Fixture'lar tests/graph_fixture.py tarafindan uretilir (0.6.6 graph_test.dll
// + graph_test.so ayni fixture'larla kullanilir):
//   * PE yolu: veri bolumu dize havuzu ("C:\Games\data.pak" @ imagebase+
//     str_rva), entry + f_b dize referanslari (mov/lea rip), api ters indeks
//     (GetSystemTimeAsFileTime<-entry, CreateFileW<-f_b, ExitProcess<-f_c)
//   * ELF yolu: .rodata "/tmp/x.dat" @ 0x5000, func2 dize referansi,
//     PLT api ters indeks (exit <- func1)
//   * Sorgu: case-insensitive alt-dize (dize + api)
//   * Ciktilar: TXT/JSON/CSV sema denetimleri
//
// Derleme (manuel; cdo_harness.cpp:4-6 deseni):
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc
//       -o build/xref_harness tests/xref_harness.cpp
//       src/graph/Xref.cpp src/graph/CallGraph.cpp src/core/PEFile.cpp
//       src/file/UniFormat.cpp src/file/MachO.cpp src/file/PakLister.cpp
//       src/utils/Logger.cpp src/utils/Progress.cpp
//   ./build/xref_harness tests/graph_test.dll tests/graph_test.dll.layout
//       tests/graph_test.so tests/graph_test.so.layout /tmp/xrefharness
// Cikis kodu: 0 = PASS, 1 = hata, 2 = kullanim
// ============================================================================

#include "../src/graph/Xref.h"
#include "../src/graph/CallGraph.h"

#include <cstdio>
#include <fstream>
#include <sstream>

using namespace dumper;
using namespace dumper::xref;

static int gTotal = 0, gFail = 0;

static void CheckTrue(bool cond, const std::string& label) {
    gTotal++;
    if (cond) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s\n", label.c_str()); }
}

static void CheckStr(const std::string& got, const std::string& needle, const std::string& label) {
    gTotal++;
    if (got.find(needle) != std::string::npos) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (aranan: \"%s\" yok)\n", label.c_str(), needle.c_str()); }
}

static void CheckEq(u64 got, u64 want, const std::string& label) {
    gTotal++;
    if (got == want) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (got %llu, want %llu)\n", label.c_str(),
                          (unsigned long long)got, (unsigned long long)want); }
}

// CallGraph dugum ad formatinin aynisi: sub_<%llX>
static std::string SubName(u64 rva) {
    char b[24];
    snprintf(b, sizeof(b), "%llX", (unsigned long long)rva);
    return std::string("sub_") + b;
}

static bool LoadFile(const fs::path& p, std::vector<u8>& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in.good()) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !out.empty();
}

static std::unordered_map<std::string, u64> LoadLayout(const fs::path& p) {
    std::unordered_map<std::string, u64> m;
    std::ifstream in(p);
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq);
        const std::string v = line.substr(eq + 1);
        m[k] = std::strtoull(v.c_str(), nullptr, 16);
    }
    return m;
}

static void WriteOut(const fs::path& dir, const char* name, const std::string& content) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::ofstream out(dir / name, std::ios::binary | std::ios::trunc);
    out << content;
}

static const XrefString* FindStr(const XrefTable& t, const std::string& text) {
    for (const XrefString& s : t.strings) {
        if (s.text == text) return &s;
    }
    return nullptr;
}

static const XrefApi* FindApi(const XrefTable& t, const std::string& func) {
    for (const XrefApi& a : t.apis) {
        if (a.func == func) return &a;
    }
    return nullptr;
}

int main(int argc, char** argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: %s <pe.dll> <pe.layout> <elf.so> <elf.layout> <outdir>\n", argv[0]);
        return 2;
    }
    const fs::path pePath = argv[1], peLayout = argv[2], soPath = argv[3], soLayout = argv[4];
    const fs::path outDir = argv[5];

    std::vector<u8> pe, so;
    if (!LoadFile(pePath, pe)) { fprintf(stderr, "cannot read %s\n", pePath.string().c_str()); return 2; }
    if (!LoadFile(soPath, so)) { fprintf(stderr, "cannot read %s\n", soPath.string().c_str()); return 2; }
    auto L = LoadLayout(peLayout);
    auto S = LoadLayout(soLayout);

    // =========================================================================
    printf("== PE yolu (xref) ==\n");
    // =========================================================================
    {
        XrefTable t;
        t.file = pePath.filename().string();
        CheckTrue(Xref::Build(pe.data(), pe.size(), 1500, t), "PE: Xref::Build");
        CheckTrue(t.err.empty(), "PE: hata yok");
        CheckTrue(!t.strings.empty(), "PE: dize havuzu bos degil");
        CheckTrue(t.funcCount >= 4, "PE: fonksiyon sayisi >= 4");
        CheckTrue(t.dataBytes > 0, "PE: veri bolum taramasi yapildi");
        CheckTrue(t.codeBytes > 0, "PE: kod govde taramasi yapildi");

        const u64 expectStrVa = L["image_base"] + L["str_rva"];
        const XrefString* sp = FindStr(t, "C:\\Games\\data.pak");
        CheckTrue(sp != nullptr, "PE: fixture dizesi havuzda");
        if (sp) {
            CheckEq(sp->va, expectStrVa, "PE: dize VA dogru");
            CheckTrue(!sp->refs.empty(), "PE: dize referanslari bos degil");
            bool entryRef = false, fbRef = false;
            for (const XrefFuncRef& r : sp->refs) {
                if (r.name == "<entry>") entryRef = true;
                if (r.name == SubName(L["fb_rva"])) fbRef = true;
            }
            CheckTrue(entryRef, "PE: entry dizeyi referans ediyor (mov rip)");
            CheckTrue(fbRef, "PE: f_b dizeyi referans ediyor (lea rip)");
        }

        // api ters indeks
        const XrefApi* cf = FindApi(t, "CreateFileW");
        CheckTrue(cf != nullptr, "PE: CreateFileW api indekste");
        if (cf) {
            CheckTrue(cf->via == "IAT", "PE: CreateFileW via IAT");
            CheckTrue(cf->slotVa == L["image_base"] + L["iat1_rva"], "PE: CreateFileW slot VA");
            CheckTrue(cf->refs.size() == 1 && cf->refs[0].name == SubName(L["fb_rva"]),
                      "PE: CreateFileW cagiran f_b");
            CheckTrue(cf->refs.size() == 1 && !cf->refs[0].sites.empty(), "PE: CreateFileW site VA var");
        }
        const XrefApi* gsaft = FindApi(t, "GetSystemTimeAsFileTime");
        CheckTrue(gsaft != nullptr && gsaft->refs.size() == 1 &&
                  gsaft->refs[0].name == "<entry>", "PE: GetSystemTimeAsFileTime cagiran entry");
        const XrefApi* ep = FindApi(t, "ExitProcess");
        CheckTrue(ep != nullptr && ep->refs.size() == 1 &&
                  ep->refs[0].name == SubName(L["fc_rva"]), "PE: ExitProcess cagiran f_c");

        // sorgu
        std::vector<XrefHit> sh, ah;
        Xref::Query(t, "data.pak", sh, ah);
        CheckTrue(sh.size() == 1, "PE: sorgu 'data.pak' 1 dize hit");
        Xref::Query(t, "createfile", sh, ah);
        CheckTrue(ah.size() == 1 && ah[0].label == "kernel32.dll!CreateFileW",
                  "PE: sorgu 'createfile' (case-insensitive) api hit");
        Xref::Query(t, "yok-boyle-bir-dize", sh, ah);
        CheckTrue(sh.empty() && ah.empty(), "PE: eslesmeyen sorgu bos");

        // ciktilar
        const std::string txt = Xref::BuildTxt(t);
        const std::string json = Xref::BuildJson(t);
        const std::string csv = Xref::BuildCsv(t);
        WriteOut(outDir, "pe_xref.txt", txt);
        WriteOut(outDir, "pe_xref.json", json);
        WriteOut(outDir, "pe_xref.csv", csv);
        CheckStr(txt, "String/API Xref", "PE: TXT baslik");
        CheckStr(txt, "C:\\Games\\data.pak", "PE: TXT dize satiri");
        CheckStr(json, "\"format\":\"dumperpro-xref\"", "PE: JSON format etiketi");
        CheckStr(json, "dumperpro-xref", "PE: JSON dize verisi");
        CheckTrue(json.size() > 200 && json.front() == '{' && json.back() == '}', "PE: JSON sema");
        CheckStr(csv, "string,", "PE: CSV string satiri");
        CheckStr(csv, "api,", "PE: CSV api satiri");
        CheckTrue(csv.find("sub_") != std::string::npos || csv.find("<entry>") != std::string::npos,
                  "PE: CSV fonksiyon adi");
    }

    // =========================================================================
    printf("== ELF yolu (xref) ==\n");
    // =========================================================================
    {
        XrefTable t;
        t.file = soPath.filename().string();
        CheckTrue(Xref::Build(so.data(), so.size(), 1500, t), "ELF: Xref::Build");
        CheckTrue(t.err.empty(), "ELF: hata yok");
        CheckTrue(!t.strings.empty(), "ELF: dize havuzu bos degil");

        const u64 expectStrVa = S["str_va"];
        const XrefString* sp = FindStr(t, "/tmp/x.dat");
        CheckTrue(sp != nullptr, "ELF: fixture dizesi havuzda");
        if (sp) {
            CheckEq(sp->va, expectStrVa, "ELF: dize VA dogru");
            CheckTrue(sp->refs.size() >= 1, "ELF: dize referansi var (func2)");
            if (sp->refs.size() >= 1) {
                const std::string n = sp->refs[0].name;
                CheckTrue(n == "func2" || n == SubName(S["func2_va"]) || n == "<entry>",
                          "ELF: dize referans eden fonksiyon adlari");
            }
        }

        // PLT api ters indeks
        const XrefApi* ex = FindApi(t, "exit");
        CheckTrue(ex != nullptr, "ELF: exit api indekste");
        if (ex) {
            CheckTrue(ex->via == "PLT", "ELF: exit via PLT");
            CheckTrue(ex->refs.size() >= 1, "ELF: exit cagiran fonksiyon var");
            if (ex->refs.size() >= 1) {
                const std::string n = ex->refs[0].name;
                CheckTrue(n == "func1" || n == "<entry>" || n == SubName(S["func1_va"]),
                          "ELF: exit cagiran func1/entry");
                CheckTrue(!ex->refs[0].sites.empty(), "ELF: exit call site VA var");
            }
        }

        // sorgu + ciktilar
        std::vector<XrefHit> sh, ah;
        Xref::Query(t, "x.dat", sh, ah);
        CheckTrue(sh.size() == 1, "ELF: sorgu 'x.dat' 1 dize hit");
        const std::string json = Xref::BuildJson(t);
        WriteOut(outDir, "so_xref.txt", Xref::BuildTxt(t));
        WriteOut(outDir, "so_xref.json", json);
        WriteOut(outDir, "so_xref.csv", Xref::BuildCsv(t));
        CheckStr(json, "\"via\":\"PLT\"", "ELF: JSON PLT api");
        CheckTrue(json.front() == '{' && json.back() == '}', "ELF: JSON sema");
    }

    printf("\nTOPLAM: %d, FAIL: %d\n", gTotal, gFail);
    return gFail ? 1 : 0;
}
