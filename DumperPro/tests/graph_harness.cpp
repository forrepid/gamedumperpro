// ============================================================================
// DumperPro - graph_harness.cpp
//
// Cagri grafigi (CallGraph) + akis izi (FlowTrace) unit/e2e testi (0.6.6).
//
// Fixture'lar tests/graph_fixture.py tarafindan uretilir (sentetik PE32+ x64
// + PE32 x86 (0.6.9 A-3) + ELF64 x86-64). Harness:
//   * PE yolu: .pdata fonksiyon keşfi, E8 call kenarlari, FF 15 IAT api
//     kenarlari, lea/mov rip dize referanslari, compute sayaci, entry dugumu
//   * PE32 x86 yolu (0.6.9 A-3): .pdata YOK -> E8 taramasi fonksiyon keşfi,
//     4-B thunk/IAT, FF 15 [abs] import cagrilari, push imm32 / mov eax,[abs]
//     dize referanslari (mutlak adres), compute sayaci, akis izi
//   * ELF yolu: dynsym fonksiyonlari, PLT cozumu (.plt + .rela.plt + dynsym),
//     .init_array/.fini_array, giris dugumu, PLT api sasi
//   * Akis izi: fazlar (baslangic-oncesi/baslangic/calisma/kapanis), api/dize/
//     exit notlari
//   * Ciktilar: JSON/DOT/CSV/TXT yazimi + temel sema denetimleri
//
// Derleme (manuel; CMake hedefi DEGILDIR - cdo_harness.cpp:4-6 desenine ayni):
//   python3 tests/graph_fixture.py
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc
//       -o build/graph_harness tests/graph_harness.cpp
//       src/graph/CallGraph.cpp src/core/PEFile.cpp src/file/UniFormat.cpp
//       src/file/MachO.cpp src/file/PakLister.cpp
//       src/utils/Logger.cpp src/utils/Progress.cpp
//   ./build/graph_harness tests/graph_test.dll tests/graph_test.dll.layout
//       tests/graph_test32.dll tests/graph_test32.dll.layout
//       tests/graph_test.so tests/graph_test.so.layout /tmp/graphharness
// Cikis kodu: 0 = PASS, 1 = hata, 2 = kullanim
// ============================================================================

#include "../src/graph/CallGraph.h"
#include "../src/graph/Xref.h"
#include "../src/file/UniFormat.h"

#include <cstdio>
#include <fstream>
#include <sstream>

using namespace dumper;
using namespace dumper::graph;

static int gTotal = 0, gFail = 0;

static void CheckTrue(bool cond, const std::string& label) {
    gTotal++;
    if (cond) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s\n", label.c_str()); }
}

static void CheckEq(u64 got, u64 want, const std::string& label) {
    gTotal++;
    if (got == want) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (got %llu, want %llu)\n", label.c_str(),
                          (unsigned long long)got, (unsigned long long)want); }
}

static void CheckStr(const std::string& got, const std::string& needle, const std::string& label) {
    gTotal++;
    if (got.find(needle) != std::string::npos) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (aranan: \"%s\" yok)\n", label.c_str(), needle.c_str()); }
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
        u64 val = 0;
        if (k == "api0" || k == "api1" || k == "api2" || k == "api_exit" || k == "str_text") {
            // string degerler: adres uzayina yaz (key'e "_s" eklenir)
            m[k + "_s"] = 0;
            // degeri ayri map'e koyamiyoruz; string karsilastirmalari harness'ta sabit
            continue;
        }
        if (k == "image_base" || k == "entry_rva" || k == "fa_rva" || k == "fb_rva" || k == "fc_rva" ||
            k == "iat0_rva" || k == "iat1_rva" || k == "iat2_rva" || k == "str_rva" ||
            k == "func1_va" || k == "func2_va" || k == "plt_exit_va" || k == "init_va" || k == "str_va") {
            val = std::strtoull(v.c_str(), nullptr, 16);
        }
        m[k] = val;
    }
    return m;
}

static bool WriteOut(const fs::path& dir, const char* name, const std::string& content) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::ofstream out(dir / name, std::ios::binary | std::ios::trunc);
    if (!out.good()) return false;
    out << content;
    return true;
}

int main(int argc, char** argv) {
    if (argc < 8) {
        fprintf(stderr, "usage: %s <pe.dll> <pe.layout> <pe32.dll> <pe32.layout> <elf.so> <elf.layout> <outdir>\n", argv[0]);
        return 2;
    }
    const fs::path pePath = argv[1], peLayout = argv[2];
    const fs::path pe32Path = argv[3], pe32Layout = argv[4];
    const fs::path soPath = argv[5], soLayout = argv[6];
    const fs::path outDir = argv[7];

    std::vector<u8> pe, pe32, so;
    if (!LoadFile(pePath, pe)) { fprintf(stderr, "cannot read %s\n", pePath.string().c_str()); return 2; }
    if (!LoadFile(pe32Path, pe32)) { fprintf(stderr, "cannot read %s\n", pe32Path.string().c_str()); return 2; }
    if (!LoadFile(soPath, so)) { fprintf(stderr, "cannot read %s\n", soPath.string().c_str()); return 2; }
    auto L = LoadLayout(peLayout);
    auto L32 = LoadLayout(pe32Layout);
    auto S = LoadLayout(soLayout);

    // =========================================================================
    printf("== PE yolu (cagri grafigi) ==\n");
    // =========================================================================
    {
        CgGraph g;
        g.file = pePath.filename().string();
        CheckTrue(CallGraph::Build(pe.data(), pe.size(), 1500, g), "PE Build true");
        CheckStr(g.format, ".pdata", "PE format .pdata");
        CheckEq(g.nodes.size(), 7, "PE dugum sayisi (4 fonk + 3 api)");
        CheckEq(g.apis.size(), 3, "PE api sayisi");

        // entry dugumu
        CheckTrue(g.entryIdx != ~0u && g.entryIdx < g.nodes.size(), "PE entry indeksi gecerli");
        CheckEq(g.nodes[g.entryIdx].va, L["image_base"] + L["entry_rva"], "PE entry VA");
        CheckStr(g.nodes[g.entryIdx].name, "<entry>", "PE entry adi");

        // fonksiyon dugumleri
        auto findNode = [&g](u64 va) -> int {
            for (size_t i = 0; i < g.nodes.size(); i++) if (g.nodes[i].va == va) return (int)i;
            return -1;
        };
        const int idxEntry = findNode(L["image_base"] + L["entry_rva"]);
        const int idxFa    = findNode(L["image_base"] + L["fa_rva"]);
        const int idxFb    = findNode(L["image_base"] + L["fb_rva"]);
        const int idxFc    = findNode(L["image_base"] + L["fc_rva"]);
        CheckTrue(idxFa >= 0 && idxFb >= 0 && idxFc >= 0, "PE fonksiyon dugumleri var");

        // kenarlar: entry->f_a (call), f_a->f_b, f_a->f_c
        auto hasEdge = [&g](int a, int b, u8 kind) -> bool {
            for (const CgEdge& e : g.edges) {
                if (e.from == (u32)a && e.to == (u32)b && e.kind == kind) return true;
            }
            return false;
        };
        CheckTrue(hasEdge(idxEntry, idxFa, 0), "PE kenar entry->f_a (call)");
        CheckTrue(hasEdge(idxFa, idxFb, 0), "PE kenar f_a->f_b (call)");
        CheckTrue(hasEdge(idxFa, idxFc, 0), "PE kenar f_a->f_c (call)");

        // api kenarlari (kind 2) + node.api refs
        CheckEq(g.nodes[idxEntry].callsOut, 1, "PE entry callsOut (call)");
        CheckEq(g.nodes[idxEntry].apis.size(), 1, "PE entry api ref (GetSystemTimeAsFileTime)");
        CheckStr(g.apis[g.nodes[idxEntry].apis[0]].func, "GetSystemTimeAsFileTime", "PE entry api adi");
        CheckStr(g.apis[g.nodes[idxEntry].apis[0]].dll, "kernel32.dll", "PE entry api dll");
        CheckStr(g.apis[g.nodes[idxEntry].apis[0]].via, "IAT", "PE entry api via=IAT");
        CheckEq(g.nodes[idxFb].apis.size(), 1, "PE f_b api ref (CreateFileW)");
        CheckStr(g.apis[g.nodes[idxFb].apis[0]].func, "CreateFileW", "PE f_b api adi");
        CheckEq(g.nodes[idxFc].apis.size(), 1, "PE f_c api ref (ExitProcess)");
        CheckStr(g.apis[g.nodes[idxFc].apis[0]].func, "ExitProcess", "PE f_c api adi");

        // IAT slot adresi dogrulama
        CheckEq(g.apis[g.nodes[idxFb].apis[0]].slotVa, L["image_base"] + L["iat1_rva"], "PE IAT slot VA");

        // dize referanslari: entry (mov rip) + f_b (lea rip) -> "C:\Games\data.pak"
        CheckEq(g.strings.size(), 2, "PE dize ref sayisi");
        bool strOk = false;
        for (u32 si : g.nodes[idxFb].strs) {
            if (g.strings[si].text.find("C:\\Games\\data.pak") != std::string::npos) strOk = true;
        }
        CheckTrue(strOk, "PE f_b dize icerigi (C:\\Games\\data.pak)");
        CheckTrue(g.nodes[idxFb].computeHits >= 2, "PE f_b compute sayaci (imul x2)");

        // cikti dosyalari
        const std::string js = CallGraph::BuildJson(g);
        const std::string dot = CallGraph::BuildDot(g);
        const std::string csv = CallGraph::BuildCsv(g);
        const std::string txt = CallGraph::BuildTxt(g);
        CheckStr(js, "\"format\":\"dumperpro-callgraph\"", "PE JSON sema");
        CheckStr(js, "\"kind\":\"entry\"", "PE JSON entry kind");
        CheckStr(dot, "digraph callgraph", "PE DOT baslik");
        CheckStr(csv, "from_va,from_name,to_va,to_name,kind,site_va", "PE CSV baslik");
        CheckStr(txt, "CAGRI GRAFIGI", "PE TXT baslik");
        CheckTrue(WriteOut(outDir, "callgraph.json", js) &&
                  WriteOut(outDir, "callgraph.dot", dot) &&
                  WriteOut(outDir, "callgraph.csv", csv) &&
                  WriteOut(outDir, "callgraph.txt", txt), "PE cikti dosyalari yazildi");

        // ---- PE akis izi ----
        printf("-- PE akis izi --\n");
        std::vector<CallGraph::FlowStep> steps;
        CheckTrue(CallGraph::BuildFlow(g, steps), "PE BuildFlow true");
        CheckTrue(steps.size() >= 4, "PE adim sayisi >= 4");
        bool hasEntry = false, hasApi = false, hasStr = false, hasExit = false;
        for (const CallGraph::FlowStep& s : steps) {
            if (s.kind == "entry" && s.phase == "baslangic") hasEntry = true;
            if (s.kind == "api" && s.note.find("CreateFileW") != std::string::npos) hasApi = true;
            if (s.kind == "string" && s.note.find("dizin/dosya yolu") != std::string::npos) hasStr = true;
            if (s.kind == "exit" && s.phase == "kapanis" &&
                s.note.find("ExitProcess") != std::string::npos) hasExit = true;
        }
        CheckTrue(hasEntry, "PE akis: baslangic/entry adimi");
        CheckTrue(hasApi, "PE akis: api adimi (CreateFileW)");
        CheckTrue(hasStr, "PE akis: dize adimi (dizin/dosya yolu)");
        CheckTrue(hasExit, "PE akis: kapanis/exit adimi (ExitProcess)");
        // kapanis adimi baslangictan sonra gelmeli (siralama)
        u32 entrySeq = ~0u, exitSeq = 0;
        for (const CallGraph::FlowStep& s : steps) {
            if (s.kind == "entry") entrySeq = s.seq;
            if (s.kind == "exit") exitSeq = s.seq;
        }
        CheckTrue(entrySeq != ~0u && exitSeq > entrySeq, "PE akis sirasi: giris -> kapanis");
        CheckTrue(WriteOut(outDir, "flowtrace.txt", CallGraph::BuildFlowTxt(steps, g)) &&
                  WriteOut(outDir, "flowtrace.json", CallGraph::BuildFlowJson(steps, g)) &&
                  WriteOut(outDir, "flowtrace.dot", CallGraph::BuildFlowDot(steps, g)),
                  "PE akis ciktilari yazildi");
    }

    // =========================================================================
    printf("== PE32 x86 yolu (E8 taramasi + mutlak adresler, 0.6.9 A-3) ==\n");
    // =========================================================================
    {
        CgGraph g;
        g.file = pe32Path.filename().string();
        CheckTrue(CallGraph::Build(pe32.data(), pe32.size(), 1500, g), "PE32 Build true");
        CheckStr(g.arch, "x86", "PE32 arch=x86");
        CheckStr(g.format, "E8 taramasi", "PE32 format E8 taramasi (.pdata yok)");
        CheckEq(g.nodes.size(), 7, "PE32 dugum sayisi (4 fonk + 3 api)");
        CheckEq(g.apis.size(), 3, "PE32 api sayisi");

        auto findNode = [&g](u64 va) -> int {
            for (size_t i = 0; i < g.nodes.size(); i++) if (g.nodes[i].va == va) return (int)i;
            return -1;
        };
        auto hasEdge = [&g](int a, int b, u8 kind) -> bool {
            for (const CgEdge& e : g.edges) {
                if (e.from == (u32)a && e.to == (u32)b && e.kind == kind) return true;
            }
            return false;
        };

        // entry dugumu
        CheckTrue(g.entryIdx != ~0u && g.entryIdx < g.nodes.size(), "PE32 entry indeksi gecerli");
        CheckEq(g.nodes[g.entryIdx].va, L32["image_base"] + L32["entry_rva"], "PE32 entry VA");
        CheckStr(g.nodes[g.entryIdx].name, "<entry>", "PE32 entry adi");

        // E8 taramasi ile kesfedilen fonksiyonlar (pdata yok)
        const int idxEntry = findNode(L32["image_base"] + L32["entry_rva"]);
        const int idxFa    = findNode(L32["image_base"] + L32["fa_rva"]);
        const int idxFb    = findNode(L32["image_base"] + L32["fb_rva"]);
        const int idxFc    = findNode(L32["image_base"] + L32["fc_rva"]);
        CheckTrue(idxFa >= 0 && idxFb >= 0 && idxFc >= 0, "PE32 E8 taramasi fonksiyon keşfi (fa/fb/fc)");

        if (idxEntry >= 0 && idxFa >= 0 && idxFb >= 0 && idxFc >= 0) {
            // kenarlar: entry->f_a, f_a->f_b, f_a->f_c
            CheckTrue(hasEdge(idxEntry, idxFa, 0), "PE32 kenar entry->f_a (call)");
            CheckTrue(hasEdge(idxFa, idxFb, 0), "PE32 kenar f_a->f_b (call)");
            CheckTrue(hasEdge(idxFa, idxFc, 0), "PE32 kenar f_a->f_c (call)");
            CheckEq(g.nodes[idxEntry].callsOut, 1, "PE32 entry callsOut");

            // FF 15 [abs] import cagrilari (x86: mutlak slot)
            CheckEq(g.nodes[idxEntry].apis.size(), 1, "PE32 entry api ref (FF 15 abs)");
            CheckStr(g.apis[g.nodes[idxEntry].apis[0]].func, "GetSystemTimeAsFileTime", "PE32 entry api adi");
            CheckEq(g.apis[g.nodes[idxEntry].apis[0]].slotVa, L32["image_base"] + L32["iat0_rva"], "PE32 IAT slot VA (abs mutlak)");
            CheckEq(g.nodes[idxFb].apis.size(), 1, "PE32 f_b api ref (CreateFileW)");
            CheckStr(g.apis[g.nodes[idxFb].apis[0]].func, "CreateFileW", "PE32 f_b api adi");
            CheckEq(g.apis[g.nodes[idxFb].apis[0]].slotVa, L32["image_base"] + L32["iat1_rva"], "PE32 f_b IAT slot VA (4-B adim)");
            CheckEq(g.nodes[idxFc].apis.size(), 1, "PE32 f_c api ref (ExitProcess)");
            CheckStr(g.apis[g.nodes[idxFc].apis[0]].func, "ExitProcess", "PE32 f_c api adi");

            // dize referanslari: entry push imm32 + f_b mov eax,[abs]
            bool strOk = false;
            for (u32 si : g.nodes[idxEntry].strs) {
                if (g.strings[si].text.find("C:\\Games\\data.pak") != std::string::npos) strOk = true;
            }
            CheckTrue(strOk, "PE32 entry dize (push imm32 -> C:\\Games\\data.pak)");
            strOk = false;
            for (u32 si : g.nodes[idxFb].strs) {
                if (g.strings[si].text.find("C:\\Games\\data.pak") != std::string::npos) strOk = true;
            }
            CheckTrue(strOk, "PE32 f_b dize (mov eax,[abs] -> C:\\Games\\data.pak)");
            CheckEq(g.strings.size(), 2, "PE32 dize ref sayisi");
            CheckTrue(g.nodes[idxFb].computeHits >= 2, "PE32 f_b compute sayaci (imul x2)");
        } else {
            CheckTrue(false, "PE32: dugum yok, kalan kontroller atlandi");
        }

        // cikti dosyalari (32 soneki)
        const std::string js32 = CallGraph::BuildJson(g);
        const std::string txt32 = CallGraph::BuildTxt(g);
        CheckStr(js32, "\"arch\":\"x86\"", "PE32 JSON arch=x86");
        CheckStr(txt32, "PE x86", "PE32 TXT format etiketi");
        CheckTrue(WriteOut(outDir, "callgraph32.json", js32) &&
                  WriteOut(outDir, "callgraph32.txt", txt32), "PE32 cikti dosyalari yazildi");

        // ---- PE32 akis izi ----
        printf("-- PE32 akis izi --\n");
        std::vector<CallGraph::FlowStep> steps32;
        CheckTrue(CallGraph::BuildFlow(g, steps32), "PE32 BuildFlow true");
        bool hasEntry32 = false, hasApi32 = false, hasExit32 = false;
        for (const CallGraph::FlowStep& s : steps32) {
            if (s.kind == "entry" && s.phase == "baslangic") hasEntry32 = true;
            if (s.kind == "api" && s.note.find("CreateFileW") != std::string::npos) hasApi32 = true;
            if (s.kind == "exit" && s.phase == "kapanis" &&
                s.note.find("ExitProcess") != std::string::npos) hasExit32 = true;
        }
        CheckTrue(hasEntry32, "PE32 akis: baslangic/entry adimi");
        CheckTrue(hasApi32, "PE32 akis: api adimi (CreateFileW)");
        CheckTrue(hasExit32, "PE32 akis: kapanis/exit adimi (ExitProcess)");
        u32 entrySeq32 = ~0u, exitSeq32 = 0;
        for (const CallGraph::FlowStep& s : steps32) {
            if (s.kind == "entry") entrySeq32 = s.seq;
            if (s.kind == "exit") exitSeq32 = s.seq;
        }
        CheckTrue(entrySeq32 != ~0u && exitSeq32 > entrySeq32, "PE32 akis sirasi: giris -> kapanis");
        CheckTrue(WriteOut(outDir, "flowtrace32.txt", CallGraph::BuildFlowTxt(steps32, g)) &&
                  WriteOut(outDir, "flowtrace32.json", CallGraph::BuildFlowJson(steps32, g)),
                  "PE32 akis ciktilari yazildi");

        // ---- PE32 xref ters indeks (0.6.9: x86 mutlak adres dalı) ----
        printf("-- PE32 xref --\n");
        xref::XrefTable xt;
        if (xref::Xref::Build(pe32.data(), pe32.size(), 1500, xt)) {
            CheckStr(xt.arch, "x86", "PE32 xref arch=x86");
            bool xrefStr = false;
            for (const xref::XrefString& xs : xt.strings) {
                if (xs.text.find("C:\\Games\\data.pak") != std::string::npos && !xs.refs.empty()) xrefStr = true;
            }
            CheckTrue(xrefStr, "PE32 xref: dize -> fonksiyon ters indeks (mutlak)");
            CheckTrue(xt.apis.size() >= 3, "PE32 xref: api ters indeks");
            // sorgu: "data.pak" alt-dizesi -> dize hit
            std::vector<xref::XrefHit> sh32, ah32;
            xref::Xref::Query(xt, "data.pak", sh32, ah32);
            CheckEq((u64)sh32.size(), 1, "PE32 xref sorgu: data.pak dize hit");
        } else {
            CheckTrue(false, "PE32 xref Build false");
        }
    }

    // =========================================================================
    printf("== ELF yolu (PLT + init_array) ==\n");
    // =========================================================================
    {
        CgGraph g;
        g.file = soPath.filename().string();
        CheckTrue(CallGraph::Build(so.data(), so.size(), 1500, g), "ELF Build true");
        CheckStr(g.format, "dynsym", "ELF format dynsym");

        auto findByName = [&g](const std::string& needle) -> int {
            for (size_t i = 0; i < g.nodes.size(); i++) {
                if (g.nodes[i].name.find(needle) != std::string::npos) return (int)i;
            }
            return -1;
        };
        const int idxF1 = findByName("func1");
        const int idxF2 = findByName("func2");
        const int idxPltExit = findByName("plt:exit");
        CheckTrue(idxF1 >= 0, "ELF func1 dugumu (dynsym)");
        CheckTrue(idxF2 >= 0, "ELF func2 dugumu (dynsym)");
        CheckTrue(idxPltExit >= 0, "ELF plt:exit dugumu (PLT+rela.plt cozumu)");
        // UB onleme: dugumler bulunamadiysa kalan ELF kontrolleri anlamini yitirir
        if (idxF1 < 0 || idxF2 < 0 || idxPltExit < 0) {
            CheckTrue(false, "ELF: dugum yok, kalan kontroller atlandi");
        } else {
        CheckEq(g.nodes[idxF1].va, S["func1_va"], "ELF func1 VA");
        CheckEq(g.nodes[idxPltExit].va, S["plt_exit_va"], "ELF plt:exit VA");

        // kenarlar: func1->func2, func1->plt:exit
        auto hasEdge = [&g](int a, int b, u8 kind) -> bool {
            for (const CgEdge& e : g.edges) {
                if (e.from == (u32)a && e.to == (u32)b && e.kind == kind) return true;
            }
            return false;
        };
        CheckTrue(hasEdge(idxF1, idxF2, 0), "ELF kenar func1->func2 (call)");
        CheckTrue(hasEdge(idxF1, idxPltExit, 0), "ELF kenar func1->plt:exit (call)");

        // PLT api sasi: func1.apis "exit" icerir
        bool exitApi = false;
        for (u32 ai : g.nodes[idxF1].apis) {
            if (g.apis[ai].func == "exit" && g.apis[ai].via == "PLT") exitApi = true;
        }
        CheckTrue(exitApi, "ELF func1 api sasi (exit, via=PLT)");

        // dize referansi func2 ("/tmp/x.dat")
        bool strOk = false;
        for (u32 si : g.nodes[idxF2].strs) {
            if (g.strings[si].text.find("/tmp/x.dat") != std::string::npos) strOk = true;
        }
        CheckTrue(strOk, "ELF func2 dize icerigi (/tmp/x.dat)");

        // init_array: g.initArray func2'yi isaret eder
        CheckEq(g.initArray.size(), 1, "ELF init_array girdisi");
        CheckEq(g.initArray.empty() ? 0 : g.initArray[0], S["init_va"], "ELF init_array -> func2");

        // akis izi: baslangic-oncesi init -> baslangic entry -> kapanis exit
        std::vector<CallGraph::FlowStep> steps;
        CheckTrue(CallGraph::BuildFlow(g, steps), "ELF BuildFlow true");
        bool hasInit = false, hasEntry = false, hasExit = false, hasStr2 = false;
        for (const CallGraph::FlowStep& s : steps) {
            if (s.phase == "baslangic-oncesi" && s.kind == "init") hasInit = true;
            if (s.phase == "baslangic" && s.kind == "entry") hasEntry = true;
            if (s.kind == "exit" && s.phase == "kapanis" && s.note.find("exit") != std::string::npos) hasExit = true;
            if (s.kind == "string" && s.note.find("/tmp/x.dat") != std::string::npos) hasStr2 = true;
        }
        CheckTrue(hasInit, "ELF akis: .init_array adimi (baslangic-oncesi)");
        CheckTrue(hasEntry, "ELF akis: entry adimi");
        CheckTrue(hasExit, "ELF akis: kapanis adimi (exit)");
        CheckTrue(hasStr2, "ELF akis: func2 dize adimi");
        // faz sirasi: init < entry < exit
        u32 initSeq = ~0u, entrySeq = ~0u, exitSeq = 0;
        for (const CallGraph::FlowStep& s : steps) {
            if (s.phase == "baslangic-oncesi" && initSeq == ~0u) initSeq = s.seq;
            if (s.kind == "entry") entrySeq = s.seq;
            if (s.kind == "exit") exitSeq = s.seq;
        }
        CheckTrue(initSeq != ~0u && entrySeq != ~0u && initSeq < entrySeq && exitSeq > entrySeq,
                  "ELF akis sirasi: init -> entry -> kapanis");
        }   // else: dugum korumasi sonu
    }

    // =========================================================================
    printf("== Kenar durumlar ==\n");
    // =========================================================================
    {
        CgGraph g;
        CheckTrue(!CallGraph::Build(nullptr, 0, 100, g), "bos giris false");
        CheckStr(g.err, "bos giris", "bos giris hata mesaji");
        std::vector<u8> garbage(512, 0x41);
        CgGraph g2;
        CheckTrue(!CallGraph::Build(garbage.data(), garbage.size(), 100, g2),
                  "gecersiz format false (AAAA... PE/ELF degil)");
    }

    printf("\nGRAPH HARNESS: %d/%d PASS%s\n", (gTotal - gFail), gTotal,
           gFail ? "  (HATA VAR)" : "");
    return gFail ? 1 : 0;
}
