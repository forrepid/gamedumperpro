// ============================================================================
// DumperPro - CallGraph.h
//
// Cagri grafigi + program akis izi modulu (0.6.6).
//
// Ne yapar:
//   * PE x86/x64 / ELF64 (x86-64) ikili dosyadan fonksiyon duzeyinde cagri
//     grafigi kurar: dogrudan cagri (E8 rel32), tail-call (E9 rel32), IAT
//     cagrisi (x64: FF 15 rip-goreci disp32; x86: FF 15 mutlak disp32 -> slot
//     -> "dll!func"), ELF PLT cagrisi (call -> plt stub -> .rela.plt -> dynsym
//     adi).
//   * Fonksiyon keşfi: PE -> .pdata exception directory (kesin sinirlar; x86
//     goruntulerinde genellikle yok); yoksa exec bolumlerde E8 rel32 hedef
//     taramasi. ELF -> STT_FUNC dynsym; yoksa (stripped .so) E8 taramasi.
//   * Dugum aciklamalari: IAT/PLT api referanslari, dize referanslari (x64:
//     lea/mov reg,[rip+disp32]; x86: push imm32 / mov eax,[abs] / lea|mov
//     r32,[abs] mutlak), tahmini hesaplama yogunlugu (imul/mul-div/shift
//     opcode sayaci).
//   * Akis izi (--flow): entry (ve baslangic-oncesi TLS/init_array) adimlarindan
//     baslayip kapanis (ExitProcess/exit/abort, fini_array) yollarina dogru
//     DFS-keşif sirali, Turkce aciklamali zaman cizelgesi.
//
// Ciktilar: TXT (Turkce rapor), JSON, DOT (Graphviz), CSV; akis izi icin
// TXT/JSON/DOT. Tum adresler VA (PE: ImageBase+RVA; ELF: vaddr).
//
// Sinirlar (bilincli):
//   * Disassembler YOK (Capstone bagimliligi yok): yalnizca uzunlugu bilinen
//     x86/x64 kodlamalari (E8/E9/FF 15/FF 25/lea|mov rip) taranir; atlanan
//     baytlar data/displacement olarak yanlis eslesme verebilir (heuristic).
//   * AArch64 ELF: kenar taramasi yapilmaz (yalnizca dynsym dugumleri).
//   * PE32 (x86): 0.6.9 ile desteklenir (PEFile 0x10B magic + mutlak adres
//     dalları); RTTI sekil taramasi hala yalnizca x64 desenidir.
//
// CLI: --graph (cagri grafigi) | --flow (akis izi) + --file <PE/ELF>
// ============================================================================
#pragma once
#include "../framework.h"
#include "../core/PEFile.h"

namespace dumper {
namespace graph {

enum class CgNodeKind { Entry, Export, Func, Plt, Api, Unknown };

// IAT/PLT uzerinden erisilen dis fonksiyon (dll!func)
struct CgApiRef {
    std::string dll;    // "kernel32.dll" (ELF PLT'de bos)
    std::string func;   // "CreateFileW" / "fopen"
    std::string via;    // "IAT" | "PLT"
    u64 slotVa = 0;     // IAT slot VA (PLT'de 0)
};

// RIP-goreli dize referansi (lea/mov reg,[rip+d32] -> .rdata/.data)
struct CgStrRef {
    u64 va = 0;
    std::string text;
};

struct CgNode {
    u64 va = 0;             // PE: ImageBase+RVA; ELF: vaddr
    u32 rva = 0;            // PE: RVA; ELF: va alt 32 bit (goruntuleme icin)
    u32 size = 0;           // govde bayt sayisi (0 = bilinmiyor/api)
    std::string name;       // "<entry>" | export ad | "sub_<hex>" | "plt:open" | "dll!func"
    CgNodeKind kind = CgNodeKind::Func;
    std::string section;    // bulundugu bolum adi
    u32 callsOut = 0;
    u32 xrefsIn = 0;
    std::vector<u32> apis;  // CgGraph::apis indeksleri (sirali, cap 16)
    std::vector<u32> strs;  // CgGraph::strings indeksleri (cap 8)
    u32 computeHits = 0;    // tahmini aritmetik opcode sayaci (heuristic)
};

struct CgEdge {
    u32 from = 0, to = 0;
    u8 kind = 0;            // 0=call(E8) 1=tail(E9) 2=api(IAT/PLT)
    u64 site = 0;           // cagri komutunun VA'si
};

struct CgGraph {
    std::string format;     // "PE x64 (.pdata, N fonksiyon)" / "ELF64 x86-64 (dynsym)" ...
    std::string arch;       // "x64" | "x86-64" | "AArch64" ...
    std::string file;       // kaynak dosya adi (rapor basliklari)
    u64 imageBase = 0;
    u32 entryIdx = ~0u;     // kind==Entry dugum indeksi
    std::vector<CgNode> nodes;
    std::vector<CgEdge> edges;
    std::vector<CgApiRef> apis;
    std::vector<CgStrRef> strings;
    std::vector<u64> tlsCallbacks;   // PE: TLS callback VA'leri (akis izi "baslangic-oncesi")
    std::vector<u64> initArray;      // ELF: .init_array girdileri
    std::vector<u64> finiArray;      // ELF: .fini_array girdileri
    bool truncated = false;
    std::string err;
};

class CallGraph {
public:
    // raw dosya iceriginden graf kurar. maxNodes: toplam dugum kepeni.
    // Fatal olmayan durumlarda true doner (bos graf gecerli sonuctur).
    static bool Build(const u8* data, size_t size, size_t maxNodes, CgGraph& out);

    // ---- cagri grafigi ciktilari ----
    static std::string BuildTxt(const CgGraph& g);
    static std::string BuildJson(const CgGraph& g);
    static std::string BuildDot(const CgGraph& g);
    static std::string BuildCsv(const CgGraph& g);

    // ---- akis izi (program acilis -> kapanis sirali aciklamali) ----
    struct FlowStep {
        u32 seq = 0;
        std::string phase;  // "baslangic-oncesi" | "baslangic" | "calisma" | "kapanis"
        u32 depth = 0;      // DFS derinlik (girinti icin)
        u64 va = 0;
        std::string name;
        std::string kind;   // "entry"|"init"|"call"|"api"|"string"|"compute"|"exit"|"fini"
        std::string note;   // Turkce aciklama ("IAT: kernel32!CreateFileW - dosya IO")
    };

    // maxSteps: toplam adim kepeni (default 128), maxDepth: DFS derinlik kepeni (default 8)
    static bool BuildFlow(const CgGraph& g, std::vector<FlowStep>& out,
                          size_t maxSteps = 128, u32 maxDepth = 8);
    static std::string BuildFlowTxt(const std::vector<FlowStep>& steps, const CgGraph& g);
    static std::string BuildFlowJson(const std::vector<FlowStep>& steps, const CgGraph& g);
    static std::string BuildFlowDot(const std::vector<FlowStep>& steps, const CgGraph& g);
};

} // namespace graph
} // namespace dumper
