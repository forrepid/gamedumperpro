// ============================================================================
// DumperPro - Xref.h
//
// String/API xref ters indeks modulu (0.6.7; roadmap 2.4 B-5 + A-4).
//
// Ne yapar:
//   * Cagri grafigi (CallGraph) fonksiyon keşfi uzerine calisir: ayni graph
//     kurallari (PE .pdata/E8 taramasi, ELF64 dynsym, kepeni) ile dugumler
//     uretilir.
//   * Veri bolumlerindeki (okunabilir, calistirilamaz) tum dizeleri tarar:
//     ASCII (>= 4 printable) + UTF-16LE (>= 4 karakter); her dizenin VA'si
//     -> dize havuzu.
//   * Tum fonksiyon govdesi dize-referans hedef VA'larini sorgular: x64
//     lea/mov reg,[rip+disp32] RIP-goreci; x86 (0.6.9 A-3) push imm32 /
//     mov eax,[abs] / lea|mov r32,[abs] mutlak. Dize havuzuna dusen her
//     referans -> (dize -> fonksiyon, site VA) ters kenari. CallGraph'in
//     dugum-basina kepenleri (8 dize/dugum) asilsa bile xref tam tarama ile
//     yakalar.
//   * API ters indeksi: kenar kind==2 (IAT/PLT) -> api -> cagiran fonksiyonlar
//     + cagri site VA'leri.
//   * Sorgu (`--graph-xref <metin>`): case-insensitive alt-dize eslesmesi
//     dize havuzu + api adlari uzerinde; her hit icin referans veren
//     fonksiyonlar (VA'leriyle) listelenir.
//
// Ciktilar: xref.txt (Turkce rapor), xref.json, xref.csv. Tum adresler VA
// (PE: ImageBase+RVA; ELF: vaddr).
//
// Sinirlar (CallGraph ile ayni):
//   * Disassembler YOK: yalnizca uzunlugu bilinen kodlamalar; data/
//     displacement yanlis eslesmesi mumkun (heuristic).
//   * Dize havuzu kepeni: kMaxXrefStrings (varsayilan 32768 dize); ref kepeni
//     kMaxRefsPerStr (dize basina 64 fonksiyon).
//   * AArch64: x64/x86 kodlamalari taranir (aax64 taranmaz).
//
// CLI: --graph-xref [metin] + --file <PE x86/x64 / ELF64 x86-64>
// ============================================================================
#pragma once
#include "../framework.h"
#include "../core/PEFile.h"

namespace dumper {
namespace xref {

// bir dizeyi referans eden fonksiyon (site VA'leriyle)
struct XrefFuncRef {
    u64 va = 0;                 // fonksiyon VA
    std::string name;           // fonksiyon adi (sub_XXX / export / <entry>)
    std::vector<u64> sites;     // referans komutlarinin VA'leri (cap 16)
};

// veri bolumundeki bir dize + referans veren fonksiyonlar
struct XrefString {
    u64 va = 0;                 // dize baslangic VA
    std::string text;           // cozulen dize (UTF-8'e duzeltilmis, cap 96)
    std::string section;        // bulundugu bolum adi
    bool wide = false;          // UTF-16LE mi
    std::vector<XrefFuncRef> refs;   // referans veren fonksiyonlar (cap 64)
};

// bir dis api (IAT/PLT) + cagiran fonksiyonlar
struct XrefApi {
    std::string dll;            // "kernel32.dll" (ELF PLT'de bos)
    std::string func;           // "CreateFileW" / "exit"
    std::string via;            // "IAT" | "PLT"
    u64 slotVa = 0;             // IAT slot VA (PLT: 0)
    std::vector<XrefFuncRef> refs;   // cagiran fonksiyonlar (cap 64)
};

struct XrefTable {
    std::string file;           // kaynak dosya adi
    std::string format;         // "PE x64 (.pdata, N fonksiyon)" ...
    std::string arch;           // "x64" | "x86-64" | ...
    u64 imageBase = 0;
    u64 entryVa = 0;
    std::vector<XrefString> strings;
    std::vector<XrefApi> apis;
    size_t dataBytes = 0;       // taranan veri bolumu baytlari
    size_t codeBytes = 0;       // taranan fonksiyon govde baytlari
    size_t funcCount = 0;       // taranan fonksiyon sayisi
    bool truncated = false;     // dize havuzu kepeni asildi
    std::string err;
};

// sorgu sonucu (bir dize/api hit)
struct XrefHit {
    bool isApi = false;
    u64 va = 0;                 // dize VA (api'de slotVa)
    std::string label;          // dize metni | "dll!func"
    std::string section;        // dize bolumu (api'de via)
    std::vector<XrefFuncRef> refs;
};

class Xref {
public:
    // raw dosya iceriginden ters indeks kurar. maxNodes: fonksiyon kepeni
    // (CallGraph ile ayni). Fatal olmayan durumlarda true doner.
    static bool Build(const u8* data, size_t size, size_t maxNodes, XrefTable& out);

    // case-insensitive alt-dize sorgusu (metin bos: butun tabloyu dondurur).
    // strCap/apiCap: hit kepenleri.
    static void Query(const XrefTable& t, const std::string& q,
                      std::vector<XrefHit>& strHits, std::vector<XrefHit>& apiHits,
                      size_t strCap = 64, size_t apiCap = 64);

    // ---- ciktilar ----
    static std::string BuildTxt(const XrefTable& t);
    static std::string BuildTxtQuery(const std::vector<XrefHit>& strHits,
                                     const std::vector<XrefHit>& apiHits,
                                     const XrefTable& t, const std::string& q);
    static std::string BuildJson(const XrefTable& t);
    static std::string BuildCsv(const XrefTable& t);
};

} // namespace graph
} // namespace dumper
