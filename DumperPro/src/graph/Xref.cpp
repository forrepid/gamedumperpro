// ============================================================================
// DumperPro - Xref.cpp
//
// String/API xref ters indeks (0.6.7; roadmap 2.4 B-5 + A-4).
// Tarama desenleri CallGraph.cpp (0.6.6) ile ayni kurallarda calisir:
//   * Dize keşfi: veri bolumlerinde (okunabilir + calistirilamaz) ASCII >= 4
//     printable / UTF-16LE >= 4 karakter (B-5: "tum .rdata dizeleri").
//   * Referans keşfi: fonksiyon govdesi lea/mov reg,[rip+disp32] hedef VA ->
//     dize havuzu eslesmesi (site VA ile; CallGraph kepeni asilsa da tam).
//   * API ters indeksi: CgGraph kenarlari kind==2 (IAT/PLT) -> api ->
//     cagiran fonksiyonlar + site VA'leri.
// ============================================================================
#include "Xref.h"
#include "CallGraph.h"
#include "../file/UniFormat.h"
#include "../utils/StrUtil.h"

#include <algorithm>
#include <unordered_map>

namespace dumper {
namespace xref {

// ---- kepenler --------------------------------------------------------------
static constexpr size_t kMaxXrefStrings = 32768;   // dize havuzu kepeni
static constexpr size_t kMaxRefsPerStr  = 64;      // dize basina fonksiyon
static constexpr size_t kMaxSitesPerRef = 16;      // fonksiyon basina site
static constexpr u32    kMaxDataScan    = 16u << 20;  // veri bolumu kepeni (16 MiB)
static constexpr u32    kMaxBodyScan    = 1u << 20;   // fonksiyon govde kepeni (1 MiB)
static constexpr size_t kMaxTextKeep    = 96;      // saklanan dize metni ustu
static constexpr size_t kMaxCsvRows     = 20000;   // CSV satir kepeni

// ---- yardimcilar ------------------------------------------------------------
static std::string Hex64(u64 v) {
    char b[24];
    snprintf(b, sizeof(b), "%llX", (unsigned long long)v);
    return std::string("0x") + b;
}

static std::string JsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if (static_cast<u8>(c) < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04X", c);
                    o += b;
                } else o += c;
        }
    }
    return o;
}

// case-insensitive alt-dize (metin bos: her yerde eslesir)
static bool ContainsCI(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    if (hay.size() < needle.size()) return false;
    return str::Lower(hay).find(str::Lower(needle)) != std::string::npos;
}

// dize kategorisi (CallGraph StringCategory ile ayni kurallar)
static std::string StringCategory(const std::string& s) {
    if (s.find("http://") != std::string::npos || s.find("https://") != std::string::npos) return "ag adresi";
    if (s.find("SOFTWARE\\") != std::string::npos || s.find("HKEY_") != std::string::npos) return "registry yolu";
    if (s.find('\\') != std::string::npos || s.find('/') != std::string::npos) return "dizin/dosya yolu";
    if (s.size() > 4) {
        const std::string tail = str::Lower(s.substr(s.size() - 4));
        if (tail == ".dll" || tail == ".exe" || tail == ".pak" || tail == ".utoc" ||
            tail == ".so" || tail == ".ini" || tail == ".dat" || tail == ".log") return "dizin/dosya yolu";
    }
    if (s.find("%s") != std::string::npos || s.find("%d") != std::string::npos ||
        s.find("%u") != std::string::npos || s.find("%f") != std::string::npos) return "format dizesi";
    return "dize referansi";
}

// ---------------------------------------------------------------------------
// adres uzayi (CallGraph AddrMap ile ayni soyutlama: va -> dosya ofseti)
// ---------------------------------------------------------------------------
struct AddrMap {
    const PEFile* pe = nullptr;
    const ElfInfo* elf = nullptr;
    const u8* data = nullptr;
    size_t sz = 0;
    u64 imgBase = 0;
    u64 spanHi = 0;

    bool Off(u64 va, size_t& off, size_t& maxLen) const {
        if (va >= spanHi) return false;
        if (pe) {
            if (va < imgBase) return false;
            const u32 rva = (u32)(va - imgBase);
            const u32 fo = pe->RvaToOffset(rva);
            if (fo == 0xFFFFFFFFu || (size_t)fo >= sz) return false;
            off = fo;
            maxLen = sz - off;
            return true;
        }
        if (elf) {
            for (const ElfSection& s : elf->sections) {
                if (!s.alloc || s.size == 0) continue;
                if (va >= s.addr && va < s.addr + s.size) {
                    const u64 fo = s.offset + (va - s.addr);
                    if (fo >= sz) return false;
                    off = (size_t)fo;
                    maxLen = sz - off;
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    bool IsDataRef(u64 va) const {
        if (pe) {
            if (va < imgBase) return false;
            const PESection* s = pe->SectionAtRva((u32)(va - imgBase));
            return s && !s->exec;
        }
        if (elf) {
            for (const ElfSection& s : elf->sections) {
                if (s.alloc && !s.exec && s.size && va >= s.addr && va < s.addr + s.size) return true;
            }
        }
        return false;
    }
};

// adresten dize cikarma: UTF-16LE once (p,0,p,0), sonra ASCII (CallGraph ile
// ayni sinirlar; wide bayragi ekstra dondurulur).
static bool ExtractStringAt(const u8* d, size_t sz, size_t off, std::string& out, bool& wide) {
    wide = false;
    if (off >= sz) return false;
    {
        std::string w;
        size_t p = off;
        while (p + 1 < sz && w.size() < 40) {
            const u8 c = d[p], z = d[p + 1];
            if (z != 0 || c < 0x20 || (c >= 0x7F && c < 0xA0)) break;
            w += (char)c;
            p += 2;
        }
        if (w.size() >= 4) { out = w; wide = true; return true; }
    }
    {
        std::string a;
        size_t p = off;
        while (p < sz && a.size() < 80) {
            const u8 c = d[p];
            if (c == '\0') break;
            if (c < 0x20 && c != '\t') break;
            if (c >= 0x7F && c < 0xA0) break;
            a += (char)c;
            p++;
        }
        if (a.size() >= 4) { out = a; return true; }
    }
    return false;
}

// referans listesine fonksiyon ekle (dup + kepen denetimli)
static void AddRef(std::vector<XrefFuncRef>& refs, u64 funcVa, const std::string& name, u64 site) {
    for (XrefFuncRef& r : refs) {
        if (r.va == funcVa) {
            if (r.sites.size() < kMaxSitesPerRef &&
                std::find(r.sites.begin(), r.sites.end(), site) == r.sites.end())
                r.sites.push_back(site);
            return;
        }
    }
    if (refs.size() >= kMaxRefsPerStr) return;
    XrefFuncRef r;
    r.va = funcVa;
    r.name = name;
    r.sites.push_back(site);
    refs.push_back(std::move(r));
}

// ---------------------------------------------------------------------------
// Build: dize havuzu + fonksiyon govde referans taramasi + api ters indeksi
// ---------------------------------------------------------------------------
bool Xref::Build(const u8* data, size_t size, size_t maxNodes, XrefTable& out) {
    const std::string fileKeep = out.file;   // cagiran dosya adini koru
    out = XrefTable{};
    out.file = fileKeep;
    if (!data || !size) { out.err = "bos giris"; return false; }
    if (maxNodes < 16) maxNodes = 16;

    // 1) cagri grafigi (fonksiyon keşfi + api kenarlari) - ayni kepen kurallari
    graph::CgGraph g;
    if (!graph::CallGraph::Build(data, size, maxNodes, g)) {
        out.err = g.err.empty() ? "cagri grafigi kurulamadi" : g.err;
        return false;
    }
    out.format = g.format;
    out.arch = g.arch;
    out.imageBase = g.imageBase;
    if (g.entryIdx != ~0u && g.entryIdx < g.nodes.size()) out.entryVa = g.nodes[g.entryIdx].va;

    // 2) adres uzayi
    AddrMap am;
    am.data = data;
    am.sz = size;
    PEFile pe;
    ElfInfo elf;
    bool isPe = false;
    if (pe.Parse(data, size, false)) {
        isPe = true;
        am.pe = &pe;
        am.imgBase = pe.ImageBase();
        am.spanHi = am.imgBase + (pe.SizeOfImage() ? pe.SizeOfImage() : size);
    } else if (UniFormat::ParseElf(data, size, elf) && elf.valid) {
        am.elf = &elf;
        am.spanHi = 0;
        for (const ElfSection& s : elf.sections) {
            if (s.alloc && s.size) am.spanHi = std::max<u64>(am.spanHi, s.addr + s.size);
        }
    } else {
        out.err = "desteklenmeyen format (PE x86/x64 veya ELF64 bekleniyor)";
        return false;
    }

    // 3) veri bolumu dize havuzu (B-5: tum veri bolumleri)
    //    PE: exec olmayan bolumler; ELF: alloc && !exec bolumler
    std::unordered_map<u64, u32> vaToStr;   // dize VA -> out.strings idx
    auto scanDataRange = [&](u64 vaStart, u64 len, size_t offStart, const std::string& secName) {
        size_t i = 0;
        while (i + 4 < len && out.strings.size() < kMaxXrefStrings) {
            bool wide = false;
            std::string s;
            if (ExtractStringAt(data, size, offStart + i, s, wide)) {
                const u64 strVa = vaStart + i;
                const size_t consumed = wide ? (s.size() * 2 + 2) : (s.size() + 1);
                XrefString xs;
                xs.va = strVa;
                xs.text = s.size() > kMaxTextKeep ? s.substr(0, kMaxTextKeep) : s;
                xs.section = secName;
                xs.wide = wide;
                vaToStr[strVa] = (u32)out.strings.size();
                out.strings.push_back(std::move(xs));
                i += consumed;
            } else {
                i++;
            }
        }
        if (out.strings.size() >= kMaxXrefStrings) out.truncated = true;
    };

    if (isPe) {
        for (const PESection& sec : pe.Sections()) {
            if (sec.exec || sec.vs == 0 || sec.rawSize == 0) continue;
            const u64 scanLen = std::min<u64>(sec.vs, sec.rawSize);
            if (scanLen > kMaxDataScan) { out.truncated = true; continue; }
            out.dataBytes += (size_t)scanLen;
            scanDataRange(am.imgBase + sec.va, scanLen, sec.rawOff, sec.name);
        }
    } else {
        for (const ElfSection& sec : elf.sections) {
            if (sec.exec || !sec.alloc || sec.size == 0) continue;
            if (sec.offset + sec.size > size) continue;
            const u64 scanLen = std::min<u64>(sec.size, kMaxDataScan);
            if (sec.size > kMaxDataScan) { out.truncated = true; continue; }
            out.dataBytes += (size_t)scanLen;
            scanDataRange(sec.addr, scanLen, (size_t)sec.offset, sec.name);
        }
    }

    // 4) fonksiyon govde referans taramasi (lea/mov rip -> dize havuzu)
    //    govde-siniri yardimci (CallGraph ile ayni keklenme: size 0 dugumler
    //    sonraki fonksiyon baslangicina keklenir)
    std::vector<u64> bodyStarts;
    for (const graph::CgNode& n : g.nodes) {
        if (n.kind == graph::CgNodeKind::Api || n.kind == graph::CgNodeKind::Plt) continue;
        bodyStarts.push_back(n.va);
    }
    std::sort(bodyStarts.begin(), bodyStarts.end());
    auto nextStart = [&bodyStarts](u64 va) -> u64 {
        auto it = std::upper_bound(bodyStarts.begin(), bodyStarts.end(), va);
        return it != bodyStarts.end() ? *it : ~0ull;
    };

    const bool isX86 = (g.arch == "x86");   // PE32/x86 mutlak adres dalı (0.6.9 A-3)

    for (const graph::CgNode& fn : g.nodes) {
        if (fn.kind != graph::CgNodeKind::Func && fn.kind != graph::CgNodeKind::Export &&
            fn.kind != graph::CgNodeKind::Entry && fn.kind != graph::CgNodeKind::Unknown) continue;
        out.funcCount++;
        size_t off, maxLen;
        if (!am.Off(fn.va, off, maxLen)) continue;
        size_t len = fn.size ? std::min<size_t>(fn.size, maxLen) : maxLen;
        if (!fn.size) {
            const u64 nxt = nextStart(fn.va);
            if (nxt != ~0ull && nxt > fn.va) len = std::min<size_t>(len, (size_t)(nxt - fn.va));
        }
        if (len > kMaxBodyScan) len = kMaxBodyScan;
        if (len < 1) continue;
        out.codeBytes += len;

        size_t i = 0;
        while (i + 1 < len) {
            const u8 b = data[off + i];
            const u64 siteVa = fn.va + i;
            // cagri/tail komutlarini atla (yanlis-eslesme azaltma; CallGraph deseni)
            if (b == 0xE8 || b == 0xE9) {
                i += 5;
                continue;
            }
            if (b == 0xFF && i + 6 <= len) {
                const u8 modrm = data[off + i + 1];
                if (modrm == 0x15 || modrm == 0x25) { i += 6; continue; }
                i++;
                continue;
            }
            // dize referansi: (hedef VA, ilerleme) — mimariye gore komut deseni
            //   x64: lea/mov reg,[rip+d32] (REX-W) — RIP-goreci
            //   x86: push imm32 / mov eax,[abs] / lea-mov r32,[abs] — mutlak (0.6.9 A-3)
            u64 strTarget = 0;
            u32 strAdv = 0;
            if (isX86) {
                if (b == 0x68 && i + 5 <= len) {              // push imm32 (dize arg'lari klasigi)
                    u32 a; memcpy(&a, data + off + i + 1, 4);
                    strTarget = a; strAdv = 5;
                } else if (b == 0xA1 && i + 5 <= len) {       // mov eax,[abs]
                    u32 a; memcpy(&a, data + off + i + 1, 4);
                    strTarget = a; strAdv = 5;
                } else if ((b == 0x8D || b == 0x8B) && i + 6 <= len &&
                           (data[off + i + 1] & 0xC7) == 0x05) {   // lea/mov r32,[abs]
                    u32 a; memcpy(&a, data + off + i + 2, 4);
                    strTarget = a; strAdv = 6;
                }
            } else {
                const bool isLea = (b == 0x48 || b == 0x4C || b == 0x49) && data[off + i + 1] == 0x8D;
                const bool isMov = (b == 0x48 || b == 0x4C) && data[off + i + 1] == 0x8B;
                if ((isLea || isMov) && i + 7 <= len) {
                    const u8 modrm = data[off + i + 2];
                    if ((modrm & 0xC7) == 0x05) {
                        i32 rel; memcpy(&rel, data + off + i + 3, 4);
                        strTarget = siteVa + 7 + (u64)(i64)rel; strAdv = 7;
                    }
                }
            }
            if (strAdv) {
                auto it = vaToStr.find(strTarget);
                if (it == vaToStr.end() && am.IsDataRef(strTarget)) {
                    // fonksiyon icerisinde sabit diziler: dize havuzu
                    // yapisizliklarini yakala (bolum icerik dizesi okunabiliyorsa)
                    size_t toff, tmax;
                    if (am.Off(strTarget, toff, tmax)) {
                        bool wide = false;
                        std::string s;
                        if (ExtractStringAt(data, size, toff, s, wide) &&
                            out.strings.size() < kMaxXrefStrings) {
                            XrefString xs;
                            xs.va = strTarget;
                            xs.text = s.size() > kMaxTextKeep ? s.substr(0, kMaxTextKeep) : s;
                            xs.section = "";   // fonksiyon taramasindan bulunan sabit (bolum adi bilinmiyor)
                            xs.wide = wide;
                            vaToStr[strTarget] = (u32)out.strings.size();
                            out.strings.push_back(std::move(xs));
                            it = vaToStr.find(strTarget);
                        }
                    }
                }
                if (it != vaToStr.end()) {
                    AddRef(out.strings[it->second].refs, fn.va, fn.name, siteVa);
                }
                i += strAdv;
                continue;
            }
            i++;
        }
    }

    // 5) api ters indeksi:
    //    * PE IAT: kenar kind==2 (FF 15) -> hedef api node (slotVa)
    //    * ELF PLT: kenar kind==0/1 (E8/E9) -> hedef Plt node (node.apis[0])
    //      (PLT apilerinde slotVa=0 oldugu icin slot eslemesi kullanilamaz;
    //       plt node VA -> g.api indeksi haritasindan cozulur)
    std::unordered_map<u64, u32> slotToApi;       // PE IAT slotVa -> out.apis idx
    std::unordered_map<u64, u32> pltNodeToApi;    // ELF plt node va -> out.apis idx
    for (size_t ai = 0; ai < g.apis.size(); ai++) {
        const graph::CgApiRef& a = g.apis[ai];
        XrefApi xa;
        xa.dll = a.dll;
        xa.func = a.func;
        xa.via = a.via;
        xa.slotVa = a.slotVa;
        if (a.via == "IAT") slotToApi[a.slotVa] = (u32)out.apis.size();
        out.apis.push_back(std::move(xa));
    }
    for (const graph::CgNode& n : g.nodes) {
        if (n.kind != graph::CgNodeKind::Plt || n.apis.empty()) continue;
        for (const u32 ai : n.apis) {
            if (ai < g.apis.size() && g.apis[ai].via == "PLT") pltNodeToApi[n.va] = ai;
        }
    }
    for (const graph::CgEdge& e : g.edges) {
        if (e.from >= g.nodes.size() || e.to >= g.nodes.size()) continue;
        u32 apiIdx = ~0u;
        if (e.kind == 2) {
            auto it = slotToApi.find(g.nodes[e.to].va);
            if (it != slotToApi.end()) apiIdx = it->second;
        } else if (e.kind == 0 || e.kind == 1) {
            const graph::CgNode& to = g.nodes[e.to];
            if (to.kind == graph::CgNodeKind::Plt) {
                auto it = pltNodeToApi.find(to.va);
                if (it != pltNodeToApi.end()) apiIdx = it->second;
            }
        }
        if (apiIdx == ~0u || apiIdx >= out.apis.size()) continue;
        const graph::CgNode& fn = g.nodes[e.from];
        AddRef(out.apis[apiIdx].refs, fn.va, fn.name, e.site);
    }

    return true;
}

// ---------------------------------------------------------------------------
// Query: case-insensitive alt-dize sorgusu (dize + api adlari)
// ---------------------------------------------------------------------------
void Xref::Query(const XrefTable& t, const std::string& q,
                 std::vector<XrefHit>& strHits, std::vector<XrefHit>& apiHits,
                 size_t strCap, size_t apiCap) {
    strHits.clear();
    apiHits.clear();
    for (const XrefString& s : t.strings) {
        if (strHits.size() >= strCap) break;
        if (!ContainsCI(s.text, q)) continue;
        XrefHit h;
        h.isApi = false;
        h.va = s.va;
        h.label = s.text;
        h.section = s.section;
        h.refs = s.refs;
        strHits.push_back(std::move(h));
    }
    for (const XrefApi& a : t.apis) {
        if (apiHits.size() >= apiCap) break;
        const std::string name = a.dll.empty() ? a.func : a.dll + "!" + a.func;
        if (!ContainsCI(name, q)) continue;
        XrefHit h;
        h.isApi = true;
        h.va = a.slotVa;
        h.label = name;
        h.section = a.via;
        h.refs = a.refs;
        apiHits.push_back(std::move(h));
    }
}

// ---------------------------------------------------------------------------
// ciktilar
// ---------------------------------------------------------------------------
std::string Xref::BuildTxt(const XrefTable& t) {
    std::ostringstream o;
    o << "=== DumperPro - String/API Xref (ters indeks) ===\n";
    o << "Dosya      : " << t.file << "\n";
    o << "Format     : " << t.format << " | arch: " << t.arch << "\n";
    o << "ImageBase  : " << Hex64(t.imageBase) << " | Entry: " << Hex64(t.entryVa) << "\n";
    o << "Fonksiyon  : " << t.funcCount << " | Dize: " << t.strings.size()
      << " | Api: " << t.apis.size() << "\n";
    o << "Tarama     : veri " << str::HumanSize(t.dataBytes) << " | kod "
      << str::HumanSize(t.codeBytes) << "\n";
    if (t.truncated) o << "[UYARI] dize havuzu kepeni asildi (tam degil)\n";
    o << "\n--- DIZELER (va | bolum | metin | referans veren fonksiyonlar) ---\n";
    size_t refed = 0;
    for (const XrefString& s : t.strings) {
        if (!s.refs.empty()) refed++;
        o << Hex64(s.va) << "  [" << s.section << "]  \""
          << s.text << "\"";
        if (s.wide) o << " (utf16)";
        o << "  <" << StringCategory(s.text) << ">\n";
        for (const XrefFuncRef& r : s.refs) {
            o << "    <- " << r.name << " @ " << Hex64(r.va);
            for (const u64 site : r.sites) o << " site:" << Hex64(site);
            o << "\n";
        }
    }
    o << "\nDize ozeti: " << t.strings.size() << " dize, " << refed
      << " tanesi fonksiyon tarafindan referans ediliyor\n";
    o << "\n--- API'LER (dll!func | via/slot | cagiran fonksiyonlar) ---\n";
    for (const XrefApi& a : t.apis) {
        const std::string name = a.dll.empty() ? a.func : a.dll + "!" + a.func;
        o << name << "  (" << a.via << " slot " << Hex64(a.slotVa) << ")\n";
        for (const XrefFuncRef& r : a.refs) {
            o << "    <- " << r.name << " @ " << Hex64(r.va);
            for (const u64 site : r.sites) o << " site:" << Hex64(site);
            o << "\n";
        }
    }
    o << "\nApi ozeti: " << t.apis.size() << " api, "
      << std::count_if(t.apis.begin(), t.apis.end(),
                       [](const XrefApi& a) { return !a.refs.empty(); })
      << " tanesi cagriliyor\n";
    return o.str();
}

std::string Xref::BuildTxtQuery(const std::vector<XrefHit>& strHits,
                                const std::vector<XrefHit>& apiHits,
                                const XrefTable& t, const std::string& q) {
    std::ostringstream o;
    o << "=== DumperPro - Xref Sorgu ===\n";
    o << "Dosya      : " << t.file << "\n";
    o << "Sorgu      : \"" << q << "\"\n";
    o << "Dize hit   : " << strHits.size() << " | Api hit: " << apiHits.size() << "\n\n";
    o << "--- DIZE HIT'LERI ---\n";
    for (const XrefHit& h : strHits) {
        o << Hex64(h.va) << "  [" << h.section << "]  \"" << h.label << "\"\n";
        for (const XrefFuncRef& r : h.refs) {
            o << "    <- " << r.name << " @ " << Hex64(r.va);
            for (const u64 site : r.sites) o << " site:" << Hex64(site);
            o << "\n";
        }
    }
    if (strHits.empty()) o << "(eslesme yok)\n";
    o << "\n--- API HIT'LERI ---\n";
    for (const XrefHit& h : apiHits) {
        o << h.label << "  (" << h.section << " slot " << Hex64(h.va) << ")\n";
        for (const XrefFuncRef& r : h.refs) {
            o << "    <- " << r.name << " @ " << Hex64(r.va);
            for (const u64 site : r.sites) o << " site:" << Hex64(site);
            o << "\n";
        }
    }
    if (apiHits.empty()) o << "(eslesme yok)\n";
    return o.str();
}

std::string Xref::BuildJson(const XrefTable& t) {
    std::ostringstream o;
    o << "{\"format\":\"dumperpro-xref\",\"version\":1"
      << ",\"file\":\"" << JsonEscape(t.file) << "\""
      << ",\"arch\":\"" << JsonEscape(t.arch) << "\""
      << ",\"imageBase\":\"" << Hex64(t.imageBase) << "\""
      << ",\"entryVa\":\"" << Hex64(t.entryVa) << "\""
      << ",\"truncated\":" << (t.truncated ? "true" : "false")
      << ",\"counts\":{\"functions\":" << t.funcCount
      << ",\"strings\":" << t.strings.size()
      << ",\"apis\":" << t.apis.size()
      << ",\"dataBytes\":" << t.dataBytes
      << ",\"codeBytes\":" << t.codeBytes << "}"
      << ",\"strings\":[";
    for (size_t i = 0; i < t.strings.size(); i++) {
        const XrefString& s = t.strings[i];
        if (i) o << ",";
        o << "{\"va\":\"" << Hex64(s.va) << "\""
          << ",\"text\":\"" << JsonEscape(s.text) << "\""
          << ",\"section\":\"" << JsonEscape(s.section) << "\""
          << ",\"wide\":" << (s.wide ? "true" : "false")
          << ",\"refs\":[";
        for (size_t j = 0; j < s.refs.size(); j++) {
            const XrefFuncRef& r = s.refs[j];
            if (j) o << ",";
            o << "{\"name\":\"" << JsonEscape(r.name) << "\""
              << ",\"va\":\"" << Hex64(r.va) << "\""
              << ",\"sites\":[";
            for (size_t k = 0; k < r.sites.size(); k++) {
                if (k) o << ",";
                o << "\"" << Hex64(r.sites[k]) << "\"";
            }
            o << "]}";
        }
        o << "]}";
    }
    o << "],\"apis\":[";
    for (size_t i = 0; i < t.apis.size(); i++) {
        const XrefApi& a = t.apis[i];
        if (i) o << ",";
        const std::string name = a.dll.empty() ? a.func : a.dll + "!" + a.func;
        o << "{\"name\":\"" << JsonEscape(name) << "\""
          << ",\"dll\":\"" << JsonEscape(a.dll) << "\""
          << ",\"func\":\"" << JsonEscape(a.func) << "\""
          << ",\"via\":\"" << a.via << "\""
          << ",\"slotVa\":\"" << Hex64(a.slotVa) << "\""
          << ",\"refs\":[";
        for (size_t j = 0; j < a.refs.size(); j++) {
            const XrefFuncRef& r = a.refs[j];
            if (j) o << ",";
            o << "{\"name\":\"" << JsonEscape(r.name) << "\""
              << ",\"va\":\"" << Hex64(r.va) << "\""
              << ",\"sites\":[";
            for (size_t k = 0; k < r.sites.size(); k++) {
                if (k) o << ",";
                o << "\"" << Hex64(r.sites[k]) << "\"";
            }
            o << "]}";
        }
        o << "]}";
    }
    o << "]}";
    return o.str();
}

std::string Xref::BuildCsv(const XrefTable& t) {
    std::ostringstream o;
    o << "type,va,label,section_or_via,ref_func,ref_func_va,site\n";
    size_t rows = 0;
    for (const XrefString& s : t.strings) {
        if (rows >= kMaxCsvRows) break;
        if (s.refs.empty()) {
            o << "string," << Hex64(s.va) << ",\"" << JsonEscape(s.text) << "\","
              << s.section << ",,,\n";
            rows++;
            continue;
        }
        for (const XrefFuncRef& r : s.refs) {
            for (const u64 site : r.sites) {
                if (rows >= kMaxCsvRows) break;
                o << "string," << Hex64(s.va) << ",\"" << JsonEscape(s.text) << "\","
                  << s.section << "," << r.name << "," << Hex64(r.va) << ","
                  << Hex64(site) << "\n";
                rows++;
            }
        }
    }
    for (const XrefApi& a : t.apis) {
        if (rows >= kMaxCsvRows) break;
        const std::string name = a.dll.empty() ? a.func : a.dll + "!" + a.func;
        if (a.refs.empty()) {
            o << "api,," << name << "," << a.via << ",,,\n";
            rows++;
            continue;
        }
        for (const XrefFuncRef& r : a.refs) {
            for (const u64 site : r.sites) {
                if (rows >= kMaxCsvRows) break;
                o << "api," << Hex64(a.slotVa) << "," << name << "," << a.via << ","
                  << r.name << "," << Hex64(r.va) << "," << Hex64(site) << "\n";
                rows++;
            }
        }
    }
    return o.str();
}

} // namespace xref
} // namespace dumper
