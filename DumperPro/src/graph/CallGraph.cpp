// ============================================================================
// DumperPro - CallGraph.cpp
// Cagri grafigi + akis izi motoru (0.6.6). Detay: CallGraph.h
// ============================================================================
#include "CallGraph.h"
#include "../file/UniFormat.h"
#include "../utils/StrUtil.h"

#include <sstream>
#include <iomanip>
#include <unordered_map>

namespace dumper {
namespace graph {

// ---------------------------------------------------------------------------
// sabitler
// ---------------------------------------------------------------------------
static constexpr size_t kMaxEdges = 20000;        // kenar kepeni
static constexpr size_t kMaxApisPerNode = 16;     // dugum basina api ref
static constexpr size_t kMaxStrsPerNode = 8;      // dugum basina dize ref
static constexpr size_t kMaxStrings = 4096;       // toplam dize ref
static constexpr size_t kMaxStrScan = 256;        // dize okuma bayt ustu
static constexpr u32 kMaxBodyScan = 1u << 20;     // fonk. govde tarama kepeni (1 MiB)
static constexpr size_t kMaxDynSym = 16384;       // ELF dynsym girdi kepeni
static constexpr size_t kMaxRelaPlt = 16384;      // .rela.plt girdi kepeni
static constexpr u32 kComputeDensity = 30;        // hits*1000/size egiği (compute)

// ---------------------------------------------------------------------------
// yardimcilar
// ---------------------------------------------------------------------------
static std::string Hex64(u64 v) {
    char b[24];
    snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
    return b;
}

// LE okumalar (A-6 DEX yuruyusu; host-endian bagimsiz)
static u16 CgRd16(const u8* p) { return (u16)(p[0] | (p[1] << 8)); }
static u32 CgRd32(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04X", c); out += b; }
                else out += (char)c;
        }
    }
    return out;
}

// api anahtar kelime -> Turkce kategori (substring, case-insensitive)
static const char* ApiCategory(const std::string& funcLower) {
    static const struct { const char* key; const char* label; } kCats[] = {
        {"createfile", "dosya IO"}, {"readfile", "dosya IO"}, {"writefile", "dosya IO"},
        {"fopen", "dosya IO"}, {"fclose", "dosya IO"}, {"fread", "dosya IO"}, {"fwrite", "dosya IO"},
        {"open", "dosya IO"}, {"close", "dosya IO"}, {"stat", "dosya IO"}, {"mkdir", "dizin islemi"}, {"opendir", "dizin islemi"},
        {"regopenkey", "registry erisimi"}, {"regqueryvalue", "registry erisimi"}, {"regsetvalue", "registry erisimi"},
        {"virtualalloc", "bellek islemleri"}, {"virtualprotect", "bellek islemleri"}, {"virtualquery", "bellek islemleri"},
        {"heapalloc", "bellek islemleri"}, {"mmap", "bellek islemleri"}, {"mprotect", "bellek islemleri"},
        {"malloc", "bellek islemleri"}, {"free", "bellek islemleri"},
        {"loadlibrary", "modul yukleme"}, {"getprocaddress", "modul yukleme"}, {"getmodulehandle", "modul yukleme"},
        {"dlopen", "modul yukleme"}, {"dlsym", "modul yukleme"},
        {"socket", "ag islemleri"}, {"connect", "ag islemleri"}, {"send", "ag islemleri"}, {"recv", "ag islemleri"},
        {"wsastartup", "ag islemleri"}, {"getaddrinfo", "ag islemleri"}, {"inet", "ag islemleri"},
        {"createprocess", "surec olusturma"}, {"execve", "surec olusturma"}, {"fork", "surec olusturma"},
        {"createthread", "surec olusturma"}, {"pthread_create", "surec olusturma"},
        {"messagebox", "kullanici arayuzu"}, {"showwindow", "kullanici arayuzu"},
        {"sleep", "senkronizasyon"}, {"waitfor", "senkronizasyon"}, {"entercriticalsection", "senkronizasyon"},
        {"mutex", "senkronizasyon"},
        {"exitprocess", "program kapanisi"}, {"terminateprocess", "program kapanisi"},
        {"exit", "program kapanisi"}, {"abort", "program kapanisi"},
        {"getsystemtime", "zaman"}, {"queryperformance", "zaman"}, {"clock", "zaman"},
    };
    for (const auto& c : kCats) {
        if (funcLower.find(c.key) != std::string::npos) return c.label;
    }
    return "api cagrisi";
}

static bool IsExitApi(const std::string& funcLower) {
    return funcLower.find("exitprocess") != std::string::npos ||
           funcLower.find("terminateprocess") != std::string::npos ||
           funcLower.find("abort") != std::string::npos ||
           // "exit" prefix'i "_exit"/"exit" yakalar; yanlis pozitif: "sexit" gibi nadir adlar
           funcLower.rfind("exit", 0) == 0;
}

// dize kategorisi (Turkce)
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

// adresten dize cikarma: ASCII (printable >= 4) veya UTF-16LE (>= 4 karakter)
static bool ExtractStringAt(const u8* d, size_t sz, size_t off, std::string& out) {
    if (off >= sz) return false;
    // UTF-16LE denemesi: p,0,p,0... desen
    {
        std::string w;
        size_t p = off;
        while (p + 1 < sz && w.size() < 40) {
            const u8 c = d[p], z = d[p + 1];
            if (z != 0 || c < 0x20 || (c >= 0x7F && c < 0xA0)) break;
            w += (char)c;
            p += 2;
        }
        if (w.size() >= 4) { out = w; return true; }
    }
    // ASCII denemesi
    {
        std::string a;
        size_t p = off;
        while (p < sz && a.size() < 80) {
            const u8 c = d[p];
            if (c == '\0') break;
            if (c < 0x20 && c != '\t') break;
            if (c >= 0x7F && c < 0xA0) break;   // garantisiz high byte
            a += (char)c;
            p++;
        }
        if (a.size() >= 4) { out = a; return true; }
    }
    return false;
}

// ---------------------------------------------------------------------------
// adres uzayi soyutlamasi (va -> dosya ofseti; bolum denetimleri)
// ---------------------------------------------------------------------------
struct AddrMap {
    const PEFile* pe = nullptr;
    const ElfInfo* elf = nullptr;
    const u8* data = nullptr;
    size_t sz = 0;
    u64 imgBase = 0;
    u64 spanHi = 0;          // gecerli va ust siniri

    // va -> (dosya ofseti, en fazla kac bayt okunabilir)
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

    // dize referansi hedefi mi: okunabilir ama calistirilamaz bolum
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

// ---------------------------------------------------------------------------
// Build: fonksiyon keşfi + kenar taramasi
// ---------------------------------------------------------------------------
bool CallGraph::Build(const u8* data, size_t size, size_t maxNodes, CgGraph& out) {
    const std::string fileKeep = out.file;   // cagiran dosya adini koru
    out = CgGraph{};
    out.file = fileKeep;
    if (!data || !size) { out.err = "bos giris"; return false; }
    if (maxNodes < 16) maxNodes = 16;

    AddrMap am;
    am.data = data;
    am.sz = size;

    std::unordered_map<u64, u32> vaToIdx;    // node va -> idx (api node'lari dahil)
    std::unordered_map<u64, u32> iatSlotToApi;   // IAT slot RVA -> apis idx (PE)
    std::unordered_map<u64, u32> pltGotToSym;    // GOT va -> dynsym idx (ELF)
    std::vector<std::string> dynSymNames;        // ELF dynsym idx -> ad

    // ---- PE yolu -------------------------------------------------------------
    PEFile pe;
    const bool isPe = pe.Parse(data, size, false);
    if (isPe) {
        am.pe = &pe;
        am.imgBase = pe.ImageBase();
        am.spanHi = am.imgBase + (pe.SizeOfImage() ? pe.SizeOfImage() : size);
        out.imageBase = am.imgBase;
        const bool isX86 = !pe.IsPe32Plus();          // 0x10B = PE32 x86 (0.6.9 A-3)
        out.arch = isX86 ? "x86" : "x64";
        out.file = "";

        struct Range { u64 rva, end; };
        std::vector<Range> funcs;
        bool usedPdata = false;

        // .pdata exception directory (x64 kesin fonksiyon sinirlari)
        const u32 pdRva = pe.DataDirRva(3), pdSize = pe.DataDirSize(3);
        if (pdRva && pdSize >= 12) {
            const u32 pdOff = pe.RvaToOffset(pdRva);
            if (pdOff != 0xFFFFFFFFu) {
                const u32 count = pdSize / 12;
                for (u32 i = 0; i < count; i++) {
                    const size_t eo = (size_t)pdOff + i * 12;
                    if (eo + 12 > size) break;
                    const u32 b = *(const u32*)(data + eo);
                    const u32 e = *(const u32*)(data + eo + 4);
                    if (b >= e || e > pe.SizeOfImage()) continue;
                    if (e - b > kMaxBodyScan) continue;
                    funcs.push_back({b, e});
                }
                if (!funcs.empty()) { usedPdata = true; }
            }
        }
        if (!usedPdata) {
            // exec bolumlerde E8 rel32 hedef taramasi (sinir keşfi yaklasimi)
            u32 swept = 0;
            for (u32 pass = 0; pass < 2 && !swept; pass++) {
                for (const PESection& s : pe.Sections()) {
                    if (pass == 0 && !s.exec) continue;
                    u32 span = s.vs ? s.vs : s.rawSize;
                    if (span > s.rawSize) span = s.rawSize;
                    const u32 off = pe.RvaToOffset(s.va);
                    if (off == 0xFFFFFFFFu || !span) continue;
                    if ((u64)off + span > size) span = (u32)(size - off);
                    for (u32 p = 0; p + 5 <= span; p++) {
                        if (data[off + p] != 0xE8) continue;
                        i32 rel; memcpy(&rel, data + off + p + 1, 4);
                        const u64 target = (u64)s.va + p + 5 + (u64)(i64)rel;
                        if (target >= pe.SizeOfImage()) continue;
                        funcs.push_back({target, 0});
                        swept++;
                    }
                }
            }
        }

        // sirala + dedup + sinir coz
        std::sort(funcs.begin(), funcs.end(), [](const Range& a, const Range& b) { return a.rva < b.rva; });
        funcs.erase(std::unique(funcs.begin(), funcs.end(),
                      [](const Range& a, const Range& b) { return a.rva == b.rva; }), funcs.end());
        for (size_t i = 0; i < funcs.size(); i++) {
            Range& f = funcs[i];
            if (f.end == 0 || f.end <= f.rva)
                f.end = (i + 1 < funcs.size()) ? funcs[i + 1].rva : pe.SizeOfImage();
        }

        out.format = usedPdata
            ? std::string("PE ") + (isX86 ? "x86" : "x64") + " (.pdata, " + std::to_string(funcs.size()) + " fonksiyon)"
            : std::string("PE ") + (isX86 ? "x86" : "x64") + " (E8 taramasi, " + std::to_string(funcs.size()) + " fonksiyon)";

        // export adi esleme
        std::unordered_map<u32, std::string> exportName;
        for (const ExportEntry& e : pe.Exports()) {
            if (!exportName.count(e.rva)) exportName[e.rva] = e.name;
        }

        // dugumler (cap: maxNodes)
        auto addNode = [&](u64 rva, u32 sz, CgNodeKind kind, const std::string& name,
                           const std::string& sec) -> u32 {
            const u64 va = am.imgBase + rva;
            auto it = vaToIdx.find(va);
            if (it != vaToIdx.end()) {
                CgNode& n = out.nodes[it->second];
                if (kind == CgNodeKind::Entry) n.kind = CgNodeKind::Entry;
                else if (kind == CgNodeKind::Export && n.kind == CgNodeKind::Func) n.kind = CgNodeKind::Export;
                if (sz && !n.size) n.size = sz;
                if (!name.empty() && (n.name.rfind("sub_", 0) == 0 || n.name.rfind("loc_", 0) == 0)) n.name = name;
                return it->second;
            }
            if (out.nodes.size() >= maxNodes) { out.truncated = true; return ~0u; }
            CgNode n;
            n.va = va;
            n.rva = (u32)rva;
            n.size = sz;
            n.kind = kind;
            n.name = name.empty() ? (kind == CgNodeKind::Unknown ? "loc_" + Hex64(rva).substr(2) : "sub_" + Hex64(rva).substr(2)) : name;
            n.section = sec;
            const u32 idx = (u32)out.nodes.size();
            vaToIdx[va] = idx;
            out.nodes.push_back(std::move(n));
            return idx;
        };

        for (const Range& f : funcs) {
            const PESection* sec = pe.SectionAtRva((u32)f.rva);
            const std::string secName = sec ? sec->name : "";
            auto en = exportName.find((u32)f.rva);
            addNode(f.rva, (u32)(f.end - f.rva),
                    en != exportName.end() ? CgNodeKind::Export : CgNodeKind::Func,
                    en != exportName.end() ? en->second : "", secName);
        }

        // entry dugumu
        if (pe.EntryPointRva()) {
            const PESection* sec = pe.SectionAtRva(pe.EntryPointRva());
            const u32 idx = addNode(pe.EntryPointRva(), 0, CgNodeKind::Entry, "<entry>",
                                    sec ? sec->name : "");
            out.entryIdx = idx;
        }

        // IAT api dugumleri + slot esleme
        for (const PEImportDll& dll : pe.Imports()) {
            const size_t n = std::min(dll.funcs.size(), dll.iatRvas.size());
            for (size_t i = 0; i < n; i++) {
                CgApiRef api;
                api.dll = dll.dllName;
                api.func = dll.funcs[i];
                api.via = "IAT";
                api.slotVa = am.imgBase + dll.iatRvas[i];
                const u32 apiIdx = (u32)out.apis.size();
                out.apis.push_back(std::move(api));
                iatSlotToApi[dll.iatRvas[i]] = apiIdx;

                // api icin sentetik dugum ("dll!func", kind Api)
                const u64 slotVa = api.slotVa;
                if (!vaToIdx.count(slotVa) && out.nodes.size() < maxNodes) {
                    CgNode an;
                    an.va = slotVa;
                    an.rva = dll.iatRvas[i];
                    an.kind = CgNodeKind::Api;
                    an.name = dll.dllName + "!" + dll.funcs[i];
                    an.section = "IAT";
                    vaToIdx[slotVa] = (u32)out.nodes.size();
                    out.nodes.push_back(std::move(an));
                }
            }
        }

        // TLS callback'leri (akis izi "baslangic-oncesi")
        for (const PETlsCallback& cb : pe.TlsCallbacks()) out.tlsCallbacks.push_back(cb.va);

        // govde-siniri yardimci: boyut 0 olan dugumler (entry/unknown) sonraki
        // fonksiyon baslangicina keklenir - aksi halde dosyanin kalanini tarar.
        // Not: tarama sirasinda yaratilan unknown'lar listeye sonradan girer
        // (binfold sweep ile ayni yaklasim siniri).
        std::vector<u64> bodyStarts;
        for (const CgNode& n : out.nodes) {
            if (n.kind == CgNodeKind::Api || n.kind == CgNodeKind::Plt) continue;
            bodyStarts.push_back(n.va);
        }
        std::sort(bodyStarts.begin(), bodyStarts.end());
        auto nextStart = [&bodyStarts](u64 va) -> u64 {
            auto it = std::upper_bound(bodyStarts.begin(), bodyStarts.end(), va);
            return it != bodyStarts.end() ? *it : ~0ull;
        };

        // ---- PE kenar taramasi ----
        // DIKKAT: addNode() tarama sirasinda out.nodes'i buyutebilir ->
        // indeks tabanli dongu zorunlu (range-for realloc'ta UB yapar).
        for (size_t ni = 0; ni < out.nodes.size(); ni++) {
            const CgNode& fn = out.nodes[ni];
            if (fn.kind != CgNodeKind::Func && fn.kind != CgNodeKind::Export &&
                fn.kind != CgNodeKind::Entry && fn.kind != CgNodeKind::Unknown) continue;
            const u32 selfIdx = ni;
            size_t off, maxLen;
            if (!am.Off(fn.va, off, maxLen)) continue;
            size_t len = fn.size ? std::min<size_t>(fn.size, maxLen) : maxLen;
            if (!fn.size) {
                const u64 nxt = nextStart(fn.va);
                if (nxt != ~0ull && nxt > fn.va) len = std::min<size_t>(len, (size_t)(nxt - fn.va));
            }
            if (len > kMaxBodyScan) len = kMaxBodyScan;
            if (len < 1) continue;

            const u64 funcVa = fn.va;
            const u64 funcEnd = funcVa + len;
            size_t i = 0;
            while (i + 1 < len && out.edges.size() < kMaxEdges) {
                const u8 b = data[off + i];
                const u64 siteVa = funcVa + i;
                if (b == 0xE8 && i + 5 <= len) {
                    i32 rel; memcpy(&rel, data + off + i + 1, 4);
                    const u64 target = siteVa + 5 + (u64)(i64)rel;
                    u32 ti;
                    auto it = vaToIdx.find(target);
                    if (it != vaToIdx.end()) ti = it->second;
                    else if (target >= am.imgBase && target < am.spanHi && out.nodes.size() < maxNodes) {
                        ti = addNode(target - am.imgBase, 0, CgNodeKind::Unknown, "", "");
                    } else ti = ~0u;
                    if (ti != ~0u) {
                        CgEdge e; e.from = selfIdx; e.to = ti; e.kind = 0; e.site = siteVa;
                        out.edges.push_back(e);
                        out.nodes[selfIdx].callsOut++;
                        out.nodes[ti].xrefsIn++;
                    }
                    i += 5;
                    continue;
                }
                if (b == 0xE9 && i + 5 <= len) {
                    i32 rel; memcpy(&rel, data + off + i + 1, 4);
                    const u64 target = siteVa + 5 + (u64)(i64)rel;
                    if (target < funcVa || target >= funcEnd) {   // disa tail-call
                        u32 ti;
                        auto it = vaToIdx.find(target);
                        if (it != vaToIdx.end()) ti = it->second;
                        else if (target >= am.imgBase && target < am.spanHi && out.nodes.size() < maxNodes) {
                            ti = addNode(target - am.imgBase, 0, CgNodeKind::Unknown, "", "");
                        } else ti = ~0u;
                        if (ti != ~0u) {
                            CgEdge e; e.from = selfIdx; e.to = ti; e.kind = 1; e.site = siteVa;
                            out.edges.push_back(e);
                            out.nodes[selfIdx].callsOut++;
                            out.nodes[ti].xrefsIn++;
                        }
                    }
                    i += 5;
                    continue;
                }
                if (b == 0xFF && i + 6 <= len) {
                    const u8 modrm = data[off + i + 1];
                    if (modrm == 0x15 || modrm == 0x25) {         // call/jmp [rip+d32] (x64) | [abs] (x86)
                        u64 slotVa;
                        if (isX86) {
                            // 32-bit modda FF 15 <disp32> mutlak adrestir (RIP-goreci degil)
                            u32 abs32; memcpy(&abs32, data + off + i + 2, 4);
                            slotVa = abs32;
                        } else {
                            i32 rel; memcpy(&rel, data + off + i + 2, 4);
                            slotVa = siteVa + 6 + (u64)(i64)rel;
                        }
                        auto sit = iatSlotToApi.find((u32)(slotVa - am.imgBase));
                        if (sit != iatSlotToApi.end()) {
                            const u32 apiIdx = sit->second;
                            CgNode& fn2 = out.nodes[selfIdx];
                            if (fn2.apis.size() < kMaxApisPerNode &&
                                std::find(fn2.apis.begin(), fn2.apis.end(), apiIdx) == fn2.apis.end()) {
                                fn2.apis.push_back(apiIdx);
                            }
                            auto nit = vaToIdx.find(slotVa);
                            if (nit != vaToIdx.end()) {
                                CgEdge e; e.from = selfIdx; e.to = nit->second; e.kind = 2; e.site = siteVa;
                                out.edges.push_back(e);
                                out.nodes[nit->second].xrefsIn++;
                            }
                        }
                        i += 6;
                        continue;
                    }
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
                    if (am.IsDataRef(strTarget)) {
                        size_t toff, tmax;
                        if (am.Off(strTarget, toff, tmax)) {
                            std::string s;
                            if (ExtractStringAt(data, size, toff, s) && out.strings.size() < kMaxStrings) {
                                CgNode& fn2 = out.nodes[selfIdx];
                                bool dup = false;
                                for (u32 si : fn2.strs) {
                                    if (out.strings[si].text == s) { dup = true; break; }
                                }
                                if (!dup && fn2.strs.size() < kMaxStrsPerNode) {
                                    CgStrRef sr; sr.va = strTarget; sr.text = s;
                                    fn2.strs.push_back((u32)out.strings.size());
                                    out.strings.push_back(std::move(sr));
                                }
                            }
                        }
                    }
                    i += strAdv;
                    continue;
                }
                // tahmini aritmetik opcode sayaci (heuristic: displacement'ta yanlis eslesme olabilir)
                if (b == 0x69 || b == 0x6B || b == 0xF7 || b == 0xC1 || b == 0xD1 || b == 0xD3) {
                    out.nodes[selfIdx].computeHits++;
                }
                i++;
            }
        }
        return true;
    }

    // ---- ELF yolu --------------------------------------------------------------
    ElfInfo elf;
    if (!UniFormat::ParseElf(data, size, elf) || !elf.valid) {
        out.err = "desteklenmeyen format (PE x86/x64 veya ELF64 bekleniyor)";
        return false;
    }
    am.elf = &elf;
    am.spanHi = 0;
    for (const ElfSection& s : elf.sections) {
        if (s.alloc && s.size) am.spanHi = std::max<u64>(am.spanHi, s.addr + s.size);
    }
    out.arch = elf.machine;
    const bool x86_64 = (elf.bits == 64 && elf.endian == "LE" && elf.machine == "x86-64");

    // dynsym (manul: indeks -> ad eslemesi PLT cozumu icin gerekli)
    struct Sym { std::string name; u64 value; u64 size; };
    std::vector<Sym> syms;
    {
        const ElfSection* symSec = nullptr, *strSec = nullptr;
        for (const ElfSection& s : elf.sections) {
            if (s.typeName == "DYNSYM") symSec = &s;
            if (s.name == ".dynstr") strSec = &s;
        }
        if (symSec && strSec && elf.bits == 64 && elf.endian == "LE" &&
            symSec->offset + symSec->size <= size && strSec->offset + strSec->size <= size) {
            const size_t ents = std::min<size_t>(symSec->size / 24, kMaxDynSym);
            for (size_t i = 0; i < ents; i++) {
                const size_t eo = (size_t)symSec->offset + i * 24;
                const u32 stName  = *(const u32*)(data + eo);
                const u8  stInfo  = data[eo + 4];
                const u64 stValue = *(const u64*)(data + eo + 8);
                const u64 stSize  = *(const u64*)(data + eo + 16);
                Sym s;
                if (stName < strSec->size) {
                    const size_t no = (size_t)strSec->offset + stName;
                    s.name.assign((const char*)(data + no), strnlen((const char*)(data + no), strSec->size - stName));
                }
                s.value = stValue;
                s.size = stSize;
                if ((stInfo & 0xF) == 2 /*STT_FUNC*/ && stValue) syms.push_back(std::move(s));
                dynSymNames.push_back(std::string());   // placeholder, asagida tekrar doldurulur
            }
            // tum dynsym adlari (PLT cozumu FUNC olmayan semboller gerekmez ama indeks hizasi sart)
            dynSymNames.clear();
            for (size_t i = 0; i < ents; i++) {
                const size_t eo = (size_t)symSec->offset + i * 24;
                const u32 stName = *(const u32*)(data + eo);
                if (stName < strSec->size) {
                    const size_t no = (size_t)strSec->offset + stName;
                    dynSymNames.push_back(std::string((const char*)(data + no),
                                            strnlen((const char*)(data + no), strSec->size - stName)));
                } else dynSymNames.push_back("");
            }
        }
    }

    // PLT cozumu: .plt (veya .plt.sec) girdilerindeki jmp *GOT hedefini
    // .rela.plt r_offset eslemesiyle dynsym adina bagla
    if (x86_64) {
        const ElfSection* pltSec = nullptr;
        for (const ElfSection& s : elf.sections) {
            if (s.name == ".plt" || s.name == ".plt.sec") { if (!pltSec) pltSec = &s; }
        }
        const ElfSection* relaSec = nullptr;
        for (const ElfSection& s : elf.sections) {
            if (s.name == ".rela.plt") { relaSec = &s; break; }
        }
        if (relaSec && relaSec->offset + relaSec->size <= size) {
            const size_t ents = std::min<size_t>(relaSec->size / 24, kMaxRelaPlt);
            for (size_t i = 0; i < ents; i++) {
                const size_t ro = (size_t)relaSec->offset + i * 24;
                const u64 rOffset = *(const u64*)(data + ro);
                const u64 rInfo   = *(const u64*)(data + ro + 8);
                pltGotToSym[rOffset] = (u32)(rInfo >> 32);
            }
        }
        if (pltSec && !pltGotToSym.empty() && pltSec->offset + pltSec->size <= size) {
            const size_t ents = pltSec->size / 16;
            for (size_t i = 0; i < ents; i++) {
                const u64 entryVa = pltSec->addr + i * 16;
                const size_t eo = (size_t)pltSec->offset + i * 16;
                // ilk 8 bayt icinde FF 25 disp32 ara (PLT0 ve endbr64 on ekleri atlanir)
                bool found = false;
                for (int k = 0; k + 6 <= 10 && !found; k++) {
                    if (data[eo + k] == 0xFF && data[eo + k + 1] == 0x25) {
                        i32 rel; memcpy(&rel, data + eo + k + 2, 4);
                        const u64 gotVa = entryVa + k + 6 + (u64)(i64)rel;
                        auto sit = pltGotToSym.find(gotVa);
                        if (sit != pltGotToSym.end() && sit->second < dynSymNames.size()) {
                            const std::string symName = dynSymNames[sit->second];   // move ONCESI yakala
                            CgApiRef api;
                            api.func = symName;
                            api.via = "PLT";
                            const u32 apiIdx = (u32)out.apis.size();
                            out.apis.push_back(std::move(api));
                            if (out.nodes.size() < maxNodes) {
                                CgNode n;
                                n.va = entryVa;
                                n.rva = (u32)entryVa;
                                n.size = 16;
                                n.kind = CgNodeKind::Plt;
                                n.name = "plt:" + symName;
                                n.section = pltSec->name;
                                n.apis.push_back(apiIdx);   // dugum detayinda api ref gorunsun
                                vaToIdx[entryVa] = (u32)out.nodes.size();
                                out.nodes.push_back(std::move(n));
                            }
                        }
                        found = true;
                    }
                }
            }
        }
    }

    // fonksiyon dugumleri: dynsym FUNC'lar; hepsi yoksa (stripped) E8 taramasi
    auto elfAddNode = [&](u64 va, u32 sz, CgNodeKind kind, const std::string& name,
                          const std::string& sec) -> u32 {
        auto it = vaToIdx.find(va);
        if (it != vaToIdx.end()) {
            if (kind == CgNodeKind::Entry) out.nodes[it->second].kind = CgNodeKind::Entry;
            return it->second;
        }
        if (out.nodes.size() >= maxNodes) { out.truncated = true; return ~0u; }
        CgNode n;
        n.va = va;
        n.rva = (u32)va;
        n.size = sz;
        n.kind = kind;
        n.name = name.empty() ? ("sub_" + Hex64(va).substr(2)) : name;
        n.section = sec;
        const u32 idx = (u32)out.nodes.size();
        vaToIdx[va] = idx;
        out.nodes.push_back(std::move(n));
        return idx;
    };

    if (!syms.empty()) {
        out.format = "ELF" + std::to_string(elf.bits) + " " + elf.machine +
                     " (dynsym, " + std::to_string(syms.size()) + " fonksiyon)";
        for (const Sym& s : syms) {
            std::string secName;
            for (const ElfSection& sec : elf.sections) {
                if (sec.alloc && s.value >= sec.addr && s.value < sec.addr + sec.size) { secName = sec.name; break; }
            }
            elfAddNode(s.value, (u32)s.size, CgNodeKind::Func, s.name, secName);
        }
    } else if (x86_64) {
        // exec bolumlerde E8 taramasi
        std::vector<u64> targets;
        for (const ElfSection& s : elf.sections) {
            if (!s.exec || !s.size || s.offset + s.size > size) continue;
            for (u64 p = 0; p + 5 <= s.size; p++) {
                if (data[s.offset + p] != 0xE8) continue;
                i32 rel; memcpy(&rel, data + s.offset + p + 1, 4);
                const u64 target = s.addr + p + 5 + (u64)(i64)rel;
                if (target < am.spanHi) targets.push_back(target);
            }
        }
        std::sort(targets.begin(), targets.end());
        targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
        out.format = "ELF" + std::to_string(elf.bits) + " " + elf.machine +
                     " (E8 taramasi, " + std::to_string(targets.size()) + " fonksiyon)";
        for (size_t i = 0; i < targets.size(); i++) {
            u64 end = (i + 1 < targets.size()) ? targets[i + 1] : am.spanHi;
            u32 sz = (u32)std::min<u64>(end - targets[i], kMaxBodyScan);
            elfAddNode(targets[i], sz, CgNodeKind::Func, "", "");
        }
    } else {
        out.format = "ELF" + std::to_string(elf.bits) + " " + elf.machine +
                     " (kenar taramasi yok: yalnizca dynsym/PLT)";
    }

    // entry (ELF .so'da 0 olabilir)
    if (elf.entryPoint && elf.entryPoint < am.spanHi) {
        const u32 idx = elfAddNode(elf.entryPoint, 0, CgNodeKind::Entry, "<entry>", "");
        out.entryIdx = idx;
    }

    // .init_array / .fini_array (akis izi fazlari; UniFormat dosya-araligi
    // yardimcisi olmadigindan manuel 8 bayt VA girdileri okunur)
    for (const ElfSection& s : elf.sections) {
        if (s.name != ".init_array" && s.name != ".fini_array") continue;
        if (s.size == 0 || s.offset + s.size > size || elf.bits != 64) continue;
        const size_t ents = s.size / 8;
        for (size_t i = 0; i < ents; i++) {
            const u64 fnVa = *(const u64*)(data + s.offset + i * 8);
            if (!fnVa || fnVa >= am.spanHi) continue;
            if (s.name == ".init_array") out.initArray.push_back(fnVa);
            else out.finiArray.push_back(fnVa);
            // dugum de olustur (adi aciklamali olsun)
            elfAddNode(fnVa, 0, CgNodeKind::Func,
                       s.name == ".init_array" ? ("init_" + Hex64(fnVa).substr(2))
                                               : ("fini_" + Hex64(fnVa).substr(2)),
                       s.name);
        }
    }

    // ---- ELF kenar taramasi (yalniz x86-64) ----
    if (x86_64) {
        // boyut 0 dugumler (entry/unknown) icin sonraki fonksiyon baslangici kepeni
        std::vector<u64> bodyStarts;
        for (const CgNode& n : out.nodes) {
            if (n.kind == CgNodeKind::Api || n.kind == CgNodeKind::Plt) continue;
            bodyStarts.push_back(n.va);
        }
        std::sort(bodyStarts.begin(), bodyStarts.end());
        auto nextStart = [&bodyStarts](u64 va) -> u64 {
            auto it = std::upper_bound(bodyStarts.begin(), bodyStarts.end(), va);
            return it != bodyStarts.end() ? *it : ~0ull;
        };
        for (size_t ni = 0; ni < out.nodes.size() && out.edges.size() < kMaxEdges; ni++) {
            CgNode& node = out.nodes[ni];
            if (node.kind != CgNodeKind::Func && node.kind != CgNodeKind::Entry &&
                node.kind != CgNodeKind::Unknown && node.kind != CgNodeKind::Export) continue;
            size_t off, maxLen;
            if (!am.Off(node.va, off, maxLen)) continue;
            size_t len = node.size ? std::min<size_t>(node.size, maxLen) : std::min<size_t>(maxLen, kMaxBodyScan);
            if (!node.size) {
                const u64 nxt = nextStart(node.va);
                if (nxt != ~0ull && nxt > node.va) len = std::min<size_t>(len, (size_t)(nxt - node.va));
            }
            if (len > kMaxBodyScan) len = kMaxBodyScan;
            if (len < 1) continue;
            const u64 funcVa = node.va;
            const u64 funcEnd = funcVa + len;
            const u32 selfIdx = ni;
            size_t i = 0;
            while (i + 1 < len && out.edges.size() < kMaxEdges) {
                const u8 b = data[off + i];
                const u64 siteVa = funcVa + i;
                if (b == 0xE8 && i + 5 <= len) {
                    i32 rel; memcpy(&rel, data + off + i + 1, 4);
                    const u64 target = siteVa + 5 + (u64)(i64)rel;
                    u32 ti;
                    auto it = vaToIdx.find(target);
                    if (it != vaToIdx.end()) ti = it->second;
                    else if (target < am.spanHi && out.nodes.size() < maxNodes) {
                        ti = elfAddNode(target, 0, CgNodeKind::Unknown, "", "");
                    } else ti = ~0u;
                    if (ti != ~0u) {
                        CgEdge e; e.from = selfIdx; e.to = ti; e.kind = 0; e.site = siteVa;
                        out.edges.push_back(e);
                        out.nodes[selfIdx].callsOut++;
                        out.nodes[ti].xrefsIn++;
                        // PLT'ye cagri: api ref'i CAGIRAN fonksiyona da as (akis izi
                        // exit/api notlari fonksiyon apis listesinden uretilir)
                        if (out.nodes[ti].kind == CgNodeKind::Plt && !out.nodes[ti].apis.empty()) {
                            CgNode& caller = out.nodes[selfIdx];
                            const u32 apiIdx = out.nodes[ti].apis[0];
                            if (caller.apis.size() < kMaxApisPerNode &&
                                std::find(caller.apis.begin(), caller.apis.end(), apiIdx) == caller.apis.end()) {
                                caller.apis.push_back(apiIdx);
                            }
                        }
                    }
                    i += 5;
                    continue;
                }
                if (b == 0xE9 && i + 5 <= len) {
                    i32 rel; memcpy(&rel, data + off + i + 1, 4);
                    const u64 target = siteVa + 5 + (u64)(i64)rel;
                    if (target < funcVa || target >= funcEnd) {
                        u32 ti;
                        auto it = vaToIdx.find(target);
                        if (it != vaToIdx.end()) ti = it->second;
                        else if (target < am.spanHi && out.nodes.size() < maxNodes) {
                            ti = elfAddNode(target, 0, CgNodeKind::Unknown, "", "");
                        } else ti = ~0u;
                        if (ti != ~0u) {
                            CgEdge e; e.from = selfIdx; e.to = ti; e.kind = 1; e.site = siteVa;
                            out.edges.push_back(e);
                            out.nodes[selfIdx].callsOut++;
                            out.nodes[ti].xrefsIn++;
                            if (out.nodes[ti].kind == CgNodeKind::Plt && !out.nodes[ti].apis.empty()) {
                                CgNode& caller = out.nodes[selfIdx];
                                const u32 apiIdx = out.nodes[ti].apis[0];
                                if (caller.apis.size() < kMaxApisPerNode &&
                                    std::find(caller.apis.begin(), caller.apis.end(), apiIdx) == caller.apis.end()) {
                                    caller.apis.push_back(apiIdx);
                                }
                            }
                        }
                    }
                    i += 5;
                    continue;
                }
                // dize referansi
                const bool isLea = (b == 0x48 || b == 0x4C || b == 0x49) && data[off + i + 1] == 0x8D;
                const bool isMov = (b == 0x48 || b == 0x4C) && data[off + i + 1] == 0x8B;
                if ((isLea || isMov) && i + 7 <= len) {
                    const u8 modrm = data[off + i + 2];
                    if ((modrm & 0xC7) == 0x05) {
                        i32 rel; memcpy(&rel, data + off + i + 3, 4);
                        const u64 target = siteVa + 7 + (u64)(i64)rel;
                        if (am.IsDataRef(target)) {
                            size_t toff, tmax;
                            if (am.Off(target, toff, tmax)) {
                                std::string s;
                                if (ExtractStringAt(data, size, toff, s) && out.strings.size() < kMaxStrings) {
                                    CgNode& fn2 = out.nodes[selfIdx];
                                    bool dup = false;
                                    for (u32 si : fn2.strs) {
                                        if (out.strings[si].text == s) { dup = true; break; }
                                    }
                                    if (!dup && fn2.strs.size() < kMaxStrsPerNode) {
                                        CgStrRef sr; sr.va = target; sr.text = s;
                                        fn2.strs.push_back((u32)out.strings.size());
                                        out.strings.push_back(std::move(sr));
                                    }
                                }
                            }
                        }
                        i += 7;
                        continue;
                    }
                }
                if (b == 0x69 || b == 0x6B || b == 0xF7 || b == 0xC1 || b == 0xD1 || b == 0xD3) {
                    out.nodes[selfIdx].computeHits++;
                }
                i++;
            }
        }
    }

    return true;
}

// ---------------------------------------------------------------------------
// cagri grafigi ciktilari
// ---------------------------------------------------------------------------
std::string CallGraph::BuildTxt(const CgGraph& g) {
    std::ostringstream o;
    o << "=== CAGRI GRAFIGI ===\n";
    o << "Dosya     : " << g.file << "\n";
    o << "Format    : " << g.format << "\n";
    o << "Arch      : " << g.arch << "\n";
    o << "ImageBase : " << Hex64(g.imageBase) << "\n";
    o << "Dugumler  : " << g.nodes.size() << (g.truncated ? " (KEPENI: daha fazla var)" : "") << "\n";
    o << "Kenarlar  : " << g.edges.size() << "\n";
    o << "API refs  : " << g.apis.size() << "\n";
    o << "Dize refs : " << g.strings.size() << "\n";
    if (g.entryIdx != ~0u && g.entryIdx < g.nodes.size()) {
        o << "Giris     : " << Hex64(g.nodes[g.entryIdx].va) << " (" << g.nodes[g.entryIdx].name << ")\n";
    }
    o << "\n";

    // dll basina api sayisi
    if (!g.apis.empty()) {
        std::map<std::string, u32> byDll;
        for (const CgApiRef& a : g.apis) byDll[a.dll.empty() ? std::string("(PLT)") : a.dll]++;
        o << "-- Import edilen kullanim sayilari --\n";
        for (const auto& kv : byDll) {
            o << "  " << kv.first << ": " << kv.second << " ref\n";
        }
        o << "\n";
    }

    // en cok cagrilan fonksiyonlar
    std::vector<u32> order(g.nodes.size());
    for (u32 i = 0; i < order.size(); i++) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&g](u32 a, u32 b) {
        return g.nodes[a].xrefsIn > g.nodes[b].xrefsIn;
    });
    o << "-- En cok cagrilan (xrefsIn) ilk 20 --\n";
    u32 shown = 0;
    for (u32 idx : order) {
        const CgNode& n = g.nodes[idx];
        if (n.kind == CgNodeKind::Api || n.xrefsIn == 0) continue;
        o << "  " << Hex64(n.va) << "  " << n.name
          << "  (xrefsIn=" << n.xrefsIn << ", callsOut=" << n.callsOut << ")"
          << (n.kind == CgNodeKind::Entry ? " [giris]" : "") << "\n";
        if (++shown >= 20) break;
    }
    if (!shown) o << "  (cagri bulunamadi)\n";
    o << "\n";

    // ornk kenarlar
    o << "-- Ornek kenarlar (ilk 40) --\n";
    u32 cnt = 0;
    for (const CgEdge& e : g.edges) {
        if (e.from >= g.nodes.size() || e.to >= g.nodes.size()) continue;
        const char* kind = e.kind == 0 ? "call" : (e.kind == 1 ? "tail" : "api");
        o << "  " << Hex64(g.nodes[e.from].va) << " " << g.nodes[e.from].name
          << "  ->  " << Hex64(g.nodes[e.to].va) << " " << g.nodes[e.to].name
          << "  [" << kind << " @ " << Hex64(e.site) << "]\n";
        if (++cnt >= 40) { o << "  ... (" << (g.edges.size() - 40) << " kenar daha)\n"; break; }
    }
    if (!cnt) o << "  (kenar yok)\n";
    return o.str();
}

std::string CallGraph::BuildJson(const CgGraph& g) {
    std::ostringstream o;
    o << "{\"format\":\"dumperpro-callgraph\",\"version\":1"
      << ",\"graphKind\":\"" << (g.graphKind.empty() ? "pe-elf" : g.graphKind) << "\""
      << ",\"file\":\"" << JsonEscape(g.file) << "\""
      << ",\"arch\":\"" << JsonEscape(g.arch) << "\""
      << ",\"imageBase\":\"" << Hex64(g.imageBase) << "\""
      << ",\"truncated\":" << (g.truncated ? "true" : "false")
      << ",\"nodes\":[";
    for (size_t i = 0; i < g.nodes.size(); i++) {
        const CgNode& n = g.nodes[i];
        const char* kind = n.kind == CgNodeKind::Entry ? "entry" : n.kind == CgNodeKind::Export ? "export"
                         : n.kind == CgNodeKind::Plt ? "plt" : n.kind == CgNodeKind::Api ? "api"
                         : n.kind == CgNodeKind::Unknown ? "unknown" : "func";
        if (i) o << ",";
        o << "{\"idx\":" << i
          << ",\"va\":\"" << Hex64(n.va) << "\""
          << ",\"rva\":\"" << Hex64(n.rva) << "\""
          << ",\"size\":" << n.size
          << ",\"name\":\"" << JsonEscape(n.name) << "\""
          << ",\"kind\":\"" << kind << "\""
          << ",\"section\":\"" << JsonEscape(n.section) << "\""
          << ",\"callsOut\":" << n.callsOut
          << ",\"xrefsIn\":" << n.xrefsIn
          << ",\"computeHits\":" << n.computeHits
          << ",\"apis\":[";
        for (size_t j = 0; j < n.apis.size(); j++) {
            const CgApiRef& a = g.apis[n.apis[j]];
            if (j) o << ",";
            o << "{\"dll\":\"" << JsonEscape(a.dll) << "\",\"func\":\"" << JsonEscape(a.func)
              << "\",\"via\":\"" << a.via << "\"}";
        }
        o << "],\"strings\":[";
        for (size_t j = 0; j < n.strs.size(); j++) {
            const CgStrRef& s = g.strings[n.strs[j]];
            if (j) o << ",";
            o << "{\"va\":\"" << Hex64(s.va) << "\",\"text\":\"" << JsonEscape(s.text) << "\"}";
        }
        o << "]}";
    }
    o << "],\"edges\":[";
    for (size_t i = 0; i < g.edges.size(); i++) {
        const CgEdge& e = g.edges[i];
        if (i) o << ",";
        o << "{\"from\":" << e.from << ",\"to\":" << e.to
          << ",\"kind\":\"" << (e.kind == 0 ? "call" : e.kind == 1 ? "tail" : "api")
          << "\",\"site\":\"" << Hex64(e.site) << "\"}";
    }
    o << "]}";
    return o.str();
}

std::string CallGraph::BuildDot(const CgGraph& g) {
    std::ostringstream o;
    o << "digraph callgraph {\n";
    o << "  rankdir=LR;\n";
    o << "  node [shape=box style=rounded fontname=\"monospace\" fontsize=10];\n";
    // cap: DOT ciktisini makul tut (ilk 500 fonksiyon dugumu + api dugumleri)
    size_t shown = 0;
    for (size_t i = 0; i < g.nodes.size() && shown < 600; i++) {
        const CgNode& n = g.nodes[i];
        if (n.kind == CgNodeKind::Api && shown >= 600) break;
        shown++;
        const char* color = n.kind == CgNodeKind::Entry ? ", color=\"#fbbf24\", penwidth=2"
                          : n.kind == CgNodeKind::Api ? ", color=\"#a1a1aa\", style=dashed"
                          : n.kind == CgNodeKind::Plt ? ", color=\"#f472b6\"" : "";
        o << "  n" << i << " [label=\"" << JsonEscape(n.name) << "\\n" << Hex64(n.va)
          << "\"" << color << "];\n";
    }
    for (const CgEdge& e : g.edges) {
        if (e.from >= 600 || e.to >= 600) continue;
        const char* attr = e.kind == 0 ? " [color=\"#52525b\"]"
                         : e.kind == 1 ? " [color=\"#71717a\", style=dashed]"
                                       : " [color=\"#a1a1aa\", style=dashed]";
        o << "  n" << e.from << " -> n" << e.to << attr << ";\n";
    }
    o << "}\n";
    return o.str();
}

std::string CallGraph::BuildCsv(const CgGraph& g) {
    std::ostringstream o;
    o << "from_va,from_name,to_va,to_name,kind,site_va\n";
    for (const CgEdge& e : g.edges) {
        if (e.from >= g.nodes.size() || e.to >= g.nodes.size()) continue;
        const char* kind = e.kind == 0 ? "call" : (e.kind == 1 ? "tail" : "api");
        auto clean = [](std::string s) {
            for (char& c : s) { if (c == ',' || c == '"' || c == '\n') c = ' '; }
            return s;
        };
        o << Hex64(g.nodes[e.from].va) << ",\"" << clean(g.nodes[e.from].name) << "\","
          << Hex64(g.nodes[e.to].va) << ",\"" << clean(g.nodes[e.to].name) << "\","
          << kind << "," << Hex64(e.site) << "\n";
    }
    return o.str();
}

// ---------------------------------------------------------------------------
// akis izi
// ---------------------------------------------------------------------------
bool CallGraph::BuildFlow(const CgGraph& g, std::vector<FlowStep>& out,
                          size_t maxSteps, u32 maxDepth) {
    out.clear();
    if (g.nodes.empty()) return true;
    if (maxSteps < 16) maxSteps = 16;

    u32 seq = 0;
    auto push = [&](const std::string& phase, u32 depth, u64 va, const std::string& name,
                    const std::string& kind, const std::string& note) {
        if (out.size() >= maxSteps) return;
        FlowStep s;
        s.seq = seq++;
        s.phase = phase;
        s.depth = depth;
        s.va = va;
        s.name = name;
        s.kind = kind;
        s.note = note;
        out.push_back(std::move(s));
    };

    // dugum adimi: api + dize + compute + exit notlari
    auto emitNodeSteps = [&](u32 idx, u32 depth, const std::string& phase, const std::string& baseKind) {
        const CgNode& n = g.nodes[idx];
        for (u32 ai : n.apis) {
            const CgApiRef& a = g.apis[ai];
            const std::string fl = str::Lower(a.func);
            const std::string full = a.dll.empty() ? a.func : a.dll + "!" + a.func;
            const std::string via = a.via == "IAT" ? "IAT" : "PLT";
            if (IsExitApi(fl)) {
                push("kapanis", depth, n.va, n.name, "exit",
                     via + ": " + full + " - program kapanisi (fonksiyon cagrisi yolu)");
            } else {
                push(phase, depth, n.va, n.name, "api",
                     via + ": " + full + " - " + ApiCategory(fl));
            }
        }
        for (u32 si : n.strs) {
            const CgStrRef& s = g.strings[si];
            push(phase, depth, n.va, n.name, "string",
                 "dize: \"" + s.text + "\" - " + StringCategory(s.text) + " (" + Hex64(s.va) + ")");
        }
        if (n.size && (n.computeHits * 1000u) / n.size > kComputeDensity) {
            push(phase, depth, n.va, n.name, "compute",
                 "hesaplama-yogun bolge (tahmini: imul/mul-div/shift skoru " +
                 std::to_string(n.computeHits) + "/" + std::to_string(n.size) + " bayt)");
        }
        (void)baseKind;
    };

    // 1) baslangic-oncesi: PE TLS callback'leri / ELF .init_array
    if (!g.tlsCallbacks.empty()) {
        for (u64 cb : g.tlsCallbacks) {
            std::string name = "tls_cb_" + Hex64(cb).substr(2);
            u32 idx = ~0u;
            for (size_t i = 0; i < g.nodes.size(); i++) {
                if (g.nodes[i].va == cb) { idx = (u32)i; name = g.nodes[i].name; break; }
            }
            push("baslangic-oncesi", 0, cb, name, "init", "TLS callback - giris noktasindan once calisir");
            if (idx != ~0u) emitNodeSteps(idx, 1, "baslangic-oncesi", "init");
        }
    }
    for (u64 iv : g.initArray) {
        std::string name = "init_" + Hex64(iv).substr(2);
        u32 idx = ~0u;
        for (size_t i = 0; i < g.nodes.size(); i++) {
            if (g.nodes[i].va == iv) { idx = (u32)i; name = g.nodes[i].name; break; }
        }
        push("baslangic-oncesi", 0, iv, name, "init", ".init_array kurucusu - modul yukleme asamasi");
        if (idx != ~0u) emitNodeSteps(idx, 1, "baslangic-oncesi", "init");
    }

    // 2) giris
    u32 startIdx = ~0u;
    if (g.entryIdx != ~0u && g.entryIdx < g.nodes.size()) {
        startIdx = g.entryIdx;
    } else {
        // giris yoksa: xrefsIn==0 olan ilk fonksiyon (kok)
        for (size_t i = 0; i < g.nodes.size(); i++) {
            const CgNode& n = g.nodes[i];
            if ((n.kind == CgNodeKind::Func || n.kind == CgNodeKind::Export) && n.xrefsIn == 0) {
                startIdx = (u32)i; break;
            }
        }
        if (startIdx == ~0u) startIdx = 0;
    }
    if (startIdx != ~0u) {
        push("baslangic", 0, g.nodes[startIdx].va, g.nodes[startIdx].name, "entry",
             "program girisi (" + g.nodes[startIdx].name + ")");
        emitNodeSteps(startIdx, 1, "baslangic", "entry");

        // 3) DFS pre-order (calisma fazlari) - cagri kenarlarini site adresine gore sirala
        std::vector<std::vector<u32>> adj(g.nodes.size());
        for (size_t i = 0; i < g.edges.size(); i++) {
            const CgEdge& e = g.edges[i];
            if (e.kind == 2) continue;   // api kenarlari leaf
            if (e.from < adj.size()) adj[e.from].push_back((u32)i);
        }
        std::vector<bool> visited(g.nodes.size(), false);
        visited[startIdx] = true;

        // DFS yigit: (nodeIdx, depth) - pre-order; site sirasini korumak icin
        // cocuklar tersten yigita konur (LIFO)
        std::vector<std::pair<u32, u32>> stack;
        {
            std::vector<u32> kids = adj[startIdx];
            std::stable_sort(kids.begin(), kids.end(), [&g](u32 a, u32 b) {
                return g.edges[a].site < g.edges[b].site;
            });
            for (auto it = kids.rbegin(); it != kids.rend(); ++it) {
                if (!visited[g.edges[*it].to]) stack.push_back({g.edges[*it].to, 1});
            }
        }
        while (!stack.empty() && out.size() < maxSteps) {
            auto [idx, depth] = stack.back();
            stack.pop_back();
            if (visited[idx] || depth > maxDepth) continue;
            visited[idx] = true;
            const CgNode& n = g.nodes[idx];
            if (n.kind == CgNodeKind::Api || n.kind == CgNodeKind::Plt) continue;   // api yapraklari
            push("calisma", depth, n.va, n.name, "call",
                 "cagri (derinlik " + std::to_string(depth) + ", xrefsIn=" + std::to_string(n.xrefsIn) + ")");
            emitNodeSteps(idx, depth + 1, "calisma", "call");
            // cocuklar (site sirasi; LIFO icin tersten)
            std::vector<u32> kids = adj[idx];
            std::stable_sort(kids.begin(), kids.end(), [&g](u32 a, u32 b) {
                return g.edges[a].site < g.edges[b].site;
            });
            for (auto it = kids.rbegin(); it != kids.rend(); ++it) {
                if (!visited[g.edges[*it].to]) stack.push_back({g.edges[*it].to, depth + 1});
            }
        }
    }

    // 4) kapanis: .fini_array yikicilari
    for (u64 fv : g.finiArray) {
        std::string name = "fini_" + Hex64(fv).substr(2);
        for (size_t i = 0; i < g.nodes.size(); i++) {
            if (g.nodes[i].va == fv) { name = g.nodes[i].name; break; }
        }
        push("kapanis", 0, fv, name, "fini", ".fini_array yikicisi - cikis asamasi");
    }

    return true;
}

std::string CallGraph::BuildFlowTxt(const std::vector<FlowStep>& steps, const CgGraph& g) {
    std::ostringstream o;
    o << "=== AKIS IZI (program acilisi -> kapanisi) ===\n";
    o << "Dosya  : " << g.file << "\n";
    o << "Format : " << g.format << "\n";
    o << "Adim   : " << steps.size() << "\n";
    o << "\n";
    const char* lastPhase = "";
    for (const FlowStep& s : steps) {
        if (s.phase != lastPhase) {
            o << "--- " << s.phase << " ---\n";
            lastPhase = s.phase.c_str();
        }
        for (u32 d = 0; d < s.depth; d++) o << "  ";
        o << s.seq << ". [" << s.kind << "] " << Hex64(s.va) << " " << s.name;
        if (!s.note.empty()) o << "  -- " << s.note;
        o << "\n";
    }
    if (steps.empty()) o << "(akis adimi uretilmedi: fonksiyon/giris bulunamadi)\n";
    o << "\nNot: keşif sirali DFS pre-order; adresler VA. Yontem decoder-free "
         "(E8/E9/FF 15 + lea/mov rip) - tahmini bilgi, tam disassembly degildir.\n";
    return o.str();
}

std::string CallGraph::BuildFlowJson(const std::vector<FlowStep>& steps, const CgGraph& g) {
    std::ostringstream o;
    o << "{\"format\":\"dumperpro-flowtrace\",\"version\":1"
      << ",\"file\":\"" << JsonEscape(g.file) << "\""
      << ",\"arch\":\"" << JsonEscape(g.arch) << "\""
      << ",\"steps\":[";
    for (size_t i = 0; i < steps.size(); i++) {
        const FlowStep& s = steps[i];
        if (i) o << ",";
        o << "{\"seq\":" << s.seq
          << ",\"phase\":\"" << s.phase << "\""
          << ",\"depth\":" << s.depth
          << ",\"va\":\"" << Hex64(s.va) << "\""
          << ",\"name\":\"" << JsonEscape(s.name) << "\""
          << ",\"kind\":\"" << s.kind << "\""
          << ",\"note\":\"" << JsonEscape(s.note) << "\"}";
    }
    o << "]}";
    return o.str();
}

std::string CallGraph::BuildFlowDot(const std::vector<FlowStep>& steps, const CgGraph& g) {
    std::ostringstream o;
    o << "// file: " << JsonEscape(g.file) << "\n";
    o << "digraph flowtrace {\n";
    o << "  rankdir=TB;\n";
    o << "  node [shape=box style=rounded fontname=\"monospace\" fontsize=10];\n";
    // ziyaret edilen fonksiyon adimlari: "s<seq>" dugumleri
    u32 prevSeq = ~0u;
    for (const FlowStep& s : steps) {
        const char* color = s.phase == "baslangic-oncesi" ? ", color=\"#a1a1aa\""
                          : s.phase == "baslangic" ? ", color=\"#fbbf24\", penwidth=2"
                          : s.phase == "kapanis" ? ", color=\"#f87171\"" : "";
        o << "  s" << s.seq << " [label=\"#" << s.seq << " " << JsonEscape(s.name)
          << "\\n" << Hex64(s.va) << "\"" << color << "];\n";
        if (prevSeq != ~0u) {
            o << "  s" << prevSeq << " -> s" << s.seq << " [style=invis, weight=10];\n";
        }
        prevSeq = s.seq;
    }
    o << "}\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// A-6 (0.7.0): DEX cagri grafigi
// Kaynak: AOSP dex-format.md bytecode.md (35c: A|G|op BBBB F|E|D|C - method
// index BBBB = 2. code unit; 45c: A|op BBBB CCCC NNNN - yine unit 1).
// invoke-kind opkodlari: 0x6e virtual / 0x6f super / 0x70 direct /
// 0x71 static / 0x72 interface (35c, 3 unit); 0x74..0x78 ranged (45c, 4 unit).
// ---------------------------------------------------------------------------
static constexpr u32 kMaxDexMethods = 200000;          // method_ids kepeni (A-6)
static constexpr u32 kMaxInvokesPerMethod = 65536;     // metod basina invoke kepeni
static constexpr u32 kMaxDexClasses = 65536;           // class_defs kepeni
static constexpr u64 kMaxDexCodeScan = 1u << 20;       // code_item insns kepeni (bayt)

// uleb128 (en fazla 5 bayt; bozuk akista false)
static bool DexUleb(const u8* d, size_t sz, size_t& p, u32& out) {
    u32 v = 0; int shift = 0;
    while (p < sz && shift <= 28) {
        const u8 b = d[p++];
        v |= (u32)(b & 0x7F) << shift;
        if (!(b & 0x80)) { out = v; return true; }
        shift += 7;
    }
    return false;
}

// dalvik komut uzunlugu (16-bit code unit). 0 = cozulemedi (tarama durur:
// hizalama kaymasi yanlis invoke eslesmesi uretmesin).
// Tablo: dex-format.md instruction formats (10x/12x/22x/21c/35c/45c/...).
static u32 DalvikInsnUnits(u8 op) {
    static const u8 kUnits[256] = {
        // 0x00-0x0f: nop, move(12x), /from16(22x), /16(32x), move-result(11x)
        1,1,2,3,1,2,3,1,2,3,1,1,1,1,1,1,
        // 0x10-0x1f: return*(11x), const/4(11n), const/16, const(31i),
        //            const/high16, const-wide/16, /32, const-wide(51l), /high16,
        //            const-string(21c), /jumbo(31c), const-class(21c),
        //            monitor-*, check-cast(21c)
        1,1,1,2,3,2,2,3,5,2,2,3,2,1,1,2,
        // 0x20-0x2f: instance-of(22c), array-length, new-instance(21c),
        //            new-array(22c), filled-new-array(35c), /range(45c),
        //            fill-array-data(31t), throw, goto(10t), /16(20t), /32(30t),
        //            packed/sparse-switch(31t), cmpl..(23x)
        2,1,2,2,3,4,3,1,1,2,3,3,3,2,2,2,
        // 0x30-0x3f: cmpg-double/cmp-long (23x), if-*(22t) x6, if-*z(21t) x6,
        //            0x3e-0x3f unused (0 = tarama durur)
        2,2,2,2,2,2,2,2,2,2,2,2,0,0,0,0,
        // 0x40-0x4f: 0x40-0x43 unused (0), aget/aput (23x) 0x44-0x4f
        0,0,0,0,2,2,2,2,2,2,2,2,2,2,2,2,
        // 0x50-0x5f: iget/iput (22c)
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        // 0x60-0x6f: sget/sput (21c) 0x60-0x6d; invoke 0x6e-0x6f (35c)
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3,
        // 0x70-0x7f: invoke 0x70-0x72 (35c), 0x73 unused (0),
        //            invoke-range 0x74-0x78 (45c), 0x79-0x7a unused (0),
        //            unop (12x) 0x7b-0x7f
        3,3,3,0,4,4,4,4,4,0,0,1,1,1,1,1,
        // 0x80-0x8f: unop (12x)
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        // 0x90-0x9f: binop (23x)
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        // 0xa0-0xaf: binop (23x)
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        // 0xb0-0xbf: binop/2addr (12x)
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        // 0xc0-0xcf: binop/2addr (12x)
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        // 0xd0-0xdf: binop/lit16 (22s) 0xd0-0xd7, binop/lit8 (22b) 0xd8-0xdf
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        // 0xe0-0xef: binop/lit8 0xe0-0xe2, reserved 0xe3-0xef (cozulmez -> dur)
        2,2,2,0,0,0,0,0,0,0,0,0,0,0,0,0,
        // 0xf0-0xff: reserved (0), invoke-polymorphic (45cc/yalnizca API26+,
        //            cozulemez -> dur), invoke-custom (cozulmez -> dur)
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    };
    return kUnits[op];
}

bool CallGraph::BuildDex(const u8* data, size_t size, size_t maxNodes, CgGraph& out) {
    const std::string fileKeep = out.file;   // cagiran dosya adini koru
    out = CgGraph{};
    out.file = fileKeep;
    out.graphKind = "dex";
    if (!data || !size) { out.err = "bos giris"; return false; }
    if (maxNodes < 16) maxNodes = 16;

    DexInfo dx;
    if (!UniFormat::ParseDex(data, size, dx) || !dx.valid) {
        out.err = "DEX header cozulmedi";
        return false;
    }

    std::vector<DexMethodRef> mrefs;
    const u32 resolvedN = UniFormat::ParseDexMethodIds(data, size, dx, mrefs, kMaxDexMethods);

    out.arch = "dalvik";
    out.format = "DEX v" + dx.version + " (" + std::to_string(dx.classDefsSize) +
                 " sinif, " + std::to_string(resolvedN) + "/" +
                 std::to_string(dx.methodIdsSize) + " method)";

    // dugumler: method_ids girdisi. DEX'te VA yoktur -> node.va = method_ids
    // indeksi (kenar site = insns byte ofseti). Ayni callee baska cagirandan
    // tekrar gorunurse ayni dugum yeniden kullanilir (isim dedupe).
    std::unordered_map<u32, u32> methodNode;
    auto addMethodNode = [&](u32 midx, const std::string& name) -> i32 {
        auto it = methodNode.find(midx);
        if (it != methodNode.end()) return (i32)it->second;
        if (out.nodes.size() >= maxNodes) { out.truncated = true; return -1; }
        CgNode n;
        n.va = midx;
        n.rva = midx;
        n.size = 0;
        n.name = name;
        n.kind = CgNodeKind::Func;
        n.section = "method_ids";
        const u32 idx = (u32)out.nodes.size();
        methodNode[midx] = idx;
        out.nodes.push_back(std::move(n));
        return (i32)idx;
    };

    auto addEdge = [&](u32 from, u32 to, u64 site) {
        if (out.edges.size() >= kMaxEdges) { out.truncated = true; return; }
        CgEdge e;
        e.from = from;
        e.to = to;
        e.kind = 0;
        e.site = site;
        out.edges.push_back(e);
        if (from < out.nodes.size()) out.nodes[from].callsOut++;
        if (to < out.nodes.size()) out.nodes[to].xrefsIn++;
    };

    // class_defs -> class_data_item -> encoded_method -> code_item yuruyusu
    const u32 clsN = std::min<u32>(dx.classDefsSize, kMaxDexClasses);
    for (u32 ci = 0; ci < clsN && out.edges.size() < kMaxEdges; ci++) {
        const u64 cdOff = dx.classDefsOff + (u64)ci * 32;   // class_def_item (32B)
        if (!dx.classDefsOff || cdOff + 32 > size) break;
        const u32 classDataOff = CgRd32(data + cdOff + 24);
        if (!classDataOff || classDataOff >= size) continue;  // govdesiz sinif
        size_t p = classDataOff;
        u32 sfN, ifN, dmN, vmN;
        if (!DexUleb(data, size, p, sfN) || !DexUleb(data, size, p, ifN) ||
            !DexUleb(data, size, p, dmN) || !DexUleb(data, size, p, vmN)) continue;
        // alan listeleri: encoded_field = {fieldIdxDiff uleb, accessFlags uleb}
        const u64 fieldsTotal = (u64)sfN + ifN;
        if (fieldsTotal > 65536) continue;
        bool ok = true;
        for (u64 k = 0; k < fieldsTotal && ok; k++) {
            u32 a, b;
            ok = DexUleb(data, size, p, a) && DexUleb(data, size, p, b);
        }
        if (!ok) continue;
        // encoded_method = {methodIdxDiff uleb, accessFlags uleb, codeOff uleb}
        const u64 methodsTotal = (u64)dmN + vmN;
        if (methodsTotal > 65536) continue;
        u32 methodIdx = 0;
        for (u64 k = 0; k < methodsTotal && out.edges.size() < kMaxEdges; k++) {
            u32 diff, access, codeOff;
            if (!DexUleb(data, size, p, diff) || !DexUleb(data, size, p, access) ||
                !DexUleb(data, size, p, codeOff)) break;
            methodIdx += diff;
            if (!codeOff || codeOff + 16 > size) continue;         // soyut/native
            if (methodIdx >= mrefs.size() || !mrefs[methodIdx].ok) continue;
            const i32 callerIdx = addMethodNode(methodIdx, mrefs[methodIdx].Full());
            if (callerIdx < 0) continue;                            // dugum kepeni
            // code_item: registers u16, ins u16, outs u16, tries u16,
            //            debugInfoOff u32, insnsSize u32, insns[]
            const u32 insnsSize = CgRd32(data + codeOff + 12);
            if (!insnsSize) continue;
            const u64 insnsOff = codeOff + 16;
            const u64 insnsBytes = (u64)insnsSize * 2;
            if (insnsOff + insnsBytes > size) continue;
            const u64 maxScan = std::min<u64>(insnsBytes, kMaxDexCodeScan);
            u32 invokes = 0;
            size_t u = 0;   // code unit indeksi
            while (u * 2 + 4 <= maxScan && invokes < kMaxInvokesPerMethod) {
                const u8 op = (u8)(CgRd16(data + insnsOff + u * 2) & 0xFF);
                const bool isInvoke = (op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78);
                if (isInvoke) {
                    invokes++;
                    // method index BBBB = unit[u+1] (35c ve 45c ortak)
                    const u32 calleeIdx = CgRd16(data + insnsOff + u * 2 + 2);
                    if (calleeIdx < mrefs.size() && mrefs[calleeIdx].ok) {
                        const i32 callee = addMethodNode(calleeIdx, mrefs[calleeIdx].Full());
                        if (callee >= 0) addEdge((u32)callerIdx, (u32)callee,
                                                 insnsOff + (u64)u * 2);
                    }
                    u += DalvikInsnUnits(op);
                    continue;
                }
                const u32 len = DalvikInsnUnits(op);
                if (len == 0) break;   // cozulemeyen op -> hizalama kaymasi
                u += len;
            }
        }
    }

    if (out.nodes.empty()) {
        out.err = "DEX'te method/code bulunamadi (class_data okunamadi)";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// B-4 (0.7.0): minimal x86/x64 uzunluk cozucu (CFG icin; tam disassembler
// DEGILDIR - TS hattindaki src/lib/analysis/disasm.ts ile ayni komut alt
// kumesinin uzunluk-yalniz port'u. Kaynak: Intel SDM Vol.2).
// ---------------------------------------------------------------------------
struct X86Ctl {
    u32 len = 0;        // komut uzunlugu (bayt); 0 = cozulemedi
    u8  kind = 0;       // 0=normal 1=jcc 2=jmp 3=ret/int/HLT (blok ucu)
    u64 target = 0;     // kind==1/2: dogrudan hedef VA (dolayli ise 0)
};

// ModRM (+SIB+disp) bayt sayisi
static bool X86ModrmLen(const u8* d, size_t end, size_t p, bool isX64,
                        bool addr16, size_t& outLen) {
    outLen = 1;
    if (p >= end) return false;
    const u8 m = d[p];
    const u8 mod = (m >> 6) & 3;
    const u8 rm  = m & 7;
    if (mod == 3) return true;
    if (mod == 0 && rm == 5) { outLen = 5; return true; }   // disp32 (x64: RIP-goreci)
    size_t len = 1;
    if (rm == 4) {
        len += 1;                                            // SIB
        if (p + 1 < end && (d[p + 1] & 7) == 5 && mod == 0) len += 4;
    }
    if (mod == 1) len += 1;
    else if (mod == 2) len += (addr16 ? 2 : 4);
    outLen = len;
    return true;
}

static X86Ctl X86Decode(const u8* d, size_t end, size_t p, u64 va, bool isX64) {
    X86Ctl bad;
    if (p >= end) return bad;
    const size_t start = p;
    bool op66 = false, addr16 = false, rexW = false;
    for (int guard = 0; guard < 15 && p < end; guard++) {
        const u8 b = d[p];
        if (b == 0x66) { op66 = true; p++; continue; }
        if (b == 0x67) { addr16 = true; p++; continue; }
        if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 ||
            b == 0x64 || b == 0x65 || b == 0xF0 || b == 0xF2 || b == 0xF3) { p++; continue; }
        if (isX64 && b >= 0x40 && b <= 0x4F) { rexW = (b & 8) != 0; p++; continue; }
        break;
    }
    if (p >= end) return bad;
    const u8 op = d[p++];
    const size_t afterOp = p;
    const int w = rexW ? 8 : (op66 ? 2 : 4);

    auto fin = [&](u8 kind = 0, u64 target = 0) -> X86Ctl {
        X86Ctl r;
        r.len = (u32)(p - start);
        r.kind = kind;
        r.target = target;
        return r;
    };
    auto modrm = [&](bool ok = true) -> bool {
        if (!ok) return false;
        size_t ml;
        if (!X86ModrmLen(d, end, afterOp, isX64, addr16, ml)) return false;
        p = afterOp + ml;
        return p <= end;
    };

    // ---- 0x0F iki bayt ----
    if (op == 0x0F) {
        if (p >= end) return bad;
        const u8 op2 = d[p++];
        if (op2 == 0x1E && p < end && d[p] == 0xFA) { p++; return fin(); }  // endbr64
        if (op2 >= 0x80 && op2 <= 0x8F) {                                   // jcc rel32
            if (p + 4 > end) return bad;
            i32 rel; memcpy(&rel, d + p, 4); p += 4;
            const X86Ctl r = fin(1, va + (p - start) + (u64)(i64)rel);
            return r;
        }
        // modrmsiz iki baytlilar (syscall/ud2/rdtsc/cpuid/emms/bswap/rsm/push-pop fs-gs)
        static const u8 kNoModrm2[] = {0x05, 0x0B, 0x31, 0x77, 0xA2, 0xAA, 0xA0, 0xA1,
                                       0xA8, 0xA9, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD,
                                       0xCE, 0xCF};
        for (u8 n : kNoModrm2) if (op2 == n) return fin();
        if (op2 == 0x38 || op2 == 0x3A) return bad;   // uc baytli uzatmalar
        if (!modrm()) return bad;                     // kalan 0F uzayi: modrm'li
        return fin();
    }

    // ---- ALU blogu (add/or/adc/sbb/and/sub/xor/cmp, 0x00-0x3D) ----
    if (op <= 0x3D) {
        const int form = op & 7;
        if (form == 0 || form == 1) { if (!modrm()) return bad; }                 // op r/m8|r/m,r
        else if (form == 2 || form == 3) { if (!modrm()) return bad; }            // op r,r/m
        else if (form == 4) { p += 1; }                                           // AL, imm8
        else if (form == 5) { p += (op66 ? 2 : 4); }                              // eAX, imm
        else return bad;                                                          // 6/7 gecersiz
        return fin();
    }
    if (op >= 0x50 && op <= 0x5F) return fin();                                   // push/pop reg
    if (op == 0x60 || op == 0x61 || op == 0x90 || op == 0x98 || op == 0x99 ||
        op == 0x9B || (op >= 0x9C && op <= 0x9F) || op == 0xC9 || op == 0xF8 ||
        op == 0xF9 || op == 0xFC || op == 0xFD) return fin();
    if (op == 0x68) { p += 4; return p <= end ? fin() : bad; }                    // push imm32
    if (op == 0x6A) { p += 1; return p <= end ? fin() : bad; }                    // push imm8
    if (op == 0x69) { if (!modrm()) return bad; p += 4; return p <= end ? fin() : bad; }
    if (op == 0x6B) { if (!modrm()) return bad; p += 1; return p <= end ? fin() : bad; }
    if (op >= 0x70 && op <= 0x7F) {                                               // jcc rel8
        if (p >= end) return bad;
        const i8 rel = (i8)d[p]; p += 1;
        return fin(1, va + (p - start) + (u64)(i64)rel);
    }
    if (op == 0x80 || op == 0x82) { if (!modrm()) return bad; p += 1; return p <= end ? fin() : bad; }
    if (op == 0x81) { if (!modrm()) return bad; p += (op66 ? 2 : 4); return p <= end ? fin() : bad; }
    if (op == 0x83) { if (!modrm()) return bad; p += 1; return p <= end ? fin() : bad; }
    if (op == 0x84 || op == 0x85 || op == 0x86 || op == 0x87 ||
        op == 0x8C || op == 0x8E || op == 0x8D || op == 0x8F) { if (!modrm()) return bad; return fin(); }
    if (op >= 0x88 && op <= 0x8B) { if (!modrm()) return bad; return fin(); }
    if (op == 0xA0 || op == 0xA1 || op == 0xA2 || op == 0xA3) {                   // moffs
        p += (op66 ? 2 : 4);
        return p <= end ? fin() : bad;
    }
    if (op == 0xA8) { p += 1; return p <= end ? fin() : bad; }
    if (op == 0xA9 || op == 0xAB) { p += (op66 ? 2 : 4); return p <= end ? fin() : bad; }
    if (op == 0xAA) return fin();
    if (op >= 0xB0 && op <= 0xB7) { p += 1; return p <= end ? fin() : bad; }      // mov r8, imm8
    if (op >= 0xB8 && op <= 0xBF) {                                               // mov r, imm
        p += rexW ? 8 : (op66 ? 2 : 4);
        return p <= end ? fin() : bad;
    }
    if (op == 0xC0 || op == 0xC1) { if (!modrm()) return bad; p += 1; return p <= end ? fin() : bad; }
    if (op == 0xC2) { p += 2; return p <= end ? fin(3) : bad; }                   // ret imm16
    if (op == 0xC3) return fin(3);                                                // ret
    if (op == 0xC6) { if (!modrm()) return bad; p += 1; return p <= end ? fin() : bad; }
    if (op == 0xC7) { if (!modrm()) return bad; p += (op66 ? 2 : 4); return p <= end ? fin() : bad; }
    if (op == 0xCC || op == 0xF4) return fin(3);                                  // int3/hlt
    if (op == 0xCD) { p += 1; return p <= end ? fin(3) : bad; }                   // int imm8
    if (op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) { if (!modrm()) return bad; return fin(); }
    if (op == 0xD4 || op == 0xD5 || op == 0xD6 || op == 0xD7) { p += 1; return p <= end ? fin() : bad; }
    if (op == 0xE0 || op == 0xE1 || op == 0xE2 || op == 0xE3) {                   // loop*/jcxz (rel8)
        if (p >= end) return bad;
        const i8 rel = (i8)d[p]; p += 1;
        return fin(1, va + (p - start) + (u64)(i64)rel);
    }
    if (op == 0xE8) { p += 4; return p <= end ? fin() : bad; }                    // call rel32
    if (op == 0xE9) {                                                             // jmp rel32
        if (p + 4 > end) return bad;
        i32 rel; memcpy(&rel, d + p, 4); p += 4;
        return fin(2, va + (p - start) + (u64)(i64)rel);
    }
    if (op == 0xEA) { p += 6; return p <= end ? fin(2) : bad; }                   // jmp far (x64 gecersiz)
    if (op == 0xEB) {                                                             // jmp rel8
        if (p >= end) return bad;
        const i8 rel = (i8)d[p]; p += 1;
        return fin(2, va + (p - start) + (u64)(i64)rel);
    }
    if (op == 0xF6) {                                                             // grp3 (byte)
        if (!modrm()) return bad;
        const u8 reg = (d[afterOp] >> 3) & 7;
        if (reg <= 1) { p += 1; if (p > end) return bad; }
        return fin();
    }
    if (op == 0xF7) {                                                             // grp3 (w)
        if (!modrm()) return bad;
        const u8 reg = (d[afterOp] >> 3) & 7;
        if (reg <= 1) { p += (op66 ? 2 : 4); if (p > end) return bad; }
        return fin();
    }
    if (op == 0xFE) { if (!modrm()) return bad; return fin(); }
    if (op == 0xFF) {                                                             // grp5
        if (!modrm()) return bad;
        const u8 reg = (d[afterOp] >> 3) & 7;
        if (reg >= 3 && reg <= 7) {                                               // call/jmp r/m
            const X86Ctl r = fin(reg == 2 || reg == 3 ? 0 : 2);                   // dolayli hedef bilinmiyor
            return r;
        }
        return fin();
    }
    if (op >= 0xC4 && op <= 0xC5) return bad;                                     // les/lds (x64 gecersiz)
    if (op == 0xD8 || op == 0xD9 || (op >= 0xDA && op <= 0xDF)) { if (!modrm()) return bad; return fin(); }  // FPU
    if (op == 0xEC || op == 0xED || op == 0xEE) return fin();
    if (op == 0xE4 || op == 0xE5 || op == 0xE6 || op == 0xE7) {
        p += (op == 0xE5 || op == 0xE7) ? (op66 ? 2 : 4) : 1;
        return p <= end ? fin() : bad;
    }
    return bad;
}

// ---------------------------------------------------------------------------
// B-4: temel blok grafigi (--cfg)
// ---------------------------------------------------------------------------
bool CallGraph::BuildCfg(const CgGraph& g, const u8* data, size_t size, CfgGraph& out,
                         u32 maxBlocksPerFunc, u32 maxBlocksTotal) {
    out = CfgGraph{};
    if (!data || !size || g.nodes.empty()) { out.err = "bos giris"; return false; }
    if (g.graphKind == "dex") { out.err = "--cfg yalnizca PE/ELF girisinde anlamlidir"; return false; }
    if (maxBlocksPerFunc < 16) maxBlocksPerFunc = 4096;
    if (maxBlocksTotal < 256) maxBlocksTotal = 65536;

    // AddrMap yeniden kur (Build'deki ile ayni soyutlama)
    AddrMap am;
    am.data = data;
    am.sz = size;
    PEFile pe;
    ElfInfo elf;                       // fonksiyon kapsaminda: am.elf isaretcisi icin
    const bool isPe = pe.Parse(data, size, false);
    if (isPe) {
        am.pe = &pe;
        am.imgBase = pe.ImageBase();
        am.spanHi = am.imgBase + (pe.SizeOfImage() ? pe.SizeOfImage() : size);
    } else {
        if (!UniFormat::ParseElf(data, size, elf) || !elf.valid) {
            out.err = "desteklenmeyen format (PE x86/x64 veya ELF64 bekleniyor)";
            return false;
        }
        am.elf = &elf;
        for (const ElfSection& s : elf.sections) {
            if (s.alloc && s.size) am.spanHi = std::max<u64>(am.spanHi, s.addr + s.size);
        }
    }

    out.file = g.file;
    out.arch = g.arch;
    out.imageBase = g.imageBase;

    // govde ust siniri: sonraki fonksiyon baslangici (Build ile ayni kepen)
    std::vector<u64> bodyStarts;
    for (const CgNode& n : g.nodes) {
        if (n.kind == CgNodeKind::Api || n.kind == CgNodeKind::Plt) continue;
        bodyStarts.push_back(n.va);
    }
    std::sort(bodyStarts.begin(), bodyStarts.end());
    auto nextStart = [&bodyStarts](u64 va) -> u64 {
        auto it = std::upper_bound(bodyStarts.begin(), bodyStarts.end(), va);
        return it != bodyStarts.end() ? *it : ~0ull;
    };

    const bool isX64 = isPe ? pe.IsPe32Plus() : true;   // ELF varsayilan: x86-64
    u32 totalBlocks = 0;
    for (const CgNode& fn : g.nodes) {
        if (fn.kind != CgNodeKind::Func && fn.kind != CgNodeKind::Export &&
            fn.kind != CgNodeKind::Entry && fn.kind != CgNodeKind::Unknown) continue;
        if (totalBlocks >= maxBlocksTotal) { out.truncatedFuncs++; break; }
        size_t off, maxLen;
        if (!am.Off(fn.va, off, maxLen)) continue;
        size_t len = fn.size ? std::min<size_t>(fn.size, maxLen) : maxLen;
        const u64 nxt = nextStart(fn.va);
        if (nxt != ~0ull && nxt > fn.va) len = std::min<size_t>(len, (size_t)(nxt - fn.va));
        if (len > kMaxBodyScan) len = kMaxBodyScan;
        const u64 funcVa = fn.va;
        const u64 funcEnd = funcVa + len;

        CfgFunc cf;
        cf.va = funcVa;
        cf.name = fn.name;
        std::unordered_set<u64> visited;
        std::vector<u64> worklist;
        worklist.push_back(funcVa);
        while (!worklist.empty() && cf.blocks.size() < maxBlocksPerFunc &&
               totalBlocks < maxBlocksTotal) {
            const u64 start = worklist.back();
            worklist.pop_back();
            if (!visited.insert(start).second) continue;   // dongu korumasi

            CfgBlock blk;
            blk.start = start;
            u64 cur = start;
            bool hasFallthrough = false;
            while (cur < funcEnd) {
                size_t coff, cmax;
                if (!am.Off(cur, coff, cmax)) { blk.truncated = true; break; }
                const size_t decodeEnd = std::min<size_t>(coff + cmax, size);
                const X86Ctl ins = X86Decode(data, decodeEnd, coff, cur, isX64);
                if (ins.len == 0 || cur + ins.len > funcEnd) {
                    blk.truncated = true;                   // uzunluk cozulmedi/kepen
                    blk.end = cur;
                    break;
                }
                cur += ins.len;
                blk.end = cur;
                if (ins.kind == 1) {                        // jcc: hedef + fallthrough
                    if (ins.target >= funcVa && ins.target < funcEnd) blk.succs.push_back(ins.target);
                    if (cur < funcEnd) blk.succs.push_back(cur);
                    hasFallthrough = cur < funcEnd;
                    break;
                }
                if (ins.kind == 2) {                        // jmp: yalniz hedef
                    if (ins.target >= funcVa && ins.target < funcEnd) blk.succs.push_back(ins.target);
                    break;
                }
                if (ins.kind == 3) break;                   // ret/int/hlt: yol biter
            }
            if (blk.end <= blk.start) blk.end = blk.start;  // bos blok (truncated)
            cf.blocks.push_back(std::move(blk));
            totalBlocks++;
            // hedefler + fallthrough leader -> yigita
            for (u64 s : cf.blocks.back().succs) {
                if (s >= funcVa && s < funcEnd && !visited.count(s)) worklist.push_back(s);
            }
            if (hasFallthrough && cur < funcEnd && !visited.count(cur)) worklist.push_back(cur);
        }
        // dongu adayi: geri giden kenar (hedef < blok baslangici)
        for (const CfgBlock& b : cf.blocks) {
            for (u64 s : b.succs) if (s < b.start) cf.backEdges++;
        }
        if (cf.blocks.size() >= maxBlocksPerFunc) out.truncatedFuncs++;
        out.funcs.push_back(std::move(cf));
    }
    out.blockCount = totalBlocks;
    return true;
}

std::string CallGraph::BuildCfgTxt(const CfgGraph& c) {
    std::ostringstream o;
    o << "=== TEMEL BLOK GRAFIGI (--cfg) ===\n";
    o << "Dosya     : " << c.file << "\n";
    o << "Arch      : " << c.arch << "\n";
    o << "Fonksiyon : " << c.funcs.size() << "\n";
    o << "Blok      : " << c.blockCount << (c.truncatedFuncs ? " (KEPENI: kepen uygulanan fonksiyon var)" : "") << "\n";
    u32 loopTotal = 0;
    for (const CfgFunc& f : c.funcs) loopTotal += f.backEdges;
    o << "Dongu adayi: " << loopTotal << " (geri giden kenar)\n\n";
    o << "-- Fonksiyon ozetleri (ilk 32) --\n";
    u32 shown = 0;
    for (const CfgFunc& f : c.funcs) {
        if (shown++ >= 32) { o << "  ... (" << (c.funcs.size() - 32) << " fonksiyon daha)\n"; break; }
        o << "  " << Hex64(f.va) << " " << f.name << " : " << f.blocks.size() << " blok"
          << (f.backEdges ? (", " + std::to_string(f.backEdges) + " dongu adayi") : "") << "\n";
        // ilk 4 blogun detayi
        u32 bs = 0;
        for (const CfgBlock& b : f.blocks) {
            if (bs++ >= 4) { o << "      ... (" << (f.blocks.size() - 4) << " blok daha)\n"; break; }
            o << "      [" << Hex64(b.start) << " .. " << Hex64(b.end) << ")"
              << " succ=" << b.succs.size() << (b.truncated ? " [kepeni]" : "") << "\n";
        }
    }
    if (!shown) o << "  (blok uretilmedi)\n";
    o << "\nNot: decoder-free uzunluk cozucu (prefix + opcode + ModRM/SIB/disp/imm);\n"
         "cozulemeyen komutta tarama durur (blok truncated). Tam disassembly degildir.\n";
    return o.str();
}

std::string CallGraph::BuildCfgJson(const CfgGraph& c) {
    std::ostringstream o;
    o << "{\"format\":\"dumperpro-cfg\",\"version\":1"
      << ",\"file\":\"" << JsonEscape(c.file) << "\""
      << ",\"arch\":\"" << JsonEscape(c.arch) << "\""
      << ",\"imageBase\":\"" << Hex64(c.imageBase) << "\""
      << ",\"blockCount\":" << c.blockCount
      << ",\"truncatedFuncs\":" << c.truncatedFuncs
      << ",\"functions\":[";
    for (size_t i = 0; i < c.funcs.size(); i++) {
        const CfgFunc& f = c.funcs[i];
        if (i) o << ",";
        o << "{\"va\":\"" << Hex64(f.va) << "\""
          << ",\"name\":\"" << JsonEscape(f.name) << "\""
          << ",\"backEdges\":" << f.backEdges
          << ",\"blocks\":[";
        for (size_t j = 0; j < f.blocks.size(); j++) {
            const CfgBlock& b = f.blocks[j];
            if (j) o << ",";
            o << "{\"start\":\"" << Hex64(b.start) << "\""
              << ",\"end\":\"" << Hex64(b.end) << "\""
              << ",\"succs\":[";
            for (size_t k = 0; k < b.succs.size(); k++) {
                if (k) o << ",";
                o << "\"" << Hex64(b.succs[k]) << "\"";
            }
            o << "],\"truncated\":" << (b.truncated ? "true" : "false") << "}";
        }
        o << "]}";
    }
    o << "]}";
    return o.str();
}

} // namespace graph
} // namespace dumper
