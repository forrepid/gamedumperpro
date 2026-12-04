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

} // namespace graph
} // namespace dumper
