// ============================================================================
// DumperPro - TypeAudit.cpp
//
// SDK tip denetimi cekirdegi (B-9, 0.7.7). SAF std include: UE turleri
// kullanilmaz; UEContext -> AuditStruct toplama yapisi main.cpp'teki glue
// icinde kalir (boylece tests/typeaudit_harness.cpp yalnizca bu dosyayi
// linkler). Tasarim notlari icin TypeAudit.h basligina bakiniz.
// ============================================================================
#include "dump/TypeAudit.h"

#include <algorithm>
#include <cstdio>

namespace dumper {
namespace dump {

namespace {

std::string LowerCopy(std::string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

// width-controlled hex (SDKGenerator HexW deseni): HexW(0x30, 2) -> "0x30"
std::string HexW(u64 v, int width = 2) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%0*llX", width, (unsigned long long)v);
    return buf;
}

// JSON dize kacisi (elle serilestirme; stabil cikti icin minimal kume)
void JsonEscape(const std::string& in, std::string& out) {
    for (char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if ((unsigned char)c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04X", (unsigned char)c);
                    out += b;
                } else {
                    out += c;
                }
        }
    }
}

std::string JsonStr(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 2);
    out += '"';
    JsonEscape(in, out);
    out += '"';
    return out;
}

// elementSize okunmadiginda kanonik UE property boyutlari. YALNIZCA surumler
// arasi sabit yerlesimler (x64, UE 4.20-5.5) tabloya alindi; degisken yapilar
// (FString/FText/containers/struct'lar) yok -> unknown (sessiz tahmin yok).
//   FName            = 8  (ComparisonIndex i32 + Number i32; 4.23+ havuz yapisi dahil)
//   UObject*/UClass* = 8  (ham isaretci)
//   skalerler        = 1/2/4/8 (IEEE 754 float/double)
u64 CanonicalPropertySize(const std::string& typeLower) {
    if (typeLower == "byteproperty")       return 1;
    if (typeLower == "int8property")       return 1;
    if (typeLower == "int16property")      return 2;
    if (typeLower == "intproperty")        return 4;
    if (typeLower == "int64property")      return 8;
    if (typeLower == "uint16property")     return 2;
    if (typeLower == "uint32property")     return 4;
    if (typeLower == "uint64property")     return 8;
    if (typeLower == "floatproperty")      return 4;
    if (typeLower == "doubleproperty")     return 8;
    if (typeLower == "nameproperty")       return 8;
    if (typeLower == "objectproperty")     return 8;
    if (typeLower == "classproperty")      return 8;
    return 0; // unknown - bilincli karar: tahmin YOK
}

// elementSize'siz kalan tiplerde hizalama tabani: skalerlerde dogal hizalama,
// yapilandirilmis tiplerde UE property yerlesiminin evrensel 4-bayt tabani.
bool IsScalarPropertyType(const std::string& typeLower) {
    static const char* kScalars[] = {
        "byteproperty", "int8property", "int16property", "intproperty",
        "int64property", "uint16property", "uint32property", "uint64property",
        "floatproperty", "doubleproperty", "nameproperty",
        "objectproperty", "classproperty", "boolproperty",
    };
    for (const char* s : kScalars)
        if (typeLower == s) return true;
    return false;
}

struct Span {
    u64 off = 0;
    u64 size = 0;
    const AuditField* lead = nullptr;   // span'i acan alan (ad raporlarinda)
    bool bit = false;                   // bitfield bool kumesi
    u32 members = 1;                    // span icindeki alan sayisi (bit kumesi)
};

} // namespace

// ---------------------------------------------------------------------------
// boyut/hizalama cozucu
// ---------------------------------------------------------------------------

bool IsBitfieldBool(const AuditField& f) {
    const std::string t = LowerCopy(f.type);
    return t == "boolproperty" && f.arrayDim <= 1 && f.fieldMask != 0 && f.fieldMask != 0xFF;
}

u64 NaturalAlign(u64 size) {
    if (size == 0) return 1;
    u64 a = 1;
    while (a < size && a < 16) a <<= 1;
    // size 2'nin kuvveti degilse (orn. FVector=12) en buyuk bolen kuvvet kalir:
    while (a > 1 && (size & (a - 1)) != 0) a >>= 1;
    return a;
}

u64 ResolveFieldSize(const AuditField& f) {
    const std::string t = LowerCopy(f.type);

    // BoolProperty: bitfield = 1 bayt span (bit maske iceride); duz bool =
    // arrayDim bayt (SDKGenerator::EmitMembers ile ayni kural).
    if (t == "boolproperty") {
        if (IsBitfieldBool(f)) return 1;
        return f.arrayDim > 1 ? (u64)f.arrayDim : 1;
    }

    // birincil kaynak: bellekten okunan ElementSize * ArrayDim (gercek deger)
    if (f.elementSize > 0) {
        u64 base = (u64)f.elementSize;
        if (f.arrayDim > 1) base *= (u64)f.arrayDim;
        return base;
    }

    // yedek: kanonik tablo (elementSize okunamadiysa; bilinmeyen -> 0)
    return CanonicalPropertySize(t);
}

// ---------------------------------------------------------------------------
// NameHealth (B)
// ---------------------------------------------------------------------------

NameHealth ComputeNameHealth(const std::vector<std::string>& names) {
    NameHealth h;
    h.count = names.size();
    if (names.empty()) return h;

    size_t printable = 0;
    std::set<std::string> uniq;
    for (const std::string& n : names) {
        bool ok = !n.empty();
        for (char c : n) {
            const unsigned char u = (unsigned char)c;
            if (u < 0x20 || u > 0x7E) { ok = false; break; }
        }
        if (ok) printable++;
        uniq.insert(n);
    }
    h.printablePct = 100.0 * (double)printable / (double)names.size();
    h.uniquePct    = 100.0 * (double)uniq.size() / (double)names.size();

    // "None" anchor: FName havuzunun girdi 0'i (NameArray ProbeFirstBlock
    // ayni orak parse-aninda kullanir). Cikti kumesinde ilk girdi "None"
    // beklenir; kume icinde hic "None" yoksa anchor kaybolmus demektir.
    if (names.front() == "None") {
        h.noneAnchor = true;
    } else {
        for (const std::string& n : names) {
            if (n == "None") { h.noneAnchor = true; break; }
        }
    }
    return h;
}

std::string FormatNameHealth(const NameHealth& h) {
    char buf[160];
    snprintf(buf, sizeof(buf),
             "count=%llu printable=%.1f%% unique=%.1f%% None-anchor=%s",
             (unsigned long long)h.count, h.printablePct, h.uniquePct,
             h.noneAnchor ? "yes" : "no");
    return buf;
}

// ---------------------------------------------------------------------------
// tek struct denetimi
// ---------------------------------------------------------------------------

StructAudit RunStructAudit(const AuditStruct& s) {
    StructAudit out;
    out.name = s.name;
    out.fieldCount = s.fields.size();

    // 1) alanlari sinifla: bilinen ofset + cozulebilir boyut -> yerlesim turu
    std::vector<const AuditField*> laid;
    laid.reserve(s.fields.size());
    std::vector<bool> okFlag(s.fields.size(), false);
    for (size_t i = 0; i < s.fields.size(); i++) {
        const AuditField& f = s.fields[i];
        if (f.offset < 0) {
            out.warnings.push_back("field '" + f.name + "' (" + f.type + "): offset unknown");
            continue;
        }
        if (ResolveFieldSize(f) == 0) {
            out.unknownType.push_back("field '" + f.name + "' (" + f.type +
                                      "): size unknown (elementSize=0, no canonical size)");
            continue;
        }
        laid.push_back(&f);
        okFlag[i] = true;
    }
    out.resolvableCount = laid.size(); // ofset + boyut cozulmus (hizalama uyarilari ok'u bozmaz)

    // 2) ofset sirasi + bitfield kume birlestirme (ayni ofset bitfield bool'lar
    //    TEK 1-bayt span'dir: UE bool bit paketleme; cakisma DEGILDIR)
    std::stable_sort(laid.begin(), laid.end(),
        [](const AuditField* a, const AuditField* b) { return a->offset < b->offset; });

    std::vector<Span> spans;
    for (const AuditField* f : laid) {
        const u64 sz = ResolveFieldSize(*f);
        if (!spans.empty() && IsBitfieldBool(*f) && spans.back().bit &&
            spans.back().off == (u64)f->offset) {
            spans.back().members++;
            continue;
        }
        Span sp;
        sp.off = (u64)f->offset;
        sp.size = sz;
        sp.lead = f;
        sp.bit = IsBitfieldBool(*f);
        spans.push_back(sp);
    }

    // 3) yerlesim yuruyusu: cakisma + bosluk + hizalama
    u64 cursor = s.inheritedSize > 0 ? (u64)s.inheritedSize : 0;
    u64 lastEnd = 0;
    bool firstSpan = true;
    for (const Span& sp : spans) {
        const u64 end = sp.off + sp.size;

        if (firstSpan && cursor == 0 && sp.off > 0) {
            // super boyutu bilinmiyor olabilir: baslangic boslugu sayma, uyar.
            // cursor YINE DE span sonuna cekilir - sonraki alanlar bu span'a
            // karsi cakisma denetiminden gecer (yoksa ilk span sonrasi
            // cakismalar sessizce yutulurdu - harness 94/107 iterasyonunda bulindi).
            out.warnings.push_back("first field '" + sp.lead->name + "' at " +
                                   HexW(sp.off) + ": " + HexW(sp.off) +
                                   " leading bytes unaccounted (inherited size unknown?)");
            cursor = std::max(cursor, end);
        } else if (sp.off < cursor) {
            const u64 prevStart = cursor > sp.size ? cursor - sp.size : 0; // onceki span baslangici (yaklasik)
            out.mismatches.push_back("field '" + sp.lead->name + "' offset " +
                                     HexW(sp.off) + " (size " + HexW(sp.size) +
                                     ") overlaps previous field span ending at " +
                                     HexW(cursor) + " (starts <= " + HexW(prevStart) + ")");
            okFlag[sp.lead - s.fields.data()] = false;
            cursor = std::max(cursor, end);
        } else {
            if (sp.off > cursor) out.gapBytes += sp.off - cursor;
            cursor = std::max(cursor, end);
        }

        // hizalama: skalerlerde dogal hizalama (cap 8), bitfield haric;
        // yapilandirilmis tiplerde evrensel 4-bayt taban (pow2-floor 16B
        // yapilar icin yanlis pozatif uretir - FQuat benzeri 16B float
        // yapilari 4-hizalidir).
        if (!sp.bit) {
            const std::string t = LowerCopy(sp.lead->type);
            const u64 align = IsScalarPropertyType(t) ? std::min<u64>(NaturalAlign(sp.size), 8) : 4;
            if (align > 1 && (sp.off % align) != 0) {
                out.warnings.push_back("field '" + sp.lead->name + "' offset " +
                                       HexW(sp.off) + " size " + HexW(sp.size) +
                                       ": alignment " + std::to_string(align) + " not met");
            }
        }

        lastEnd = std::max(lastEnd, end);
        firstSpan = false;
    }

    // 4) beyan edilen toplam boyuta karsi kontrol (PropertiesSize biliniyorsa)
    if (s.propertiesSize > 0 && lastEnd > 0) {
        if (lastEnd > s.propertiesSize) {
            out.mismatches.push_back("fields span " + HexW(lastEnd) +
                                     " exceeds declared PropertiesSize " + HexW(s.propertiesSize));
        } else if (cursor > 0) {
            out.gapBytes += (u64)s.propertiesSize - lastEnd;   // kuyruk boslugu
        }
    }

    for (bool ok : okFlag)
        if (ok) out.okCount++;
    return out;
}

// ---------------------------------------------------------------------------
// toplu denetim
// ---------------------------------------------------------------------------

TypeAuditReport AuditAll(const std::vector<AuditStruct>& structs, const NameHealth* gnames) {
    TypeAuditReport rep;
    for (const AuditStruct& s : structs) {
        StructAudit a = RunStructAudit(s);
        rep.totals.fields += a.fieldCount;
        rep.totals.resolvable += a.resolvableCount;
        rep.totals.gapBytes += a.gapBytes;
        rep.totals.unknownTypeCount += a.unknownType.size();
        rep.totals.mismatchCount += a.mismatches.size();
        rep.totals.warningCount += a.warnings.size();
        rep.perStruct.push_back(std::move(a));
    }
    rep.totals.structs = rep.perStruct.size();
    rep.totals.resolvablePct = rep.totals.fields
        ? 100.0 * (double)rep.totals.resolvable / (double)rep.totals.fields
        : 0.0;
    if (gnames) rep.gnames = *gnames;
    return rep;
}

// ---------------------------------------------------------------------------
// BuildText (binfold rapor deseni)
// ---------------------------------------------------------------------------

std::string TypeAuditReport::BuildText() const {
    std::string L;
    auto line = [&](const std::string& s) { L += s; L += '\n'; };
    auto hdr = [&](const std::string& t) { line("---- " + t + " ----"); };
    char buf[224];

    const size_t kMaxListed = 64;   // metin raporunda ilk N struct; tamami JSON'da
    const size_t kMaxNotes = 6;     // struct basina ilk N not satiri

    line("");
    line("TYPE AUDIT REPORT");
    snprintf(buf, sizeof(buf),
             "Structs: %llu  Fields: %llu  Resolvable: %.1f%%  Gap bytes: %llu  "
             "Unknown: %llu  Mismatch: %llu  Warnings: %llu",
             (unsigned long long)totals.structs, (unsigned long long)totals.fields,
             totals.resolvablePct, (unsigned long long)totals.gapBytes,
             (unsigned long long)totals.unknownTypeCount,
             (unsigned long long)totals.mismatchCount,
             (unsigned long long)totals.warningCount);
    line(buf);
    if (gnames) line("GNames health: " + FormatNameHealth(*gnames));
    line("");

    hdr("structs");
    for (size_t i = 0; i < perStruct.size(); i++) {
        const StructAudit& a = perStruct[i];
        const char* status = a.Ok() ? (a.warnings.empty() ? "OK" : "WARN")
                                    : (a.mismatches.empty() ? "UNKNOWN" : "MISMATCH");
        snprintf(buf, sizeof(buf),
                 "[%-8s] %-32s fields=%llu ok=%llu gap=0x%llX unknown=%llu mismatch=%llu warn=%llu",
                 status, a.name.c_str(),
                 (unsigned long long)a.fieldCount, (unsigned long long)a.okCount,
                 (unsigned long long)a.gapBytes,
                 (unsigned long long)a.unknownType.size(),
                 (unsigned long long)a.mismatches.size(),
                 (unsigned long long)a.warnings.size());
        line(buf);
        size_t shown = 0;
        for (const std::string& m : a.mismatches) {
            if (shown++ >= kMaxNotes) break;
            line("  mismatch: " + m);
        }
        for (const std::string& u : a.unknownType) {
            if (shown++ >= kMaxNotes) break;
            line("  unknown:  " + u);
        }
        for (const std::string& w : a.warnings) {
            if (shown++ >= kMaxNotes) break;
            line("  warning:  " + w);
        }
        if (i + 1 >= kMaxListed && perStruct.size() > kMaxListed) {
            snprintf(buf, sizeof(buf), "... +%llu more struct(s) - see type_audit.json",
                     (unsigned long long)(perStruct.size() - kMaxListed));
            line(buf);
            break;
        }
    }
    if (perStruct.empty()) line("(no structs collected)");

    line("");
    line("Summary: type audit complete - unknown sizes are reported, never guessed");
    return L;
}

// ---------------------------------------------------------------------------
// BuildJson (elle serilestirme; stabil alan adlari)
// ---------------------------------------------------------------------------

std::string TypeAuditReport::BuildJson() const {
    std::string out;
    out.reserve(4096);
    char num[160];

    out += "{\n  \"format\": \"dumperpro-type-audit\",\n  \"version\": 1,\n";
    snprintf(num, sizeof(num),
             "\"structs\": %llu, \"fields\": %llu, \"resolvable\": %llu, \"resolvablePct\": %.1f, "
             "\"gapBytes\": %llu, \"unknownTypeCount\": %llu, \"mismatchCount\": %llu, \"warningCount\": %llu",
             (unsigned long long)totals.structs, (unsigned long long)totals.fields,
             (unsigned long long)totals.resolvable, totals.resolvablePct,
             (unsigned long long)totals.gapBytes,
             (unsigned long long)totals.unknownTypeCount,
             (unsigned long long)totals.mismatchCount,
             (unsigned long long)totals.warningCount);
    out += "  \"totals\": { ";
    out += num;
    out += " },\n";

    if (gnames) {
        snprintf(num, sizeof(num),
                 "\"count\": %llu, \"printablePct\": %.1f, \"uniquePct\": %.1f, \"noneAnchor\": %s",
                 (unsigned long long)gnames->count, gnames->printablePct, gnames->uniquePct,
                 gnames->noneAnchor ? "true" : "false");
        out += "  \"gnamesHealth\": { ";
        out += num;
        out += " },\n";
    }

    out += "  \"perStruct\": [\n";
    for (size_t i = 0; i < perStruct.size(); i++) {
        const StructAudit& a = perStruct[i];
        out += "    { \"name\": " + JsonStr(a.name);
        snprintf(num, sizeof(num),
                 ", \"fieldCount\": %llu, \"okCount\": %llu, \"resolvableCount\": %llu, \"gapBytes\": %llu",
                 (unsigned long long)a.fieldCount, (unsigned long long)a.okCount,
                 (unsigned long long)a.resolvableCount, (unsigned long long)a.gapBytes);
        out += num;
        auto arr = [&](const char* key, const std::vector<std::string>& v) {
            out += ", \"" + std::string(key) + "\": [";
            for (size_t k = 0; k < v.size(); k++) {
                if (k) out += ", ";
                out += JsonStr(v[k]);
            }
            out += "]";
        };
        arr("unknownType", a.unknownType);
        arr("mismatches", a.mismatches);
        arr("warnings", a.warnings);
        out += " }";
        out += (i + 1 < perStruct.size()) ? ",\n" : "\n";
    }
    out += "  ]\n}\n";
    return out;
}

} // namespace dump
} // namespace dumper
