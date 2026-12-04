// ============================================================================
// DumperPro - CdoScraper.cpp
//
// ClassDefaultObject icerik okuyucu (REFERENCES 12.4). Tum deger yorumlama
// merkezi DataType::Decode uzerinden yapilir (float/int/bool bicimlendirme
// burada yeniden yazilmaz); FName cozumu UEContext::NameString ile, enum
// uyesi aramasi UEObject::GetEnumValues ile yapilir.
//
// Akis: Collect() GObjects uzerinden UClass'leri gezer, CDO'yu dogrular
// (RF_ClassDefaultObject + CDO->Class == UClass) ve property zincirindeki
// skaler uyelikleri CDO bellekinden okur. WriteFiles() iki yan dosyayi
// yazar; uygun CDO yoksa hicbir dosya olusmaz.
// ============================================================================

#include "dump/CdoScraper.h"
#include "dump/ResultExport.h"   // kDumperProVersion
#include "ue/ObjectArray.h"
#include "core/MemoryReader.h"
#include "core/DataType.h"
#include "utils/Logger.h"
#include "utils/StrUtil.h"
#include "utils/Progress.h"

#include <cmath>
#include <ctime>

namespace dumper {

namespace {

// ---- sert sinirlar --------------------------------------------------------
constexpr size_t kMaxMembersPerClass = 512;   // sinif basina uyelik cap'i
constexpr u64    kMaxCdoSize         = 0x10000;    // CDO bellek penceresi
constexpr size_t kMaxListedSkips     = 8;     // txt icinde tek tek listelenen uyelik
constexpr size_t kMaxListedClasses   = 64;    // txt footer'da listelenen sinif
constexpr size_t kMaxEnumEntries     = 4096;  // enum tablo cache ust siniri

// Width-controlled hex (SDKGenerator ile ayni sozlasmA)
std::string HexW(u64 v, int width) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%0*llX", width, (unsigned long long)v);
    return buf;
}

// JSON string kacis (Dumps.cpp / ResultExport.cpp ile ayni sozlasmA; ortak bir
// yardimci bulunmadigi icin modul yerel kopya)
std::string JsonEsc(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char ch : in) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", ch); out += b; }
                else out += (char)ch;
        }
    }
    return out;
}

std::string NowStamp() {
    std::time_t t = std::time(nullptr);
    std::tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char buf[64];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

std::string HexByte(u8 b) {
    char buf[8];
    snprintf(buf, sizeof(buf), "%02X", b);
    return buf;
}

// LE okuma yardimci (DataType ile ayni sozlasmA)
u64 RdLE(const u8* p, size_t n) {
    u64 v = 0;
    for (size_t k = 0; k < n; k++) v |= (u64)p[k] << (8 * k);
    return v;
}

// cop/sointu desenleri (32 ve 64 bit); tamsayi uyeliklerinde uyari uretir
bool GarbagePattern(u64 v, size_t n, std::string& which) {
    if (n == 4) {
        static const u32 p32[] = {0xCCCCCCCCu, 0xDEADBEEFu, 0xFEEEFEEEu, 0xBAADF00Du, 0xABABABABu};
        for (u32 p : p32) {
            if ((u32)v == p) { which = HexW(p, 8); return true; }
        }
    } else if (n == 8) {
        static const u64 p64[] = {0xCCCCCCCCCCCCCCCCull, 0xFEEEFEEEFEEEFEEEull,
                                  0xABABABABABABABABull, 0xDEADBEEFDEADBEEFull};
        for (u64 p : p64) {
            if (v == p) { which = HexW(p, 16); return true; }
        }
    }
    return false;
}

// NaN / Inf kontrolu (ham bitler uzerinden)
bool BadFloatBits(const u8* data, size_t n, std::string& what) {
    if (n == 4) {
        const u32 bits = (u32)RdLE(data, 4);
        float f = 0.f;
        std::memcpy(&f, &bits, 4);
        if (std::isnan(f)) { what = "NaN"; return true; }
        if (std::isinf(f)) { what = "Inf"; return true; }
    } else if (n == 8) {
        const u64 bits = RdLE(data, 8);
        double d = 0.0;
        std::memcpy(&d, &bits, 8);
        if (std::isnan(d)) { what = "NaN"; return true; }
        if (std::isinf(d)) { what = "Inf"; return true; }
    }
    return false;
}

// ---- enum tablo cache'i ---------------------------------------------------
// ayni UEnum nesnesi birkac property tarafindan isaret edilebilir; GetEnumValues
// zinciri her seferinde yeniden yurumemek icin adres bazli cache tutulur.
using EnumTable = std::vector<std::pair<std::string, int>>;

class EnumCache {
public:
    explicit EnumCache(UEContext& ctx) : ctx_(ctx) {}

    // enum nesnesi gecerli degilse / tablo bos ise nullptr doner
    const EnumTable* Table(u64 enumAddr) {
        if (!enumAddr) return nullptr;
        const auto it = map_.find(enumAddr);
        if (it != map_.end()) return it->second.empty() ? nullptr : &it->second;
        EnumTable t;
        if (ctx_.IsValidHeapPtr(enumAddr)) {
            UEObject e(&ctx_, enumAddr, -1);
            if (e.IsEnumObj()) {
                t = e.GetEnumValues();
                if (t.size() > kMaxEnumEntries) t.resize(kMaxEnumEntries); // bozuk tabloya karsi sinir
            }
        }
        auto ins = map_.emplace(enumAddr, std::move(t));
        return ins.first->second.empty() ? nullptr : &ins.first->second;
    }

private:
    UEContext& ctx_;
    std::unordered_map<u64, EnumTable> map_;
};

// ---- uyelik degerlendirme sonucu ------------------------------------------
struct MemberOutcome {
    enum class Kind { Emitted, Skipped, Complex };
    Kind kind = Kind::Skipped;
    CdoMember member;       // Emitted icin dolu
    std::string reason;     // Skipped icin sebep (ASCII-safe Turkce)
};

// property tipi -> DataType tipi (skaler sayisal uyelikler)
bool NumericDType(const std::string& tLow, DType& out) {
    static const std::map<std::string, DType> kMap = {
        {"int8property",    DType::I8},
        {"int16property",   DType::I16},
        {"intproperty",     DType::I32},
        {"int64property",   DType::I64},
        {"uint16property",  DType::U16},
        {"uint32property",  DType::U32},
        {"uint64property",  DType::U64},
        {"uint8property",   DType::U8},
        {"byteproperty",    DType::U8},
        {"floatproperty",   DType::F32},
        {"doubleproperty",  DType::F64},
    };
    const auto it = kMap.find(tLow);
    if (it == kMap.end()) return false;
    out = it->second;
    return true;
}

// degeri toplanmayan (yalnizca sayilan) karmasik/bilinmeyen tipler
bool IsComplexPropType(const std::string& tLow) {
    static const std::set<std::string> kComplex = {
        "structproperty", "arrayproperty", "setproperty", "mapproperty",
        "textproperty", "strproperty", "interfaceproperty",
        "delegateproperty", "multicastdelegateproperty",
        "multicastinlinedelegateproperty", "multicastsparsedelegateproperty",
        "weakobjectproperty", "lazyobjectproperty", "softobjectproperty",
    };
    return kComplex.count(tLow) > 0;
}

// ----------------------------------------------------------------------------
// DecodeCdoMember - tek bir property'nin CDO'daki degerini oku/yorumla
// (tum okumalar sinir kontrollu; her basarisizlik sebep ile raporlanir)
// ----------------------------------------------------------------------------
MemberOutcome DecodeCdoMember(UEContext& ctx, const UEObject::Prop& p,
                              u64 cdoAddr, u32 propsSize, EnumCache& enums) {
    MemberOutcome oc;
    IMemoryReader& r = *ctx.reader;
    const std::string tLow = str::Lower(str::Trim(p.type));

    // ---- karmasik tipler: yalnizca say (12.4 karari) -----------------------
    if (IsComplexPropType(tLow) || tLow.empty()) {
        oc.kind = MemberOutcome::Kind::Complex;
        return oc;
    }

    // ---- ortak sinir kontrolleri ------------------------------------------
    if (p.offset < 0) { oc.reason = "offset bilinmiyor"; return oc; }
    const u64 off = (u64)p.offset;

    // okunacak bayt araligi: dekod icin gercekten gereken uzunluk
    // (elementSize bilinmiyorsa uyelik atlanir; ham/uyari taramalari bununla sinirli)
    size_t span = 0;
    DType dtype = DType::U8;
    bool isBool = false, isName = false, isObject = false, isEnum = false;

    if (tLow == "boolproperty") {
        isBool = true; span = 1;
    } else if (tLow == "nameproperty") {
        isName = true; span = 8;
    } else if (tLow == "objectproperty" || tLow == "classproperty") {
        isObject = true; span = 8;
    } else if (tLow == "enumproperty" || (tLow == "byteproperty" && p.aux != 0)) {
        isEnum = true;
        if (p.elementSize <= 0) { oc.reason = "elementsize bilinmiyor"; return oc; }
        if (p.elementSize > 8)  { oc.reason = "elementsize enum icin fazla"; return oc; }
        span = (size_t)p.elementSize;
    } else if (NumericDType(tLow, dtype)) {
        const size_t need = DataType::SizeOf(dtype);
        if (p.elementSize <= 0)      { oc.reason = "elementsize bilinmiyor"; return oc; }
        if ((size_t)p.elementSize < need) { oc.reason = "elementsize kisa"; return oc; }
        span = need;
    } else {
        // bilinmeyen tip -> karmasik havuzunda say
        oc.kind = MemberOutcome::Kind::Complex;
        return oc;
    }

    if (off + span > kMaxCdoSize) {
        oc.reason = "offset " + HexW(kMaxCdoSize, 2) + " sinir asildi";
        return oc;
    }

    // ---- okuma -------------------------------------------------------------
    u8 buf[8] = {};
    if (!r.Read(cdoAddr + off, buf, span)) {
        oc.reason = "okuma basarisiz";
        return oc;
    }

    // ---- notlar (enum uyesi + uyari) ---------------------------------------
    std::vector<std::string> notes;
    auto addNote = [&](const std::string& s) { if (!s.empty()) notes.push_back(s); };

    if (p.arrayDim > 1) addNote("dizi: ilk eleman");
    if (propsSize > 0 && off + (u64)p.elementSize > (u64)propsSize)
        addNote("uyari: offset propsSize (" + HexW(propsSize, 2) + ") sinir disi");

    // ---- tipli yorumlama ---------------------------------------------------
    CdoMember m;
    m.name = p.name;
    m.type = p.type;
    for (size_t k = 0; k < span; k++) {
        if (k) m.raw += ' ';
        m.raw += HexByte(buf[k]);
    }

    if (isBool) {
        // ByteMask/FieldMask bit cikarma: FieldMask tek bit ise o biti, 0/0xFF
        // ise tum bayti bool olarak yorumla
        i32 fm = p.fieldMask ? p.fieldMask : p.byteMask;
        if (fm == 0 || fm == 0xFF) {
            const TypedValue tv = DataType::Decode(buf, span, DType::Bool);
            m.value = tv.value;
        } else {
            u32 bitIdx = 0;
            u32 fmu = (u32)fm & 0xFFu;
            while (bitIdx < 8 && !(fmu & (1u << bitIdx))) bitIdx++;
            if (bitIdx >= 8) bitIdx = 0;
            const TypedValue tv = DataType::Decode(buf, span, DType::Bit, (int)bitIdx);
            m.value = tv.value;
            addNote(tv.note);   // "bit N/0-7"
        }
    } else if (isName) {
        const i32 idx = (i32)(u32)RdLE(buf, 4);
        const i32 num = (i32)(u32)RdLE(buf + 4, 4);
        if (idx < 0) { oc.reason = "fname indeksi gecersiz"; return oc; }
        const std::string s = ctx.NameString(FNameValue{idx, num});
        if (s.empty()) { oc.reason = "fname havuzda cozulemedi"; return oc; }
        m.value = s;
    } else if (isObject) {
        const u64 ptr = RdLE(buf, 8);
        if (ptr == 0) {
            m.value = "none";
        } else if (!ctx.IsValidHeapPtr(ptr)) {
            oc.reason = "hedef nesne isaretcisi gecersiz";
            return oc;
        } else {
            UEObject o(&ctx, ptr, -1);
            const std::string cls = o.GetClassName();
            if (cls.empty()) { oc.reason = "hedef nesne cozulemedi"; return oc; }
            std::string path = o.GetPathName();
            if (path.empty()) path = o.GetName();
            m.value = cls + "'" + path + "'";
        }
    } else if (isEnum) {
        const u64 v = RdLE(buf, span);
        char nb[32];
        snprintf(nb, sizeof(nb), "%llu", (unsigned long long)v);
        m.value = nb;
        if (const EnumTable* table = enums.Table(p.aux)) {
            // UEnum degerleri uint8 depolar; daha genis/garbage okumalar yalnizca sayisal raporlanir
            if (v <= 0xFFu) {
                for (const auto& kv : *table) {
                    if (kv.second == (int)v) { addNote(kv.first); break; }
                }
            }
        }
    } else {
        const TypedValue tv = DataType::Decode(buf, span, dtype);
        if (!tv.ok) { oc.reason = "yorum basarisiz"; return oc; }
        m.value = tv.value;

        // nanoplanlanabilirlik uyarilari (deger yine de yayinlanir)
        std::string w;
        if (DataType::IsFloat(dtype) && BadFloatBits(buf, span, w)) {
            addNote(std::string("uyari: ") + w + " float degeri");
        } else if (DataType::IsInteger(dtype) &&
                   GarbagePattern(RdLE(buf, span), span, w)) {
            addNote("uyari: sointu desen " + w);
        }
    }

    oc.kind = MemberOutcome::Kind::Emitted;
    for (size_t k = 0; k < notes.size(); k++) {
        if (k) m.note += "; ";
        m.note += notes[k];
    }
    oc.member = std::move(m);
    return oc;
}

} // namespace

// ============================================================================
// Collect - GObjects -> UClass -> dogrulanmis CDO -> uyelik degerleri
// ============================================================================

CdoResult CdoScraper::Collect(UEContext& ctx) {
    CdoResult res;
    ObjectArray* objs = ctx.objects;
    if (!objs || !objs->IsReady() || !ctx.reader) return res;

    const i32 num = objs->Num();
    if (num <= 0) return res;

    EnumCache enums(ctx);
    const bool cdoOffKnown = ctx.off.clsCDOOff != 0;

    Progress p("CDO", (u64)num);
    for (i32 i = 0; i < num; i++) {
        const u64 addr = objs->ObjectAt(i);   // gecersiz indeks -> 0
        p.Add();
        if (!addr) continue;

        UEObject o(&ctx, addr, i);
        if (!o.IsClassObj()) continue;        // yalnizca UClass nesneleri
        const std::string name = o.GetName();
        if (name.empty()) continue;

        // class.cdo bu kosmada bilinmiyorsa sessizce say (asla hata dondurme)
        if (!cdoOffKnown) {
            res.skipped.push_back({name, "cdo_offset_bilinmiyor"});
            continue;
        }

        const u64 cdo = o.GetCDO();
        if (!cdo) {
            res.skipped.push_back({name, "cdo_yok"});
            continue;
        }

        // ---- dogrulama: RF_ClassDefaultObject + CDO->Class == UClass ----
        const u32 flags  = ctx.reader->ReadU32Or(cdo + ctx.off.objFlagsOff, 0);
        const u64 cdoCls = ctx.reader->ReadPtrOr(cdo + ctx.off.objClassOff, 0);
        if (!(flags & UEOffsets::kCDOFlag) || cdoCls != addr) {
            res.skipped.push_back({name, "cdo_eslesmedi"});
            continue;
        }

        // ---- uyelik okuma --------------------------------------------------
        CdoClassData cd;
        cd.name    = name;
        cd.clsAddr = addr;
        cd.cdoAddr = cdo;
        const u32 propsSize = o.GetPropertiesSize();

        std::vector<UEObject::Prop> props = o.GetProperties();
        if (props.size() > kMaxMembersPerClass) {
            props.resize(kMaxMembersPerClass);
            cd.truncated = true;
        }

        for (const UEObject::Prop& prop : props) {
            MemberOutcome oc = DecodeCdoMember(ctx, prop, cdo, propsSize, enums);
            switch (oc.kind) {
            case MemberOutcome::Kind::Emitted:
                if (!oc.member.note.empty() &&
                    str::StartsWith(oc.member.note, "uyari:"))
                    cd.warnings++;
                cd.members.push_back(std::move(oc.member));
                break;
            case MemberOutcome::Kind::Complex:
                cd.skippedComplex++;
                break;
            case MemberOutcome::Kind::Skipped:
                cd.skippedMems.push_back({prop.name, oc.reason});
                break;
            }
        }

        res.classes.push_back(std::move(cd));
    }

    p.Done(std::to_string(res.classes.size()) + " sinif / " +
           std::to_string(res.MemberCount()) + " uyelik");
    return res;
}

// ============================================================================
// FindClass / MemberCount / dosya adlari
// ============================================================================

const CdoClassData* CdoScraper::FindClass(const CdoResult& res, const std::string& className) {
    for (const CdoClassData& c : res.classes) {
        if (c.name == className) return &c;
    }
    return nullptr;
}

size_t CdoResult::MemberCount() const {
    size_t n = 0;
    for (const CdoClassData& c : classes) n += c.members.size();
    return n;
}

std::string CdoScraper::TxtName(const std::string& game) {
    return str::SanitizeIdent(game) + "_defaults.txt";
}

std::string CdoScraper::JsonName(const std::string& game) {
    return str::SanitizeIdent(game) + "_defaults.json";
}

// ============================================================================
// WriteFiles - <game>_defaults.txt + <game>_defaults.json
// ============================================================================

bool CdoScraper::WriteFiles(const CdoResult& res, const std::string& game,
                            const fs::path& outDir) {
    // sifir maliyetli basarisizlik modu: uygun CDO yok -> hic dosya yazma
    if (res.Empty()) return false;

    const std::string txtName  = TxtName(game);
    const std::string jsonName = JsonName(game);
    bool ok = true;

    // ---- insan-okur ozet ---------------------------------------------------
    {
        const fs::path file = outDir / txtName;
        std::ofstream os(file, std::ios::binary | std::ios::trunc);
        if (!os.good()) {
            Log::Err("cannot open %s for writing", file.string().c_str());
            ok = false;
        } else {
            os << "// DumperPro CDO varsayilan degerleri - " << game << "\n";
            os << "// Kaynak: ClassDefaultObject icerikleri (RF_ClassDefaultObject +\n";
            os << "// Class eslesmesi dogrulanmis; offset'ler SDK header yorumlariyla ayni)\n";
            os << "// Format: <member> = <deger> (<property tipi>) [not]\n";
            os << "// Sinif: " << res.classes.size()
               << ", uyelik: " << res.MemberCount()
               << ", atlanan sinif: " << res.skipped.size() << "\n\n";

            for (const CdoClassData& c : res.classes) {
                os << c.name << " (CDO @ " << HexW(c.cdoAddr, 12) << ", "
                   << c.members.size() << " uyelik)\n";
                for (const CdoMember& m : c.members) {
                    os << "    " << m.name << " = " << m.value << " (" << m.type << ")";
                    if (!m.note.empty()) os << " [" << m.note << "]";
                    os << "\n";
                }
                // tek tek raporlanan atlamalar (ilk kMaxListedSkips kadar)
                size_t listed = 0;
                for (const CdoSkippedMember& s : c.skippedMems) {
                    if (listed++ >= kMaxListedSkips) break;
                    os << "    ; atlandi: " << s.name << " - " << s.reason << "\n";
                }
                if (c.skippedMems.size() > kMaxListedSkips)
                    os << "    ; ... " << (c.skippedMems.size() - kMaxListedSkips)
                       << " uyelik daha atlandi\n";
                if (c.skippedComplex)
                    os << "    ; karmasik tip ozeti: " << c.skippedComplex
                       << " uyelik toplanmadi (Struct/Array/Map/Set/Text/Str/Delegate)\n";
                if (c.truncated)
                    os << "    ; uyelik " << kMaxMembersPerClass
                       << " sinirina kesildi (sinif gecerli)\n";
                if (c.warnings)
                    os << "    ; uyari sayisi: " << c.warnings << "\n";
                os << "\n";
            }

            // ---- atlanan siniflar footer'i ---------------------------------
            if (!res.skipped.empty()) {
                os << "// Atlanan siniflar: " << res.skipped.size() << " adet\n";
                size_t listed = 0;
                for (const CdoSkip& s : res.skipped) {
                    if (listed++ >= kMaxListedClasses) break;
                    os << "//   " << s.name << ": " << s.reason << "\n";
                }
                if (res.skipped.size() > kMaxListedClasses)
                    os << "//   ... ve " << (res.skipped.size() - kMaxListedClasses)
                       << " sinif daha (tam liste JSON'da)\n";
            }

            os.flush();
            if (!os.good()) {
                Log::Err("write failed: %s", file.string().c_str());
                ok = false;
            }
        }
    }

    // ---- makine-okur karsiligi ---------------------------------------------
    {
        const fs::path file = outDir / jsonName;
        std::ofstream os(file, std::ios::binary | std::ios::trunc);
        if (!os.good()) {
            Log::Err("cannot open %s for writing", file.string().c_str());
            ok = false;
        } else {
            os << "{\n";
            os << "  \"format\": \"dumperpro-cdo-defaults\",\n";
            os << "  \"version\": 1,\n";
            os << "  \"tool\": \"DumperPro " << kDumperProVersion << "\",\n";
            os << "  \"game\": \"" << JsonEsc(game) << "\",\n";
            os << "  \"generated\": \"" << NowStamp() << "\",\n";
            os << "  \"classCount\": " << res.classes.size() << ",\n";
            os << "  \"memberCount\": " << res.MemberCount() << ",\n";
            os << "  \"classes\": [\n";

            for (size_t i = 0; i < res.classes.size(); i++) {
                const CdoClassData& c = res.classes[i];
                os << "    {\n";
                os << "      \"name\": \"" << JsonEsc(c.name) << "\",\n";
                os << "      \"class\": \"" << HexW(c.clsAddr, 12) << "\",\n";
                os << "      \"cdo\": \"" << HexW(c.cdoAddr, 12) << "\",\n";
                os << "      \"truncated\": " << (c.truncated ? "true" : "false") << ",\n";
                os << "      \"skippedComplex\": " << c.skippedComplex << ",\n";

                if (c.members.empty()) {
                    os << "      \"members\": []";
                } else {
                    os << "      \"members\": [\n";
                    for (size_t k = 0; k < c.members.size(); k++) {
                        const CdoMember& m = c.members[k];
                        os << "        {\"name\": \"" << JsonEsc(m.name)
                           << "\", \"type\": \"" << JsonEsc(m.type)
                           << "\", \"value\": \"" << JsonEsc(m.value)
                           << "\", \"raw\": \"" << JsonEsc(m.raw) << "\"";
                        if (!m.note.empty()) os << ", \"note\": \"" << JsonEsc(m.note) << "\"";
                        os << "}" << (k + 1 < c.members.size() ? "," : "") << "\n";
                    }
                    os << "      ]";
                }

                if (c.skippedMems.empty()) {
                    os << "\n    }" << (i + 1 < res.classes.size() ? "," : "") << "\n";
                } else {
                    os << ",\n      \"skippedMembers\": [\n";
                    for (size_t k = 0; k < c.skippedMems.size(); k++) {
                        const CdoSkippedMember& s = c.skippedMems[k];
                        os << "        {\"name\": \"" << JsonEsc(s.name)
                           << "\", \"reason\": \"" << JsonEsc(s.reason) << "\"}"
                           << (k + 1 < c.skippedMems.size() ? "," : "") << "\n";
                    }
                    os << "      ]\n    }" << (i + 1 < res.classes.size() ? "," : "") << "\n";
                }
            }

            os << "  ],\n";
            os << "  \"skipped\": [\n";
            for (size_t i = 0; i < res.skipped.size(); i++) {
                const CdoSkip& s = res.skipped[i];
                os << "    {\"name\": \"" << JsonEsc(s.name)
                   << "\", \"reason\": \"" << JsonEsc(s.reason) << "\"}"
                   << (i + 1 < res.skipped.size() ? "," : "") << "\n";
            }
            os << "  ]\n";
            os << "}\n";
            os.flush();
            if (!os.good()) {
                Log::Err("write failed: %s", file.string().c_str());
                ok = false;
            }
        }
    }

    if (ok)
        Log::Debug("CDO defaults dosyalari yazildi: %s, %s", txtName.c_str(), jsonName.c_str());
    return ok;
}

} // namespace dumper
