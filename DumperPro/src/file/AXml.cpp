// ============================================================================
// DumperPro - AXml.cpp
//
// Android binary XML (AXML) parser. Bayt duzeni AOSP
// frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h eslestinde
// uygulanmistir (detaylar icin AXml.h basligina bakiniz).
//
// Hat (pipeline):
//   1. ust chunk (RES_XML_TYPE 0x0003) dogrulamasi
//   2. string havuzu (0x0001): UTF-16LE varint / UTF-8 varint uzunluklar,
//      girdiler 4 bayt hizali (aapt uyumu), gecersiz indeks -> bos string
//   3. kaynak haritasi (0x0180): string indeksi -> android ozellik kimligi
//   4. node yuruyusu: START/END_NAMESPACE (kapsam yigini), START/END_ELEMENT
//      (agac yigini), CDATA; bilinmeyen/RES_NULL chunk'lar `size` ile atlanir
//   5. Res_value gosterimi: REFERENCE/ATTRIBUTE/FLOAT/DIMENSION/FRACTION/
//      INT_DEC/INT_HEX/INT_BOOLEAN + ham string tercih kurali
//
// Sinir guardlari: 64 MB manifest, 100000 string, element basina 4096
// ozellik, 64 derinlik - asilanda Turkce hata ile parse basarisiz olur.
// ============================================================================

#include "file/AXml.h"
#include "utils/StrUtil.h"

#include <cmath>

namespace dumper {

namespace {

// ---- sinirlar (guvenlik guardlari) ----
constexpr size_t kMaxManifestBytes = 64ull * 1024 * 1024;   // 64 MB
constexpr u32 kMaxStringCount = 100000;
constexpr u32 kMaxAttrsPerElement = 4096;
constexpr size_t kMaxTreeDepth = 64;

// ---- chunk turleri (ResourceTypes.h) ----
constexpr u16 RES_NULL_TYPE = 0x0000;                 // sonda dolgu chunk'i
constexpr u16 RES_STRING_POOL_TYPE = 0x0001;
constexpr u16 RES_XML_TYPE = 0x0003;
constexpr u16 RES_XML_START_NAMESPACE_TYPE = 0x0100;
constexpr u16 RES_XML_END_NAMESPACE_TYPE = 0x0101;
constexpr u16 RES_XML_START_ELEMENT_TYPE = 0x0102;
constexpr u16 RES_XML_END_ELEMENT_TYPE = 0x0103;
constexpr u16 RES_XML_CDATA_TYPE = 0x0104;
constexpr u16 RES_XML_RESOURCE_MAP_TYPE = 0x0180;

// ---- Res_value::dataType ----
constexpr u8 VALUE_TYPE_NULL = 0x00;
constexpr u8 VALUE_TYPE_REFERENCE = 0x01;
constexpr u8 VALUE_TYPE_ATTRIBUTE = 0x02;
constexpr u8 VALUE_TYPE_STRING = 0x03;
constexpr u8 VALUE_TYPE_FLOAT = 0x04;
constexpr u8 VALUE_TYPE_DIMENSION = 0x05;
constexpr u8 VALUE_TYPE_FRACTION = 0x06;
constexpr u8 VALUE_TYPE_DYNAMIC_REFERENCE = 0x07;
constexpr u8 VALUE_TYPE_INT_DEC = 0x10;
constexpr u8 VALUE_TYPE_INT_HEX = 0x11;
constexpr u8 VALUE_TYPE_INT_BOOLEAN = 0x12;

constexpr u32 UTF8_POOL_FLAG = 0x100u;                // ResStringPool_header::flags

inline u16 Rd16(const u8* p) {
    return (u16)(p[0] | ((u16)p[1] << 8));
}
inline u32 Rd32(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

// ResChunk_header: type(2) headerSize(2) size(4)
struct ChunkHdr {
    u16 type;
    u16 headerSize;
    u32 size;
};

bool ReadChunkHdr(const u8* d, size_t sz, size_t off, ChunkHdr& h) {
    if (!d || off + 8 > sz) return false;
    h.type = Rd16(d + off);
    h.headerSize = Rd16(d + off + 2);
    h.size = Rd32(d + off + 4);
    return true;
}

std::string ChunkTypeStr(u16 t) {
    char b[8];
    snprintf(b, sizeof(b), "0x%04x", (unsigned)t);
    return b;
}

// ---------------------------------------------------------------------------
// String havuzu
// ---------------------------------------------------------------------------
struct Pool {
    std::vector<std::string> strings;
    bool utf8 = false;
    size_t decodedBytes = 0;
};

// UTF-16 girdi uzunlugu: ilk u16'nin yuksek biti isaretli ise ikinci u16 devam
// (len = ((first & 0x7FFF) << 16) | second)
bool ReadU16VarLen(const u8* d, size_t sz, size_t off, size_t& len, size_t& consumed) {
    if (off + 2 > sz) return false;
    const u16 first = Rd16(d + off);
    if (first & 0x8000u) {
        if (off + 4 > sz) return false;
        len = ((size_t)(first & 0x7FFFu) << 16) | Rd16(d + off + 2);
        consumed = 4;
    } else {
        len = first;
        consumed = 2;
    }
    return true;
}

// UTF-8 girdi uzunlugu varint: yuksek bit isaretliyse 2 bayt
// (len = ((b0 & 0x7F) << 8) | b1)
bool ReadU8VarLen(const u8* d, size_t sz, size_t off, size_t& len, size_t& consumed) {
    if (off >= sz) return false;
    const u8 b0 = d[off];
    if (b0 & 0x80u) {
        if (off + 2 > sz) return false;
        len = ((size_t)(b0 & 0x7Fu) << 8) | d[off + 1];
        consumed = 2;
    } else {
        len = b0;
        consumed = 1;
    }
    return true;
}

// UTF-16LE kod birimlerini UTF-8'e cevir (str::WideToUtf8 surrogat ciftlerini
// de cozer; BMP-disi karakterler dahil)
std::string Utf16ToUtf8(const u8* p, size_t units) {
    std::u16string w;
    w.reserve(units);
    for (size_t i = 0; i < units; i++)
        w.push_back((u16)(p[2 * i] | ((u16)p[2 * i + 1] << 8)));
    // char16_t ve u16 ayni boyuttadir (ikisi de 16 bit)
    return str::WideToUtf8(reinterpret_cast<const u16*>(w.data()), w.size());
}

bool ParseStringPool(const u8* d, size_t sz, size_t off, const ChunkHdr& h,
                     Pool& pool, std::string& err) {
    // ResStringPool_header: chunk(8) + stringCount(4) styleCount(4) flags(4)
    //                       stringsStart(4) stylesStart(4) = 28 bayt
    if (h.headerSize < 28) {
        err = "header kisa (28 bayt bekleniyor)";
        return false;
    }
    if (off + h.headerSize > sz) {
        err = "header dosya disina tasiyor";
        return false;
    }
    const u32 stringCount = Rd32(d + off + 8);
    const u32 styleCount = Rd32(d + off + 12);
    const u32 flags = Rd32(d + off + 16);
    const u32 stringsStart = Rd32(d + off + 20);
    // stylesStart kullanilmaz (manifest stilleri raporlanmaz)
    if (stringCount > kMaxStringCount) {
        err = "string sayisi sinir asimi (" + std::to_string(stringCount) + " > 100000)";
        return false;
    }
    pool.utf8 = (flags & UTF8_POOL_FLAG) != 0;

    const size_t offTable = off + h.headerSize;             // u32 offset tablosu
    const size_t tableBytes = (size_t)stringCount * 4 + (size_t)styleCount * 4;
    if (offTable + tableBytes > sz) {
        err = "offset tablosu dosya disina tasiyor";
        return false;
    }
    const size_t dataBase = off + stringsStart;             // offset'ler chunk'a gore
    if (stringsStart > sz - off) {
        err = "string verisi baslangici dosya disinda";
        return false;
    }

    for (u32 i = 0; i < stringCount; i++) {
        const u32 rel = Rd32(d + offTable + (size_t)i * 4);
        std::string s;
        if (dataBase + rel <= sz) {
            const size_t pos = dataBase + rel;
            if (pool.utf8) {
                // varint A = UTF-16 kod birim sayisi, varint B = UTF-8 bayt
                // sayisi, sonra B bayt + 0x00 sonlandirici
                size_t units = 0, c1 = 0, bytes = 0, c2 = 0;
                if (ReadU8VarLen(d, sz, pos, units, c1) &&
                    ReadU8VarLen(d, sz, pos + c1, bytes, c2) &&
                    pos + c1 + c2 + bytes <= sz) {
                    // UTF-8 baytlari dogrudan gecirilir (manifest stringleri
                    // pratikte ASCII'dir; bozuk diziler oldugu gibi kalir)
                    s.assign((const char*)d + pos + c1 + c2, bytes);
                }
            } else {
                // varint uzunluk + UTF-16LE kod birimleri + 0x0000 sonlandirici
                size_t units = 0, c1 = 0;
                if (ReadU16VarLen(d, sz, pos, units, c1) &&
                    pos + c1 + units * 2 <= sz) {
                    s = Utf16ToUtf8(d + pos + c1, units);
                }
            }
        }
        // gecersiz/kesik indeks -> bos string (asla crash yok)
        pool.decodedBytes += s.size();
        pool.strings.push_back(std::move(s));
    }
    return true;
}

std::string PoolStr(const Pool& pool, i32 idx) {
    if (idx < 0 || (size_t)idx >= pool.strings.size()) return "";
    return pool.strings[(size_t)idx];
}

// ---------------------------------------------------------------------------
// Res_value gosterimi (ResourceTypes.h dataType tablosu)
// ---------------------------------------------------------------------------
std::string DimensionUnitName(u32 u) {
    switch (u) {
        case 0: return "px";
        case 1: return "dip";
        case 2: return "sp";
        case 3: return "pt";
        case 4: return "in";
        case 5: return "mm";
        default: return "u" + std::to_string(u);
    }
}

std::string TypedValueDisplay(const Pool& pool, u8 dataType, u32 data) {
    char buf[64];
    switch (dataType) {
        case VALUE_TYPE_NULL:
            return "-";
        case VALUE_TYPE_REFERENCE:
            snprintf(buf, sizeof(buf), "@0x%08x", (unsigned)data);
            return buf;
        case VALUE_TYPE_ATTRIBUTE:
            snprintf(buf, sizeof(buf), "?0x%08x", (unsigned)data);
            return buf;
        case VALUE_TYPE_STRING:
            return PoolStr(pool, (i32)data);
        case VALUE_TYPE_FLOAT: {
            float f = 0.0f;
            memcpy(&f, &data, sizeof(f));
            snprintf(buf, sizeof(buf), "%.6g", (double)f);
            return buf;
        }
        case VALUE_TYPE_DIMENSION:
        case VALUE_TYPE_FRACTION: {
            // AOSP ResourceTypes.cpp print_complex / TypedValue.complexToFloat
            // birebir: mantissa = data & (0xffffff << 8), radix = (data >> 4) & 0x3,
            // birim = data & 0xf (LOW nibble). RADIX_MULTS = { 1/2^8, 1/2^15,
            // 1/2^23, 1/2^31 } (MANTISSA_MULT = 1/(1<<8) ile carpilir).
            const i32 mantissa = (i32)(data & 0xFFFFFF00u);
            const u32 radix = (data >> 4) & 0x3u;
            static const double kRadixMult[4] = {
                1.0 / 256.0,                        // radix 0: 23p0  -> 1/2^8
                1.0 / (256.0 * 128.0),              // radix 1: 16p7  -> 1/2^15
                1.0 / (256.0 * 32768.0),            // radix 2: 8p15  -> 1/2^23
                1.0 / (256.0 * 8388608.0)           // radix 3: 0p23  -> 1/2^31
            };
            double v = (double)mantissa * kRadixMult[radix];
            const u32 unit = data & 0xFu;
            std::string us;
            if (dataType == VALUE_TYPE_FRACTION) {
                // kesir degeri 0..1 araliginda saklanir (0.5 = %50);
                // TypedValue.coerceToString yuzde olarak *100 yazar
                us = (unit == 0) ? "%" : (unit == 1) ? "%p" : ("u" + std::to_string(unit));
                v *= 100.0;
            } else {
                us = DimensionUnitName(unit);
            }
            char num[48];
            if (std::fabs(v - std::round(v)) < 1e-6)
                snprintf(num, sizeof(num), "%.0f", v);
            else
                snprintf(num, sizeof(num), "%.2f", v);
            return std::string(num) + us;
        }
        case VALUE_TYPE_DYNAMIC_REFERENCE:
            snprintf(buf, sizeof(buf), "@0x%08x (dinamik)", (unsigned)data);
            return buf;
        case VALUE_TYPE_INT_DEC:
            snprintf(buf, sizeof(buf), "%d", (i32)data);
            return buf;
        case VALUE_TYPE_INT_HEX:
            snprintf(buf, sizeof(buf), "0x%x", (unsigned)data);
            return buf;
        case VALUE_TYPE_INT_BOOLEAN:
            return data != 0 ? "true" : "false";
        default:
            snprintf(buf, sizeof(buf), "0x%08x", (unsigned)data);
            return buf;
    }
}

// ---------------------------------------------------------------------------
// rapor yardimcilari
// ---------------------------------------------------------------------------
// deger gosterimi: ham string varsa o, yoksa tipli gosterim
// ("1.2.3" (string) / "12" (int) gibi tekrarlar anlamsizdir)
std::string ValueOf(const AXmlAttribute& a) {
    return a.rawValue.empty() ? a.typedDisplay : a.rawValue;
}

// yerel ad VEYA bilinen kimlik ile ozellik arama (kimlik once: AAPT android
// namespace'li ozellikleri haritadan tasiyor; harita yoksa yerel ad kalir)
const AXmlAttribute* FindAttr(const AXmlElement& e, const char* localName, u32 knownId = 0) {
    if (knownId != 0) {
        for (const AXmlAttribute& a : e.attrs)
            if (a.resId == knownId) return &a;
    }
    for (const AXmlAttribute& a : e.attrs)
        if (a.name == localName) return &a;
    return nullptr;
}

// boolean ozellik: evet/hayir (ozellik yoksa "-")
std::string EvetHayir(const AXmlAttribute* a) {
    if (!a) return "-";
    const std::string v = ValueOf(*a);
    return (v == "true" || v == "1") ? "evet" : "hayir";
}

} // namespace

// ---------------------------------------------------------------------------
// agac arama yardimcilari
// ---------------------------------------------------------------------------
const AXmlElement* AXmlDocument::FindFirst(const std::string& name) const {
    if (!root) return nullptr;
    std::vector<const AXmlElement*> st;
    st.push_back(root.get());
    while (!st.empty()) {
        const AXmlElement* e = st.back();
        st.pop_back();
        if (e->name == name) return e;
        for (auto it = e->children.rbegin(); it != e->children.rend(); ++it)
            st.push_back(it->get());
    }
    return nullptr;
}

void AXmlDocument::FindAll(const std::string& name, std::vector<const AXmlElement*>& out) const {
    if (!root) return;
    std::vector<const AXmlElement*> st;
    st.push_back(root.get());
    while (!st.empty()) {
        const AXmlElement* e = st.back();
        st.pop_back();
        if (e->name == name) out.push_back(e);
        for (auto it = e->children.rbegin(); it != e->children.rend(); ++it)
            st.push_back(it->get());
    }
}

const AXmlAttribute* AXmlDocument::Attr(const AXmlElement& e, const std::string& localName) const {
    for (const AXmlAttribute& a : e.attrs)
        if (a.name == localName) return &a;
    return nullptr;
}

// ---------------------------------------------------------------------------
// bilinen android ozellik kimlikleri (yalnizca bu liste - ekstra tahmin yok)
// ---------------------------------------------------------------------------
const char* AXml::KnownAttrLocalName(u32 resId) {
    switch (resId) {
        case 0x0101021b: return "versionCode";
        case 0x0101021c: return "versionName";
        case 0x0101020c: return "minSdkVersion";
        case 0x01010270: return "targetSdkVersion";
        case 0x01010572: return "compileSdkVersion";
        case 0x01010573: return "compileSdkVersionCodename";
        case 0x01010003: return "name";
        case 0x01010001: return "label";
        case 0x0101000f: return "debuggable";
        case 0x010102d4: return "extractNativeLibs";
        default: return nullptr;
    }
}

// ---------------------------------------------------------------------------
// Parse: node yuruyusu (acik yiginlarla agac insasi)
// ---------------------------------------------------------------------------
bool AXml::Parse(const u8* data, size_t size, AXmlDocument& doc) {
    doc = AXmlDocument{};
    if (!data || size < 8) {
        doc.lastError = "dosya cok kucuk (8 baytdan az)";
        return false;
    }
    if (size > kMaxManifestBytes) {
        doc.lastError = "manifest cok buyuk (64 MB siniri asildi)";
        return false;
    }

    ChunkHdr top;
    if (!ReadChunkHdr(data, size, 0, top)) {
        doc.lastError = "ust chunk header okunamadi";
        return false;
    }
    if (top.type != RES_XML_TYPE) {
        doc.lastError = "ust chunk turu RES_XML_TYPE degil (" +
                        ChunkTypeStr(top.type) + ", 0x0003 bekleniyor)";
        return false;
    }
    if (top.headerSize < 8 || top.headerSize > size) {
        doc.lastError = "ust chunk headerSize gecersiz";
        return false;
    }
    // top.size tipik olarak dosya buyuklugudur; kesik dosyada yuruyus
    // gercek boyut ile sinirlanir ve asagida hata uretir
    const size_t end = (top.size >= 8 && (size_t)top.size <= size) ? (size_t)top.size : size;

    Pool pool;
    bool havePool = false;
    std::vector<u32> resMap;
    // acik namespace bildirimleri (onek, uri) - kapsam yigini
    std::vector<std::pair<std::string, std::string>> nsStack;
    // acik elementler - agac yigini
    std::vector<AXmlElement*> elStack;

    size_t off = top.headerSize;
    while (off + 8 <= end) {
        ChunkHdr h;
        if (!ReadChunkHdr(data, size, off, h)) {
            doc.lastError = "alt chunk header kesik (ofset " + std::to_string(off) + ")";
            return false;
        }
        if (h.size < 8 || off + h.size > end) {
            doc.lastError = "chunk boyutu dosya disina tasiyor (tur " +
                            ChunkTypeStr(h.type) + ", ofset " + std::to_string(off) + ")";
            return false;
        }

        switch (h.type) {
            case RES_STRING_POOL_TYPE: {
                if (havePool) break;   // tek havuz beklenir; fazlasini atla
                std::string perr;
                if (!ParseStringPool(data, size, off, h, pool, perr)) {
                    doc.lastError = "string havuzu: " + perr;
                    return false;
                }
                havePool = true;
                doc.poolCount = pool.strings.size();
                doc.poolEncoding = pool.utf8 ? "utf8" : "utf16";
                doc.poolBytes = pool.decodedBytes;
                break;
            }
            case RES_XML_RESOURCE_MAP_TYPE: {
                // uint32 dizisi: girdi i = string havuzu indeksi i'nin kimligi
                if (h.headerSize > h.size) {
                    doc.lastError = "kaynak haritasi headerSize gecersiz";
                    return false;
                }
                const size_t payload = h.size - h.headerSize;
                const size_t n = payload / 4;
                if (off + h.headerSize + n * 4 > size) {
                    doc.lastError = "kaynak haritasi dosya disina tasiyor";
                    return false;
                }
                resMap.reserve(n);
                for (size_t i = 0; i < n; i++)
                    resMap.push_back(Rd32(data + off + h.headerSize + i * 4));
                doc.hasResourceMap = true;
                doc.resourceMapCount = resMap.size();
                break;
            }
            case RES_XML_START_NAMESPACE_TYPE: {
                // node(16) + prefix(4) + uri(4) = 24
                if (h.size < 24) {
                    doc.lastError = "start-namespace chunk kisa";
                    return false;
                }
                const std::string prefix = PoolStr(pool, (i32)Rd32(data + off + 16));
                const std::string uri = PoolStr(pool, (i32)Rd32(data + off + 20));
                nsStack.emplace_back(prefix, uri);
                doc.namespaces.emplace_back(prefix, uri);
                doc.namespaceCount++;
                break;
            }
            case RES_XML_END_NAMESPACE_TYPE: {
                if (h.size < 24) {
                    doc.lastError = "end-namespace chunk kisa";
                    return false;
                }
                if (!nsStack.empty()) {
                    nsStack.pop_back();
                } else if (doc.treeIssue.empty()) {
                    const u32 line = Rd32(data + off + 8);
                    doc.treeIssue = "fazladan end-namespace (satir " + std::to_string(line) + ")";
                }
                break;
            }
            case RES_XML_START_ELEMENT_TYPE: {
                // node(16) + attrExt(20) + attributeCount * attributeSize
                if (h.headerSize < 36 || h.size < (u32)h.headerSize) {
                    doc.lastError = "start-element header kisa (36 bayt bekleniyor)";
                    return false;
                }
                const u32 line = Rd32(data + off + 8);
                const i32 nsIdx = (i32)Rd32(data + off + 16);
                const i32 nameIdx = (i32)Rd32(data + off + 20);
                const u16 attributeStart = Rd16(data + off + 24);
                const u16 attributeSize = Rd16(data + off + 26);
                const u16 attributeCount = Rd16(data + off + 28);
                // idIndex/classIndex/styleIndex raporlanmaz
                if (attributeCount > kMaxAttrsPerElement) {
                    doc.lastError = "ozellik sayisi sinir asimi (" +
                                    std::to_string(attributeCount) + " > 4096)";
                    return false;
                }
                if (attributeSize < 20) {
                    doc.lastError = "ozellik kayit boyutu gecersiz (" +
                                    std::to_string(attributeSize) + " < 20)";
                    return false;
                }
                if (elStack.size() >= kMaxTreeDepth) {
                    doc.lastError = "agac cok derin (64 siniri asildi)";
                    return false;
                }
                if ((size_t)h.headerSize + (size_t)attributeCount * attributeSize > h.size) {
                    doc.lastError = "ozellik tablosu chunk disina tasiyor";
                    return false;
                }
                // attrExt, node header'inin (16) ardindan baslar; attributeStart
                // attrExt'in BASINA gore bayt ofsetidir (ResourceTypes.h)
                const size_t attrBase = off + 16 + attributeStart;
                if (attrBase + (size_t)attributeCount * attributeSize > off + h.size) {
                    doc.lastError = "ozellik tablosu dosya disina tasiyor";
                    return false;
                }

                auto el = std::make_unique<AXmlElement>();
                el->line = line;
                el->depth = (int)elStack.size();
                if (nsIdx >= 0) el->nsUri = PoolStr(pool, nsIdx);
                el->name = PoolStr(pool, nameIdx);

                for (u16 i = 0; i < attributeCount; i++) {
                    const size_t ao = attrBase + (size_t)i * attributeSize;
                    AXmlAttribute a;
                    const i32 ans = (i32)Rd32(data + ao);
                    const i32 aname = (i32)Rd32(data + ao + 4);
                    const i32 rawIdx = (i32)Rd32(data + ao + 8);
                    // Res_value: size(2) res0(1) dataType(1) data(4)
                    a.dataType = data[ao + 15];
                    a.data = Rd32(data + ao + 16);
                    if (ans >= 0) a.nsUri = PoolStr(pool, ans);
                    a.name = PoolStr(pool, aname);
                    // onek: ozelligin URI'sini ACIK namespace bildirimleriyle
                    // esle (iceriden disariya - ic scope kazanir)
                    for (auto it = nsStack.rbegin(); it != nsStack.rend(); ++it) {
                        if (it->second == a.nsUri) {
                            a.nsPrefix = it->first;
                            break;
                        }
                    }
                    a.display = a.nsPrefix.empty() ? a.name : (a.nsPrefix + ":" + a.name);
                    if (rawIdx >= 0) a.rawValue = PoolStr(pool, rawIdx);
                    a.typedDisplay = TypedValueDisplay(pool, a.dataType, a.data);
                    if (doc.hasResourceMap && aname >= 0 &&
                        (u32)aname < resMap.size() && resMap[(size_t)aname] != 0) {
                        a.resId = resMap[(size_t)aname];
                        a.fromResourceMap = true;
                    }
                    el->attrs.push_back(std::move(a));
                }
                doc.elementCount++;
                doc.attributeCount += attributeCount;

                AXmlElement* rawPtr = el.get();
                if (elStack.empty()) {
                    doc.root = std::move(el);
                } else {
                    elStack.back()->children.push_back(std::move(el));
                }
                elStack.push_back(rawPtr);
                if (elStack.size() > doc.maxDepth) doc.maxDepth = elStack.size();
                break;
            }
            case RES_XML_END_ELEMENT_TYPE: {
                // node(16) + ns(4) + name(4) = 24
                if (h.size < 24) {
                    doc.lastError = "end-element chunk kisa";
                    return false;
                }
                const u32 line = Rd32(data + off + 8);
                const i32 nsIdx = (i32)Rd32(data + off + 16);
                const i32 nameIdx = (i32)Rd32(data + off + 20);
                std::string uri;
                if (nsIdx >= 0) uri = PoolStr(pool, nsIdx);
                const std::string nm = PoolStr(pool, nameIdx);
                if (elStack.empty()) {
                    doc.treeBalanced = false;
                    if (doc.treeIssue.empty())
                        doc.treeIssue = "fazladan </" + nm + "> (satir " + std::to_string(line) + ")";
                } else {
                    AXmlElement* topEl = elStack.back();
                    if (topEl->name == nm && topEl->nsUri == uri) {
                        elStack.pop_back();
                    } else {
                        doc.treeBalanced = false;
                        if (doc.treeIssue.empty())
                            doc.treeIssue = "eslesmeyen kapanis: beklenen </" + topEl->name +
                                            ">, gelen </" + nm + "> (satir " + std::to_string(line) + ")";
                        elStack.pop_back();  // toplanabilir veriyi toplamaya devam
                    }
                }
                break;
            }
            case RES_XML_CDATA_TYPE: {
                // node(16) + data(4) + Res_value(8) = 28
                if (h.size < 28) {
                    doc.lastError = "cdata chunk kisa";
                    return false;
                }
                doc.cdataCount++;
                if (!elStack.empty()) {
                    const i32 dataIdx = (i32)Rd32(data + off + 16);
                    if (dataIdx >= 0) elStack.back()->text += PoolStr(pool, dataIdx);
                }
                break;
            }
            case RES_NULL_TYPE:
            default:
                break;   // sonda dolgu / bilinmeyen tur: `size` ile atla
        }

        off += h.size;
    }

    // havuz ve kok olmadan anlamli agac olmaz
    if (!havePool) {
        doc.lastError = "string havuzu chunk bulunamadi";
        return false;
    }
    if (!doc.root) {
        doc.lastError = "kok element yok (START_ELEMENT bulunamadi)";
        return false;
    }
    if (off != end) {
        doc.lastError = "kuyrukta kesik chunk (" + std::to_string(end - off) + " bayt artik)";
        return false;
    }
    // EOF'ta yigin bos olmali; degilse dengesiz olarak ISARETLENIR (parse
    // basarili kalir: toplanabilen agac kullanislidir)
    if (!elStack.empty()) {
        doc.treeBalanced = false;
        if (doc.treeIssue.empty()) {
            std::string names;
            for (size_t i = 0; i < elStack.size() && i < 3; i++) {
                if (!names.empty()) names += ", ";
                names += "<" + elStack[i]->name + ">";
            }
            if (elStack.size() > 3) names += ", ...";
            doc.treeIssue = "kapanmamis etiketler: " + names;
        }
    }
    if (!nsStack.empty() && doc.treeIssue.empty()) {
        doc.treeIssue = "kapanmamis namespace bildirimi";
    }

    doc.valid = true;
    return true;
}

// ---------------------------------------------------------------------------
// BuildReport: Turkce manifest rapor bolumu (16 karakterlik etiket kolonu)
// ---------------------------------------------------------------------------
std::string AXml::BuildReport(const AXmlDocument& doc) {
    std::vector<std::string> L;
    const AXmlElement* root = doc.root.get();
    const AXmlElement* app = doc.FindFirst("application");

    L.push_back("APK MANIFEST (AXML agac modeli)");

    // Paket (kok <manifest> package ozelligi)
    std::string pkg;
    if (root) {
        if (const AXmlAttribute* a = doc.Attr(*root, "package")) pkg = ValueOf(*a);
    }
    L.push_back("  Paket           : " + (pkg.empty() ? std::string("-") : pkg));

    // Surum (versionName + versionCode)
    {
        std::string vn, vc;
        if (root) {
            if (const AXmlAttribute* a = FindAttr(*root, "versionName", 0x0101021c)) vn = ValueOf(*a);
            if (const AXmlAttribute* a = FindAttr(*root, "versionCode", 0x0101021b)) vc = ValueOf(*a);
        }
        std::string s = "  Surum           : ";
        if (vn.empty() && vc.empty()) {
            s += "-";
        } else {
            s += vn.empty() ? "-" : vn;
            if (!vc.empty()) s += "  (versionCode " + vc + ")";
        }
        L.push_back(s);
    }

    // SDK (uses-sdk min/hedef + kok compileSdk)
    {
        std::string mn, tg, cs, cn;
        if (const AXmlElement* sdk = doc.FindFirst("uses-sdk")) {
            if (const AXmlAttribute* a = FindAttr(*sdk, "minSdkVersion", 0x0101020c)) mn = ValueOf(*a);
            if (const AXmlAttribute* a = FindAttr(*sdk, "targetSdkVersion", 0x01010270)) tg = ValueOf(*a);
        }
        if (root) {
            if (const AXmlAttribute* a = FindAttr(*root, "compileSdkVersion", 0x01010572)) cs = ValueOf(*a);
            if (const AXmlAttribute* a = FindAttr(*root, "compileSdkVersionCodename", 0x01010573)) cn = ValueOf(*a);
        }
        std::string s = "  SDK             : ";
        bool any = false;
        if (!mn.empty()) { s += "min " + mn; any = true; }
        if (!tg.empty()) { s += std::string(any ? ", hedef " : "hedef ") + tg; any = true; }
        if (!cs.empty()) {
            s += std::string(any ? "  " : "") + "(compileSdk " + cs;
            if (!cn.empty()) s += " / codename \"" + cn + "\"";
            s += ")";
            any = true;
        }
        if (!any) s += "-";
        L.push_back(s);
    }

    // Uygulama (label + debuggable/extractNativeLibs)
    {
        std::string s = "  Uygulama        : ";
        if (!app) {
            s += "-";
        } else {
            std::string label;
            if (const AXmlAttribute* a = FindAttr(*app, "label", 0x01010001)) label = ValueOf(*a);
            s += label.empty() ? std::string("-") : ("\"" + label + "\"");
            const AXmlAttribute* dbg = FindAttr(*app, "debuggable", 0x0101000f);
            const AXmlAttribute* enl = FindAttr(*app, "extractNativeLibs", 0x010102d4);
            s += "   [debuggable: " + EvetHayir(dbg) + ", extractNativeLibs: " + EvetHayir(enl) + "]";
        }
        L.push_back(s);
    }

    // Izinler (uses-permission android:name; tekillestir + sirala, ilk 12)
    {
        std::set<std::string> perms;
        std::vector<const AXmlElement*> nodes;
        doc.FindAll("uses-permission", nodes);
        for (const AXmlElement* e : nodes) {
            const AXmlAttribute* a = FindAttr(*e, "name", 0x01010003);
            if (a) {
                const std::string v = ValueOf(*a);
                if (!v.empty()) perms.insert(v);
            }
        }
        L.push_back("  Izinler         : " + std::to_string(perms.size()) + " adet");
        size_t shown = 0;
        for (const std::string& p : perms) {
            if (shown >= 12) {
                L.push_back("    ... " + std::to_string(perms.size() - 12) + " izin daha");
                break;
            }
            L.push_back("    " + p);
            shown++;
        }
    }

    // Bilesenler (<application> altindaki activity/alias/service/receiver/provider)
    {
        size_t nAct = 0, nAlias = 0, nSvc = 0, nRcv = 0, nPrv = 0;
        if (app) {
            for (const auto& c : app->children) {
                const std::string& n = c->name;
                if (n == "activity") nAct++;
                else if (n == "activity-alias") nAlias++;
                else if (n == "service") nSvc++;
                else if (n == "receiver") nRcv++;
                else if (n == "provider") nPrv++;
            }
        }
        std::string s = "  Bilesenler      : " + std::to_string(nAct) + " activity";
        if (nAlias) s += ", " + std::to_string(nAlias) + " activity-alias";
        s += ", " + std::to_string(nSvc) + " service, " + std::to_string(nRcv) +
             " receiver, " + std::to_string(nPrv) + " provider";
        L.push_back(s);
    }

    // Baslatici (action MAIN + category LAUNCHER iceren activity)
    {
        std::string launcher;
        if (app) {
            for (const auto& c : app->children) {
                if (c->name != "activity" && c->name != "activity-alias") continue;
                for (const auto& f : c->children) {
                    if (f->name != "intent-filter") continue;
                    bool main = false, cat = false;
                    for (const auto& n : f->children) {
                        if (n->name == "action") {
                            const AXmlAttribute* a = FindAttr(*n, "name", 0x01010003);
                            if (a && ValueOf(*a) == "android.intent.action.MAIN") main = true;
                        } else if (n->name == "category") {
                            const AXmlAttribute* a = FindAttr(*n, "name", 0x01010003);
                            if (a && ValueOf(*a) == "android.intent.category.LAUNCHER") cat = true;
                        }
                    }
                    if (main && cat) {
                        const AXmlAttribute* a = FindAttr(*c, "name", 0x01010003);
                        if (a) launcher = ValueOf(*a);
                        break;
                    }
                }
                if (!launcher.empty()) break;
            }
        }
        L.push_back("  Baslatici       : " + (launcher.empty() ? std::string("-") : launcher));
    }

    // Meta-data (<application> alti, ilk 8; "ad=deger")
    {
        std::vector<const AXmlElement*> metas;
        if (app) {
            for (const auto& c : app->children)
                if (c->name == "meta-data") metas.push_back(c.get());
        }
        L.push_back("  Meta-data       : " + std::to_string(metas.size()) + " adet");
        for (size_t i = 0; i < metas.size() && i < 8; i++) {
            const AXmlElement* e = metas[i];
            std::string nm, val;
            if (const AXmlAttribute* a = FindAttr(*e, "name", 0x01010003)) nm = ValueOf(*a);
            if (const AXmlAttribute* a = FindAttr(*e, "value")) val = ValueOf(*a);
            if (val.empty()) {
                if (const AXmlAttribute* a = doc.Attr(*e, "resource")) val = ValueOf(*a);
            }
            L.push_back("    " + (nm.empty() ? std::string("-") : nm) + "=" +
                        (val.empty() ? std::string("-") : val));
        }
    }

    // Agac ozeti
    {
        const std::string bal = doc.treeBalanced ? std::string("dengeli")
                                                 : ("dengesiz: " + doc.treeIssue);
        L.push_back("  Agac            : " + std::to_string(doc.elementCount) + " element / " +
                    std::to_string(doc.attributeCount) + " ozellik / " +
                    std::to_string(doc.namespaceCount) + " namespace / derinlik " +
                    std::to_string(doc.maxDepth) + "  (" + bal + ", " +
                    (doc.poolEncoding.empty() ? std::string("utf16") : doc.poolEncoding) + " havuz)");
    }

    return str::Join(L, "\n");
}

} // namespace dumper
