// ============================================================================
// DumperPro - AXml.h
//
// Android binary XML (AXML) parser - AndroidManifest.xml icin gercek agac
// modeli (roadmap 2.1). Duzen AOSP frameworks/base/libs/androidfw/
// include/androidfw/ResourceTypes.h ile birebir eslestirildi:
//   ResChunk_header (8B)       : type(2) headerSize(2) size(4)
//   ResStringPool_header (28B) : + stringCount(4) styleCount(4) flags(4)
//                                stringsStart(4) stylesStart(4)
//   ResXMLTree_node (16B)      : chunk(8) lineNumber(4) comment(4, -1 = yok)
//   ResXMLTree_attrExt (20B)   : ns name attrStart attrSize attrCount
//                                idIndex classIndex styleIndex
//   ResXMLTree_attribute (20B) : ns name rawValue + Res_value(8B)
//   Res_value (8B)             : size(2) res0(1) dataType(1) data(4)
//
// ONEMLI NOTLAR:
//   - Tum cok baytli tamsayilar LITTLE-ENDIAN'dir; her okuma sinir kontrollu.
//   - Bozuk/kesik manifest'te Turkce hata mesaji (lastError) ile basarisiz
//     olur; exception FIRLATMAZ, crash ETMEZ, platform-bagimli API KULLANMAZ.
//   - Agac denetimi acik yigin ile yapilir: END_ELEMENT yigin tepesiyle
//     eslesmezse treeBalanced=false + treeIssue yazilir ve toplanabilir veri
//     toplanmaya devam eder; EOF'ta yigin bos degilse de ayni sekilde
//     isaretlenir (ayristirma yine basarili doner - "topla ne toplanabiliyorsa").
//   - Kaynak haritasi (0x0180) string indeksini android ozellik kimligine
//     cevirir; bilinen kimlik tablosu yalnizca SEMANTIK esleme icindir,
//     gosterimde bilinmeyen kimlikler sayisal kalir.
// ============================================================================

#pragma once
#include "../framework.h"

namespace dumper {

struct AXmlAttribute {
    std::string nsUri;         // "http://schemas.android.com/apk/res/android" (yoksa "")
    std::string nsPrefix;      // acik namespace bildiriminden cozulen onek ("android"...)
    std::string name;          // yerel ad ("name", "label", "versionCode"...)
    std::string display;       // gosterim adi: "android:name" / "name"
    std::string rawValue;      // ham string degeri (rawValue = -1 ise "")
    u8  dataType = 0;          // Res_value::dataType (0x01 REFERENCE, 0x03 STRING ...)
    u32 data = 0;              // Res_value::data
    u32 resId = 0;             // kaynak haritasindan android kimligi (0 = bilinmiyor)
    std::string typedDisplay;  // tipli deger gosterimi ("@0x...", "14sp", "true"...)
    bool fromResourceMap = false;
};

struct AXmlElement {
    std::string nsUri;         // element namespace URI (yoksa "")
    std::string name;          // yerel etiket adi ("manifest", "activity"...)
    u32 line = 0;              // aapt kaynak satiri
    std::vector<AXmlAttribute> attrs;
    std::vector<std::unique_ptr<AXmlElement>> children;
    std::string text;          // CDATA icerigi (birden coksa birikir)
    int depth = 0;             // 0 = kok element
};

struct AXmlDocument {
    bool valid = false;
    std::string lastError;
    std::string poolEncoding;  // "utf8" | "utf16"
    size_t poolCount = 0;      // string havuzu girdi sayisi
    size_t poolBytes = 0;      // cozulen string bayt toplami
    bool hasResourceMap = false;
    size_t resourceMapCount = 0;
    size_t namespaceCount = 0;
    size_t elementCount = 0;
    size_t attributeCount = 0;
    size_t cdataCount = 0;
    size_t maxDepth = 0;       // kok = 1
    bool treeBalanced = true;
    std::string treeIssue;     // eslesme bozuksa aciklama
    std::unique_ptr<AXmlElement> root;   // genellikle <manifest>
    // namespace bildirimleri (onek, uri) - bildirim sirasiyla
    std::vector<std::pair<std::string, std::string>> namespaces;

    // DFS ile etiket adi arama (yerel ad, kok dahil)
    const AXmlElement* FindFirst(const std::string& name) const;
    void FindAll(const std::string& name, std::vector<const AXmlElement*>& out) const;
    // yerel ada gore ozellik arama (namespace fark etmez)
    const AXmlAttribute* Attr(const AXmlElement& e, const std::string& localName) const;
};

struct AXml {
    // AXML baytlarini coz. Basarisizlikta false + doc.lastError (Turkce).
    static bool Parse(const u8* data, size_t size, AXmlDocument& doc);

    // Turkce manifest rapor bolumu ("APK MANIFEST (AXML agac modeli)").
    static std::string BuildReport(const AXmlDocument& doc);

    // Bilinen android ozellik kimligi -> yerel ad (semantik esleme icin;
    // tablo disindaki kimlikler icin nullptr - ekstra kimlik TAHMIN edilmez).
    static const char* KnownAttrLocalName(u32 resId);
};

} // namespace dumper
