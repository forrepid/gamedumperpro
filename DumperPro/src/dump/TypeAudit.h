// ============================================================================
// DumperPro - TypeAudit.h
//
// SDK tip denetimi + GNames saglik metrikleri (B-9, 0.7.7; CAPABILITIES 1.43).
//
// Iki saf (UE bagimliligi OLMAYAN) denetim katmani; girdiler duz veri
// yapilaridir, boylece tests/typeaudit_harness.cpp yalnizca TypeAudit.cpp
// ile linklenir:
//
//   1) AuditAll()  - SDK alan tipleri uzerinde duzen denetimi. Girdi:
//     AuditStruct (sinif/struct adi + PropertiesSize + alan tablosu). Uretimde
//     girdiyi main.cpp CollectTypeAuditInputs() UEContext/ObjectArray uzerinden
//     toplar (glue); denetim cekirdegi burada, birim-test edilebilir.
//     Denetimler (tumusu raporlanir, HICBIRI sessizce tahmin edilmez):
//       (a) tip cozulebilirlik: her alanin bayt boyutu elementSize*arrayDim
//           (bellekten okunan gercek deger) veya kanonik UE property tablosu
//           (NameProperty=8, ObjectProperty=8, FloatProperty=4, ...); cozulemeyen
//           tip "unknown" olarak listelenir (StructProperty aux cozulemedi,
//           TextProperty/containers elementSize'siz, ...).
//       (b) alan ofsetleri monotnon ve cakismayan: bitfield bool ayni-offset
//           kumesi TEK bayt span olarak birlestirilir (UE bool bit paketleme);
//           gercek cakisma "mismatch".
//       (c) bosluk (gap) sayimi: kapsanmayan ara baytlar + PropertiesSize
//           sonuna kadar kuyruk boslugu (PropertiesSize biliniyorsa).
//       (d) hizalama tutarlari: alan ofseti dogal hizalamasina (boyutun en
//           buyuk 2'nin kuvveti, cap 16) bolunemiyorsa "warning" seviyesi.
//   2) ComputeNameHealth() - GNames cikarim saglik metrikleri: count,
//      printable%, unique%, None-anchor (havuz girdisi 0 "None" - FName
//      statik init garantisi; NameArray "None anchor" dogrulamasinin
//      cikti-uzerinde aynasi). B-9 oncesi bu metrikler yoktu; NameArray
//      zaten parse-aninda None anchor + printable-oracle kullanir (ayni
//      orak farkli katmanda) - metrik cikti kumesi uzerinden hesaplanir.
//
// Cikti: TypeAuditReport { perStruct[], totals } + BuildText() (binfold
// rapor deseni: hizali tablo + summary) + BuildJson() (elle serilestirilmis,
// stabil alan adlari; <out>/type_audit.json yan dosyasi).
// ============================================================================
#pragma once
#include "../framework.h"

namespace dumper {
namespace dump {

// ---------------------------------------------------------------------------
// girdi: tek bir class/struct'in alan tablosu (UEContext'siz durabilen duz veri)
// ---------------------------------------------------------------------------
struct AuditField {
    std::string name;
    std::string type;       // UE property tip adi ("FloatProperty", "StructProperty", ...)
    i32 offset = -1;        // Offset_Internal (-1 = bilinmiyor)
    i32 elementSize = 0;    // UProperty/FProperty::ElementSize (0 = okunamadi)
    i32 arrayDim = 1;       // FixedArray boyutu (>1 ise boyut elementSize * arrayDim)
    i32 byteMask = 0;       // BoolProperty byte mask
    i32 fieldMask = 0;      // BoolProperty bit mask (0x01/0x02/... = bitfield)
    std::string auxName;    // StructProperty/EnumProperty hedef adi (cozulebildiyse)
};

struct AuditStruct {
    std::string name;
    u32 propertiesSize = 0; // PropertiesSize (0 = bilinmiyor)
    u32 inheritedSize = 0;  // super PropertiesSize (0 = super yok/bilinmiyor)
    std::vector<AuditField> fields;
};

// ---------------------------------------------------------------------------
// B) GNames saglik metrikleri (saf fonksiyon; birim-test edilebilir)
// ---------------------------------------------------------------------------
struct NameHealth {
    size_t count = 0;           // toplam cekilen isim
    double printablePct = 0.0;  // printable ASCII isim yuzdesi (0..100, 1 ondalik)
    double uniquePct = 0.0;     // benzersiz isim / toplam (0..100)
    bool noneAnchor = false;    // ilk girdi (veya kume icinde) "None" var mi
};

NameHealth ComputeNameHealth(const std::vector<std::string>& names);

// kompakt tek satir: "count=1234 printable=99.8% unique=95.1% None-anchor=yes"
std::string FormatNameHealth(const NameHealth& h);

// ---------------------------------------------------------------------------
// cikti: denetim raporu
// ---------------------------------------------------------------------------
struct StructAudit {
    std::string name;
    size_t fieldCount = 0;
    size_t okCount = 0;                     // boyut + ofset cozulmus, cakisma disi alanlar
    size_t resolvableCount = 0;             // ofset + boyut cozulmus (hizalama uyarisi ok'u bozmaz)
    std::vector<std::string> unknownType;   // "field 'x' (T): boyut cozulemedi"
    std::vector<std::string> mismatches;    // cakisma / beyan edilen boyut asimi
    u64 gapBytes = 0;                       // kapsanmayan ara + kuyruk bosluk baytlari
    std::vector<std::string> warnings;      // hizalama / bilinmeyen ofset / kusurlu baslangic
    bool Ok() const { return mismatches.empty() && unknownType.empty(); }
};

struct TypeAuditTotals {
    size_t structs = 0;
    size_t fields = 0;
    size_t resolvable = 0;      // boyutu cozulen alan sayisi
    double resolvablePct = 0.0; // 0..100, 1 ondalik
    u64 gapBytes = 0;
    size_t unknownTypeCount = 0;
    size_t mismatchCount = 0;
    size_t warningCount = 0;
};

struct TypeAuditReport {
    std::vector<StructAudit> perStruct;
    TypeAuditTotals totals;
    std::optional<NameHealth> gnames;   // doluysa rapora "GNames health" eklenir

    std::string BuildText() const;  // binfold rapor deseni (hizali + summary)
    std::string BuildJson() const;  // {"format":"dumperpro-type-audit","version":1,...}
};

// tek struct denetimi (AuditAll bunu per-struct cagirir)
StructAudit RunStructAudit(const AuditStruct& s);

// toplu denetim + toplamlar; gnames null degilse rapora eklenir
TypeAuditReport AuditAll(const std::vector<AuditStruct>& structs,
                         const NameHealth* gnames = nullptr);

// ---------------------------------------------------------------------------
// boyut cozucu (harness tarafindan da test edilir)
// ---------------------------------------------------------------------------

// BoolProperty bitfield mi (tek bit maske; ayni ofsette paketlenir)?
bool IsBitfieldBool(const AuditField& f);

// alanin bayt kaplami (bitfield bool dahil her zaman >=1 doner).
// 0 donerse boyut cozulemedi (unknown) - ASLA sessizce tahmin edilmez.
u64 ResolveFieldSize(const AuditField& f);

// dogal hizalama: boyutun en buyuk 2'nin kuvveti boleni, cap 16 (0 -> 1)
u64 NaturalAlign(u64 size);

} // namespace dump
} // namespace dumper
