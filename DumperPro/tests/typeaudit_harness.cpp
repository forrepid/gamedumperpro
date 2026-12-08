// ============================================================================
// DumperPro - typeaudit_harness.cpp
//
// SDK tip denetimi + GNames saglik metrikleri unit testleri (B-9, 0.7.7).
// Denetim cekirdegi dump/TypeAudit.cpp SAF std include oldugundan bu harness
// YALNIZCA o dosyayi linkler (UE/MemoryReader bagimliligi yok); sentetik
// alan tablolariyla uc-uca calisir.
//
// Fixture'lar (sentetik AuditStruct tablolari):
//   * all-ok struct        : skaler alanlar, bosluk 0, hizalama temiz
//   * unknown-type field   : elementSize=0 + tablo-disi tip (TextProperty/Struct)
//   * overlapping offsets  : [0x0,0x4) icine 0x2'den 8B alan -> mismatch
//   * gap detection        : 0x4..0x10 ara bosluk + PropertiesSize kuyrugu
//   * bitfield group       : ayni ofsette 2 bitfield bool -> TEK span, cakisma YOK
//   * alignment            : 8B skaler 0x2'de -> warning (mismatch degil)
//   * inherited region     : inheritedSize altina dusen alan -> mismatch
//   * BuildText/BuildJson  : substring denetimleri (stabil alan adlari)
//   * NameHealthMetrics    : printable/unique/None-anchor uzeleri
//
// Derleme (telemetry_harness.cpp basligindaki manuel desen):
//   g++ -std=c++20 -O1 -Wall -Wextra -Wno-unused-parameter -Isrc
//       -o build/typeaudit_harness tests/typeaudit_harness.cpp
//       src/dump/TypeAudit.cpp
//   ./build/typeaudit_harness
// Cikis kodu: 0 = PASS, 1 = hata
// ============================================================================

#include "../src/dump/TypeAudit.h"

#include <cstdio>
#include <string>
#include <vector>

using namespace dumper;
using namespace dumper::dump;

static int gTotal = 0, gFail = 0;

static void CheckTrue(bool cond, const std::string& label) {
    gTotal++;
    if (cond) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s\n", label.c_str()); }
}

static void CheckEq(unsigned long long got, unsigned long long want, const std::string& label) {
    gTotal++;
    if (got == want) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (got %llu, want %llu)\n", label.c_str(), got, want); }
}

static void CheckStr(const std::string& got, const std::string& needle, const std::string& label) {
    gTotal++;
    if (got.find(needle) != std::string::npos) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (aranan: \"%s\" yok)\n", label.c_str(), needle.c_str()); }
}

static AuditField F(const char* name, const char* type, int off, int esize, int dim = 1,
                    int fieldMask = 0, const char* aux = "") {
    AuditField f;
    f.name = name;
    f.type = type;
    f.offset = off;
    f.elementSize = esize;
    f.arrayDim = dim;
    f.fieldMask = fieldMask;
    f.byteMask = fieldMask;
    f.auxName = aux;
    return f;
}

int main() {
    // =========================================================================
    printf("== 1) ResolveFieldSize: elementSize onceligi + kanonik tablo + unknown ==\n");
    // =========================================================================
    {
        // elementSize gercek degeri her zaman oncelidir
        CheckEq(ResolveFieldSize(F("a", "StructProperty", 0, 0x30, 1, 0, "FTransform")), 0x30,
                "elementSize*1 (StructProperty FTransform 0x30)");
        CheckEq(ResolveFieldSize(F("a", "FloatProperty", 0, 4)), 4, "elementSize float");
        CheckEq(ResolveFieldSize(F("a", "FloatProperty", 0, 4, 4)), 16, "elementSize*arrayDim (fixed array)");

        // elementSize=0 -> kanonik tablo (surumler arasi sabit yerlesimler)
        CheckEq(ResolveFieldSize(F("n", "NameProperty", 0, 0)), 8, "kanonik NameProperty=8 (FName i32+i32)");
        CheckEq(ResolveFieldSize(F("o", "ObjectProperty", 0, 0)), 8, "kanonik ObjectProperty=8 (ptr)");
        CheckEq(ResolveFieldSize(F("d", "DoubleProperty", 0, 0)), 8, "kanonik DoubleProperty=8");
        CheckEq(ResolveFieldSize(F("i", "IntProperty", 0, 0)), 4, "kanonik IntProperty=4");

        // bool kurallari (SDKGenerator::EmitMembers ile ayni)
        CheckEq(ResolveFieldSize(F("b", "BoolProperty", 0, 0)), 1, "duz BoolProperty=1");
        CheckEq(ResolveFieldSize(F("b", "BoolProperty", 0, 0, 1, 0x01)), 1, "bitfield BoolProperty span=1");
        CheckTrue(IsBitfieldBool(F("b", "BoolProperty", 0, 0, 1, 0x02)), "fieldMask 0x02 = bitfield");
        CheckTrue(!IsBitfieldBool(F("b", "BoolProperty", 0, 0, 1, 0xFF)), "fieldMask 0xFF = duz bool");

        // degisken yapilar bilincli unknown (sessiz tahmin YOK)
        CheckEq(ResolveFieldSize(F("s", "StrProperty", 0, 0)), 0, "StrProperty elementSize=0 -> unknown");
        CheckEq(ResolveFieldSize(F("t", "TextProperty", 0, 0)), 0, "TextProperty elementSize=0 -> unknown");
        CheckEq(ResolveFieldSize(F("st", "StructProperty", 0, 0, 1, 0, "")), 0,
                "StructProperty aux'suz elementSize=0 -> unknown");
        CheckEq(ResolveFieldSize(F("ar", "ArrayProperty", 0, 0)), 0, "ArrayProperty elementSize=0 -> unknown");

        // NaturalAlign: pow2-floor + bolen kirpma (FVector=12 -> 4)
        CheckEq(NaturalAlign(8), 8, "NaturalAlign(8)=8");
        CheckEq(NaturalAlign(12), 4, "NaturalAlign(12)=4 (FVector)");
        CheckEq(NaturalAlign(16), 16, "NaturalAlign(16)=16");
        CheckEq(NaturalAlign(1), 1, "NaturalAlign(1)=1");
    }

    // =========================================================================
    printf("== 2) RunStructAudit: all-ok struct ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FOk";
        s.propertiesSize = 0x10;
        s.fields.push_back(F("Health", "FloatProperty", 0x00, 4));
        s.fields.push_back(F("Mana", "FloatProperty", 0x04, 4));
        s.fields.push_back(F("Target", "ObjectProperty", 0x08, 8));
        StructAudit a = RunStructAudit(s);
        CheckEq(a.fieldCount, 3, "FOk fieldCount");
        CheckEq(a.okCount, 3, "FOk okCount");
        CheckEq(a.unknownType.size(), 0, "FOk unknownType bos");
        CheckEq(a.mismatches.size(), 0, "FOk mismatch bos");
        CheckEq(a.warnings.size(), 0, "FOk warning bos");
        CheckEq(a.gapBytes, 0, "FOk gapBytes 0 (kuyruk dahil)");
        CheckTrue(a.Ok(), "FOk Ok()");
    }

    // =========================================================================
    printf("== 3) RunStructAudit: unknown-type field ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FUnknown";
        s.propertiesSize = 0x10;
        s.fields.push_back(F("Health", "FloatProperty", 0x00, 4));
        s.fields.push_back(F("Title", "TextProperty", 0x08, 0));      // elementSize okunamadi
        s.fields.push_back(F("Data", "StructProperty", 0x0C, 0, 1, 0, "")); // aux cozulemedi
        StructAudit a = RunStructAudit(s);
        CheckEq(a.unknownType.size(), 2, "FUnknown 2 unknown field");
        CheckEq(a.okCount, 1, "FUnknown okCount 1");
        CheckEq(a.resolvableCount, 1, "FUnknown resolvableCount 1");
        CheckStr(a.unknownType[0], "field 'Title' (TextProperty)", "FUnknown unknown mesaj alan adini tasir");
        CheckStr(a.unknownType[1], "size unknown", "FUnknown unknown mesaj 'size unknown' icerir");
        CheckTrue(!a.Ok(), "FUnknown Ok()=false");
    }

    // =========================================================================
    printf("== 4) RunStructAudit: overlapping offsets -> mismatch ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FOverlap";
        s.propertiesSize = 0x10;
        s.fields.push_back(F("A", "IntProperty", 0x00, 4));
        s.fields.push_back(F("B", "Int64Property", 0x02, 8));  // [0x2,0xA) [0,0x4) ile cakisir
        StructAudit a = RunStructAudit(s);
        CheckEq(a.mismatches.size(), 1, "FOverlap 1 mismatch");
        CheckStr(a.mismatches[0], "field 'B'", "FOverlap mismatch alan adini tasir");
        CheckStr(a.mismatches[0], "overlaps", "FOverlap mismatch 'overlaps' icerir");
        CheckEq(a.okCount, 1, "FOverlap cakisan alan ok disi");
        CheckTrue(!a.Ok(), "FOverlap Ok()=false");
    }

    // =========================================================================
    printf("== 5) RunStructAudit: gap detection (ara + kuyruk) ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FGap";
        s.propertiesSize = 0x18;
        s.fields.push_back(F("A", "IntProperty", 0x00, 4));
        s.fields.push_back(F("B", "ObjectProperty", 0x10, 8)); // ara bosluk 0x4..0x10 = 12
        StructAudit a = RunStructAudit(s);
        CheckEq(a.gapBytes, 12, "FGap gapBytes = 12 ara bosluk (B tam 0x18'te bitisir)");
        CheckEq(a.mismatches.size(), 0, "FGap bosluk mismatch DEGIL");
        CheckEq(a.warnings.size(), 0, "FGap warning yok");
    }

    // =========================================================================
    printf("== 6) RunStructAudit: bitfield group (ayni ofset bool bitleri) ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FBits";
        s.propertiesSize = 0x20;
        s.fields.push_back(F("Health", "FloatProperty", 0x00, 4));
        s.fields.push_back(F("bGod", "BoolProperty", 0x10, 0, 1, 0x01));
        s.fields.push_back(F("bNoClip", "BoolProperty", 0x10, 0, 1, 0x02));
        s.fields.push_back(F("bFly",   "BoolProperty", 0x10, 0, 1, 0x04));
        s.fields.push_back(F("Next",   "IntProperty",  0x14, 4));
        StructAudit a = RunStructAudit(s);
        CheckEq(a.mismatches.size(), 0, "FBits ayni-ofset bitfield kumesi cakisma sayilmaz");
        CheckEq(a.okCount, 5, "FBits tum bitfield uyeleri ok");
        CheckEq(a.gapBytes, 23, "FBits gap = 0x4..0x10 (12) + 0x11..0x14 (3, bit-byte sonrasi pad) + kuyruk (8)");
        // bitfield harici bool ayni byte'a yazarsa gercek cakismadir
        AuditStruct s2;
        s2.name = "FBitClash";
        s2.fields.push_back(F("bGod", "BoolProperty", 0x00, 0, 1, 0x01));
        s2.fields.push_back(F("Byte", "ByteProperty", 0x00, 1));
        StructAudit a2 = RunStructAudit(s2);
        CheckEq(a2.mismatches.size(), 1, "FBitClash bitfield + byte ayni ofset = mismatch");
    }

    // =========================================================================
    printf("== 7) RunStructAudit: alignment warnings (warning seviyesi) ==\n");
    // =========================================================================
    {
        AuditStruct s;
        s.name = "FAlign";
        s.propertiesSize = 0x10;
        s.fields.push_back(F("Val", "DoubleProperty", 0x02, 8));  // 8-hizalama 0x2'de
        StructAudit a = RunStructAudit(s);
        CheckEq(a.mismatches.size(), 0, "FAlign hizalama hatasi mismatch DEGIL");
        CheckEq(a.warnings.size(), 2, "FAlign 2 warning (ilk-alan-at-0x2 + hizalama)");
        {
            std::string joined;
            for (const std::string& w : a.warnings) joined += w + " | ";
            CheckStr(joined, "alignment 8 not met", "FAlign warning metni");
            CheckStr(joined, "leading bytes unaccounted", "FAlign ilk-alan warning metni");
        }
        CheckEq(a.okCount, 1, "FAlign hizalama uyarisi ok'u bozmaz");

        // FVector (12B, align 4) 0x2'de -> 4-hizalama uyarisi
        AuditStruct s2;
        s2.name = "FVec";
        s2.fields.push_back(F("Pos", "StructProperty", 0x02, 12, 1, 0, "FVector"));
        StructAudit a2 = RunStructAudit(s2);
        CheckEq(a2.warnings.size(), 2, "FVec 2 warning (ilk-alan + 4-hizalama)");
        {
            std::string joined;
            for (const std::string& w : a2.warnings) joined += w + " | ";
            CheckStr(joined, "alignment 4 not met", "FVec warning metni");
        }
    }

    // =========================================================================
    printf("== 8) RunStructAudit: inherited region + bilinmeyen ofset + exceeds ==\n");
    // =========================================================================
    {
        // inheritedSize altina dusen alan
        AuditStruct s;
        s.name = "FInh";
        s.propertiesSize = 0x20;
        s.inheritedSize = 0x10;
        s.fields.push_back(F("Own", "IntProperty", 0x10, 4));
        s.fields.push_back(F("Ghost", "IntProperty", 0x08, 4));  // kalitim bolgesinde
        StructAudit a = RunStructAudit(s);
        CheckEq(a.mismatches.size(), 1, "FInh kalitim bolgesine dusen alan mismatch");
        CheckStr(a.mismatches[0], "field 'Ghost'", "FInh mismatch alan adini tasir");

        // bilinmeyen ofset
        AuditStruct s2;
        s2.name = "FNoOff";
        s2.fields.push_back(F("Mystery", "FloatProperty", -1, 4));
        StructAudit a2 = RunStructAudit(s2);
        CheckEq(a2.warnings.size(), 1, "FNoOff offset unknown warning");
        CheckStr(a2.warnings[0], "offset unknown", "FNoOff warning metni");
        CheckEq(a2.okCount, 0, "FNoOff okCount 0");
        CheckEq(a2.resolvableCount, 0, "FNoOff resolvableCount 0");

        // span beyan edilen PropertiesSize'i asar
        AuditStruct s3;
        s3.name = "FBig";
        s3.propertiesSize = 0x8;
        s3.fields.push_back(F("A", "ObjectProperty", 0x00, 8));
        s3.fields.push_back(F("B", "IntProperty", 0x08, 4));
        StructAudit a3 = RunStructAudit(s3);
        CheckEq(a3.mismatches.size(), 1, "FBig span > PropertiesSize mismatch");
        CheckStr(a3.mismatches[0], "exceeds declared PropertiesSize", "FBig mismatch metni");

        // baslangic boslugu: super boyutu bilinmiyor -> uyar, gap sayimi YOK;
        // cursor span sonuna cekilir (sonrasi cakismalar yine yakalanir)
        AuditStruct s4;
        s4.name = "FLead";
        s4.propertiesSize = 0x18;
        s4.fields.push_back(F("First", "ObjectProperty", 0x10, 8));
        StructAudit a4 = RunStructAudit(s4);
        CheckEq(a4.gapBytes, 0, "FLead cursor=0 iken baslangic boslugu sayilmaz");
        CheckEq(a4.warnings.size(), 1, "FLead leading-bytes warning");
        CheckEq(a4.mismatches.size(), 0, "FLead mismatch yok (span PropertiesSize'la uyumlu)");
        CheckStr(a4.warnings[0], "leading bytes unaccounted", "FLead warning metni");
    }

    // =========================================================================
    printf("== 9) AuditAll: toplamlar + GNames health ==\n");
    // =========================================================================
    {
        AuditStruct ok, bad;
        ok.name = "FOk";
        ok.propertiesSize = 0x8;
        ok.fields.push_back(F("A", "IntProperty", 0x00, 4));
        ok.fields.push_back(F("B", "IntProperty", 0x04, 4));
        bad.name = "FBad";
        bad.propertiesSize = 0x10;
        bad.fields.push_back(F("X", "TextProperty", 0x00, 0));   // unknown
        bad.fields.push_back(F("Y", "FloatProperty", 0x08, 4));
        bad.fields.push_back(F("Z", "FloatProperty", 0x06, 4));  // cakisma

        NameHealth nh = ComputeNameHealth({"None", "PlayerController", "Health", "PlayerController"});
        TypeAuditReport rep = AuditAll({ok, bad}, &nh);
        CheckEq(rep.totals.structs, 2, "AuditAll structs=2");
        CheckEq(rep.totals.fields, 5, "AuditAll fields=5");
        CheckEq(rep.totals.resolvable, 4, "AuditAll resolvable=4 (5 - 1 unknown)");
        CheckEq((unsigned long long)(rep.totals.resolvablePct * 10.0), 800, "AuditAll resolvablePct=80.0");
        CheckEq(rep.totals.unknownTypeCount, 1, "AuditAll unknownTypeCount=1");
        CheckEq(rep.totals.mismatchCount, 1, "AuditAll mismatchCount=1");
        CheckTrue(rep.gnames.has_value(), "AuditAll gnames dolu");
        CheckEq(rep.gnames->count, 4, "gnames count");
        CheckEq((unsigned long long)(rep.gnames->printablePct * 10.0), 1000, "gnames printable=100.0");
        CheckEq((unsigned long long)(rep.gnames->uniquePct * 10.0), 750, "gnames unique=75.0");
        CheckTrue(rep.gnames->noneAnchor, "gnames None-anchor=yes");

        TypeAuditReport repNoNames = AuditAll({ok});
        CheckTrue(!repNoNames.gnames.has_value(), "AuditAll gnames null -> rapora girmez");
    }

    // =========================================================================
    printf("== 10) ComputeNameHealth: printable/unique/None uzerleri ==\n");
    // =========================================================================
    {
        NameHealth h0 = ComputeNameHealth({});
        CheckEq(h0.count, 0, "bos kume count=0");
        CheckTrue(!h0.noneAnchor, "bos kume noneAnchor=false");

        NameHealth h1 = ComputeNameHealth({"None", "/Engine/EngineMaterials", "None"});
        CheckEq(h1.count, 3, "h1 count=3");
        CheckEq((unsigned long long)(h1.printablePct * 10.0), 1000, "h1 printable=100");
        CheckEq((unsigned long long)(h1.uniquePct * 10.0), 666, "h1 unique=66.6");
        CheckTrue(h1.noneAnchor, "h1 None-anchor=yes");

        NameHealth h2 = ComputeNameHealth({"ok", "\x01\x02ctrl", "a"});
        CheckEq((unsigned long long)(h2.printablePct * 10.0), 666, "h2 printable=66.6 (control char)");
        CheckTrue(!h2.noneAnchor, "h2 None yok -> anchor=false");

        // kontrol karakterleri + 0x7F/0x80+ printable sayilmaz
        NameHealth h3 = ComputeNameHealth({"a\x7F", "\xC3\xBC"});
        CheckEq((unsigned long long)(h3.printablePct * 10.0), 0, "h3 printable=0 (DEL + utf8)");
    }

    // =========================================================================
    printf("== 11) BuildText: hizali tablo + summary (substring) ==\n");
    // =========================================================================
    {
        AuditStruct ok, bad;
        ok.name = "FOk";
        ok.fields.push_back(F("A", "IntProperty", 0x00, 4));
        bad.name = "FBad";
        bad.fields.push_back(F("X", "TextProperty", 0x00, 0));
        bad.fields.push_back(F("Z", "FloatProperty", 0x06, 4));
        bad.fields.push_back(F("Y", "FloatProperty", 0x08, 4));

        NameHealth nh = ComputeNameHealth({"None", "Health"});
        TypeAuditReport rep = AuditAll({ok, bad}, &nh);
        const std::string t = rep.BuildText();
        CheckStr(t, "TYPE AUDIT REPORT", "metin basligi");
        CheckStr(t, "GNames health: count=2 printable=100.0% unique=100.0% None-anchor=yes",
                 "metin GNames health satiri");
        CheckStr(t, "[OK      ] FOk", "metin OK satiri (hizali kolon)");
        CheckStr(t, "[MISMATCH] FBad", "metin MISMATCH satiri");
        CheckStr(t, "unknown:  field 'X' (TextProperty)", "metin unknown not satiri");
        CheckStr(t, "mismatch: field 'Y'", "metin mismatch not satiri (Y, Z span'ine cakisiyor)");
        CheckStr(t, "Summary: type audit complete", "metin summary satiri");
    }

    // =========================================================================
    printf("== 12) BuildJson: stabil alan adlari (substring) ==\n");
    // =========================================================================
    {
        AuditStruct ok, bad;
        ok.name = "FOk";
        ok.propertiesSize = 0x8;
        ok.fields.push_back(F("A", "IntProperty", 0x00, 4));
        ok.fields.push_back(F("B", "IntProperty", 0x04, 4));
        bad.name = "FB\"ad";    // JSON escape uzeri
        bad.fields.push_back(F("X", "TextProperty", 0x00, 0));
        bad.fields.push_back(F("Y", "StructProperty", 0x08, 0x10, 1, 0, "FVector"));

        TypeAuditReport rep = AuditAll({ok, bad});
        const std::string j = rep.BuildJson();
        CheckStr(j, "\"format\": \"dumperpro-type-audit\"", "json format alan");
        CheckStr(j, "\"version\": 1", "json version");
        CheckStr(j, "\"totals\": { \"structs\": 2, \"fields\": 4, \"resolvable\": 3, \"resolvablePct\": 75.0",
                 "json totals sayilari");
        CheckStr(j, "\"unknownTypeCount\": 1", "json unknownTypeCount");
        CheckStr(j, "\"mismatchCount\": 0", "json mismatchCount");
        CheckStr(j, "\"perStruct\": [", "json perStruct listesi");
        CheckStr(j, "\"name\": \"FOk\", \"fieldCount\": 2, \"okCount\": 2, \"resolvableCount\": 2, \"gapBytes\": 0",
                 "json FOk satiri (stabil alan sirasi)");
        CheckStr(j, "\"name\": \"FB\\\"ad\"", "json escape (quote)");
        CheckStr(j, "\"unknownType\": [\"field 'X' (TextProperty): size unknown (elementSize=0, no canonical size)\"]",
                 "json unknownType dizisi");
        CheckStr(j, "\"warnings\": []", "json bos warnings");
        CheckStr(j, "\"mismatches\": []", "json bos mismatches");
        CheckTrue(j.find("\"gnamesHealth\"") == std::string::npos, "json gnames verilmediyse alan yok");
        CheckTrue(j.back() == '\n', "json sondaki satir sonu");

        NameHealth nh = ComputeNameHealth({"None", "None"});
        TypeAuditReport rep2 = AuditAll({ok}, &nh);
        const std::string j2 = rep2.BuildJson();
        CheckStr(j2, "\"gnamesHealth\": { \"count\": 2, \"printablePct\": 100.0, \"uniquePct\": 50.0, \"noneAnchor\": true }",
                 "json gnamesHealth bloku");
    }

    // =========================================================================
    printf("== 13) Text listing kepeni (65+ struct) ==\n");
    // =========================================================================
    {
        std::vector<AuditStruct> many;
        for (int i = 0; i < 70; i++) {
            AuditStruct s;
            s.name = "FS" + std::to_string(i);
            s.fields.push_back(F("A", "IntProperty", 0x00, 4));
            many.push_back(s);
        }
        TypeAuditReport rep = AuditAll(many);
        const std::string t = rep.BuildText();
        CheckEq(rep.totals.structs, 70, "kepen: 70 struct toplamda");
        CheckStr(t, "... +6 more struct(s) - see type_audit.json", "metin kepen notu (64 listing)");
        CheckTrue(t.find("FS69") == std::string::npos, "metin 65. struct sonrasini listelemez");

        // JSON'da tamami var
        const std::string j = rep.BuildJson();
        CheckTrue(j.find("\"FS69\"") != std::string::npos, "json 70 struct'in hepsini tasir");
    }

    printf("\ntypeaudit harness: %d/%d PASS\n", gTotal - gFail, gTotal);
    return gFail ? 1 : 0;
}
