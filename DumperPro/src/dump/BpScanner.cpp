// ============================================================================
// DumperPro - BpScanner.cpp
//
// Blueprint yuzey taramasi (REFERENCES 12.5 shallow pass). CdoScraper ile ayni
// akis modeli: Collect() GObjects uzerinden UClass'leri gezer, WriteFiles()
// yan dosyayi yazar; BP uretilmis sinif yoksa hicbir dosya olusmaz.
//
// Sinif tespiti: ofset tablosuz bicim taramasi. UClass nesnesinin ilk 0x100
// bayti 4 hizali u32 okumalarla gezilir; CLASS_CompiledFromBlueprint bitini
// tasiyan adaylar toplanir. UObject basligi (0x00-0x2F) atlanir (ObjectFlags/
// InternalIndex yanlis pozitif alani), birden fazla aday varsa >= 0x70 olan
// tercih edilir (UE4.25+/UE5 x64 ClassFlags ~0x78: ClassConfigName sonrasi).
// Fonksiyonlar UEObject::GetFunctions ile (fnFlagsOff = 0x3C) okunur; BP
// bitlerinden birini tasayanlar ayrilan kayit olarak yayinlanir.
// ============================================================================

#include "dump/BpScanner.h"
#include "dump/ResultExport.h"   // kDumperProVersion
#include "ue/ObjectArray.h"
#include "core/MemoryReader.h"
#include "utils/Logger.h"
#include "utils/StrUtil.h"
#include "utils/Progress.h"

namespace dumper {

namespace {

// ---- sert sinirlar --------------------------------------------------------
constexpr u32   kScanStart        = 0x30;   // UObject basligi sonrasi ilk ofset
constexpr u32   kScanEnd          = 0x100;  // bicim tarama penceresi (bayt)
constexpr u32   kPreferOffMin     = 0x70;   // aday cokluysa tercih edilen min ofset
constexpr size_t kMaxFuncsPerClass = 512;   // sinif basina fonksiyon cap'i
constexpr size_t kMaxListedFuncs   = 16;    // txt blok basina listelenen fonksiyon
constexpr int    kMaxOuterHops     = 64;    // paket adi icin Outer zinciri cap'i

// width-controlled hex (CdoScraper/SDKGenerator ile ayni sozlasmA)
std::string HexW(u64 v, int width) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%0*llX", width, (unsigned long long)v);
    return buf;
}

// ClassFlags bicim taramasi: aday u32 bulursa true doner.
// Tum okumalar IMemoryReader sinir kontroluyle; pencere okunamazsa false
// (sinif raporlanmaz - sessiz atlanir, asla hata ile sonlanmaz).
bool ShapeScanClassFlags(UEContext& ctx, u64 clsAddr, u32& outFlags, u32& outOff) {
    if (!ctx.reader || !clsAddr) return false;

    u8 buf[kScanEnd] = {};
    if (!ctx.reader->Read(clsAddr, buf, sizeof(buf))) return false;

    // aday toplama (0x30..0x100 araligi, 4 hizali; memcpy -> hizasiz erisim yok)
    u32 candOff[kScanEnd / 4];
    u32 candVal[kScanEnd / 4];
    size_t candCount = 0;

    for (u32 off = kScanStart; off + 4 <= kScanEnd; off += 4) {
        u32 v;
        std::memcpy(&v, buf + off, 4);
        if (v & BpScanner::kClassCompiledFromBlueprint) {
            if (candCount < (sizeof(candOff) / sizeof(candOff[0]))) {
                candOff[candCount] = off;
                candVal[candCount] = v;
                candCount++;
            }
        }
    }
    if (candCount == 0) return false;

    // tercih: >= kPreferOffMin (ClassFlags'in UE4.25+ beklenen bolgesi),
    // yoksa ilk aday. "_C" ad son eki bu tercihte KULLANILMAZ (tespit
    // yalnizca flag'e dayanir).
    size_t pick = 0;
    for (size_t i = 0; i < candCount; i++) {
        if (candOff[i] >= kPreferOffMin) { pick = i; break; }
    }
    outOff   = candOff[pick];
    outFlags = candVal[pick];
    return true;
}

// en ust Outer adi (SDKGenerator::BuildPackages ile ayni soy; dongu ve
// tur sayisi kisitli)
std::string TopOuterName(UEContext& ctx, u64 addr) {
    std::unordered_set<u64> visited;
    u64 cur = addr;
    for (int hops = 0; cur != 0 && hops < kMaxOuterHops; hops++) {
        if (!visited.insert(cur).second) break; // dongu korumasi
        UEObject node(&ctx, cur, -1);
        const u64 outer = node.GetOuter();
        if (!outer) return node.GetName();      // en ust nesne (paket)
        cur = outer;
    }
    return "";
}

} // namespace

// ============================================================================
// Collect - GObjects -> UClass -> ClassFlags bicim taramasi -> BP fonksiyonlar
// ============================================================================

BpResult BpScanner::Collect(UEContext& ctx) {
    BpResult res;
    ObjectArray* objs = ctx.objects;
    if (!objs || !objs->IsReady() || !ctx.reader) return res;

    const i32 num = objs->Num();
    if (num <= 0) return res;

    Progress p("BP", (u64)num);
    for (i32 i = 0; i < num; i++) {
        const u64 addr = objs->ObjectAt(i);   // gecersiz indeks -> 0
        p.Add();
        if (!addr) continue;

        UEObject o(&ctx, addr, i);
        if (!o.IsClassObj()) continue;        // yalnizca UClass nesneleri
        res.classesScanned++;

        const std::string name = o.GetName();
        if (name.empty()) continue;

        // ---- birincil tespit: ClassFlags bicim taramasi ----
        u32 clsFlags = 0, clsFlagsOff = 0;
        if (!ShapeScanClassFlags(ctx, addr, clsFlags, clsFlagsOff)) continue;

        // ---- BP fonksiyonlari (flag + isim duzeyi; bytecode YOK) ----
        BpClassData cd;
        cd.name         = name;
        cd.clsAddr      = addr;
        cd.classFlags   = clsFlags;
        cd.classFlagsOff = clsFlagsOff;
        cd.nameSuffixC  = str::EndsWith(name, "_C"); // yalnizca rapor kaniti
        cd.package      = TopOuterName(ctx, addr);

        std::vector<UEObject::Func> funcs = o.GetFunctions();
        if (funcs.size() > kMaxFuncsPerClass) {
            funcs.resize(kMaxFuncsPerClass);
        }
        for (const UEObject::Func& f : funcs) {
            const u32 ff = (u32)(f.flags & 0xFFFFFFFFu);
            if (!f.name.empty() && IsBpFunction(ff)) {
                BpFuncInfo fi;
                fi.name     = f.name;
                fi.flags    = ff;
                fi.callable = (ff & kFuncBlueprintCallable) != 0;
                fi.pure     = (ff & kFuncBlueprintPure)     != 0;
                fi.event    = (ff & kFuncBlueprintEvent)    != 0;
                fi.native   = (ff & UEOffsets::kFuncNative) != 0;
                cd.bpFuncs.push_back(std::move(fi));
            } else {
                cd.otherFuncs++; // BP flag'siz (ad bilinmiyorsa da sayilir)
            }
        }

        res.classes.push_back(std::move(cd));
    }

    p.Done(std::to_string(res.classes.size()) + " uretilmis sinif / " +
           std::to_string(res.BpFunctionCount()) + " BP fonksiyon (" +
           std::to_string(res.classesScanned) + " sinif tarandi)");
    return res;
}

// ============================================================================
// yardimcilar
// ============================================================================

size_t BpResult::BpFunctionCount() const {
    size_t n = 0;
    for (const BpClassData& c : classes) n += c.bpFuncs.size();
    return n;
}

const BpClassData* BpScanner::FindClass(const BpResult& res, const std::string& className) {
    for (const BpClassData& c : res.classes) {
        if (c.name == className) return &c;
    }
    return nullptr;
}

std::string BpScanner::FuncFlagNames(u32 flags) {
    std::string out;
    const auto add = [&](const char* name) {
        if (!out.empty()) out += "|";
        out += name;
    };
    if (flags & kFuncBlueprintCallable) add("Callable");
    if (flags & kFuncBlueprintPure)     add("Pure");
    if (flags & kFuncBlueprintEvent)    add("Event");
    if (flags & UEOffsets::kFuncNative) add("Native");
    return out.empty() ? std::string("-") : out;
}

bool BpScanner::IsBpFunction(u32 flags) {
    return (flags & (kFuncBlueprintCallable | kFuncBlueprintEvent |
                     kFuncBlueprintPure)) != 0;
}

std::string BpScanner::TxtName(const std::string& game) {
    return str::SanitizeIdent(game) + "_blueprints.txt";
}

// ============================================================================
// WriteFiles - <game>_blueprints.txt (yalnizca txt; sifir maliyetli mod)
// ============================================================================

bool BpScanner::WriteFiles(const BpResult& res, const std::string& game,
                           const fs::path& outDir) {
    // sifir maliyetli basarisizlik modu: BP sinif yok -> hic dosya yazma
    if (res.Empty()) return false;

    const fs::path file = outDir / TxtName(game);
    std::ofstream os(file, std::ios::binary | std::ios::trunc);
    if (!os.good()) {
        Log::Err("cannot open %s for writing", file.string().c_str());
        return false;
    }

    // ---- baslik (kapsam + kaynak + sonraki adim notu) ----
    os << "// DumperPro Blueprint yuzey taramasi - " << game << "\n";
    os << "// Kapsam: REFERENCES 12.5 shallow pass (flag + isim duzeyi).\n";
    os << "// Bytecode (FKismetBytecode) ve node graf AYRISTIRILMAZ.\n";
    os << "// Sonraki adim: FKismetBytecode cagri hedefleri + BP graf <-> SDK baglantisi.\n";
    os << "// Tespit: UClass ClassFlags CLASS_CompiledFromBlueprint ("
       << HexW(BpScanner::kClassCompiledFromBlueprint, 8) << ") bicim taramasi;\n";
    os << "// sinif nesnesinin ilk " << HexW(kScanEnd, 2) << " bayti, 4 hizali u32;\n";
    os << "// UObject basligi (0x00-0x2F) taranmaz. \"_C\" son eki yalnizca ikincil kanit.\n";
    os << "// Fonksiyon flag'leri (fnFlagsOff=0x3C; Dumper-7 EFunctionFlags):\n";
    os << "//   Callable=" << HexW(BpScanner::kFuncBlueprintCallable, 8)
       << " Event=" << HexW(BpScanner::kFuncBlueprintEvent, 8)
       << " Pure=" << HexW(BpScanner::kFuncBlueprintPure, 8)
       << " Native=" << HexW(UEOffsets::kFuncNative, 8) << "\n";
    os << "// Sinif: " << res.classes.size() << " uretilmis / "
       << res.classesScanned << " taranan, BP fonksiyon: "
       << res.BpFunctionCount() << "\n\n";

    // ---- sinif bloklari ----
    for (const BpClassData& c : res.classes) {
        const std::string pkg = c.package.empty() ? std::string("?") : c.package;
        os << c.name << " (paket " << pkg << ", "
           << (c.bpFuncs.size() + c.otherFuncs) << " fonksiyon / "
           << c.bpFuncs.size() << " BP) @ " << HexW(c.clsAddr, 12) << "\n";

        os << "    ClassFlags " << HexW(c.classFlags, 8) << " @ "
           << HexW(c.classFlagsOff, 2)
           << (c.nameSuffixC ? " | ad _C ile bitiyor" : "") << "\n";

        if (c.bpFuncs.empty()) {
            os << "    ; BP flag'li fonksiyon yok\n";
        } else {
            size_t listed = 0;
            for (const BpFuncInfo& f : c.bpFuncs) {
                if (listed++ >= kMaxListedFuncs) break;
                os << "    Fonksiyon " << f.name << " ["
                   << BpScanner::FuncFlagNames(f.flags) << "]\n";
            }
            if (c.bpFuncs.size() > kMaxListedFuncs)
                os << "    ; ... " << (c.bpFuncs.size() - kMaxListedFuncs)
                   << " fonksiyon daha\n";
        }
        os << "\n";
    }

    os.flush();
    if (!os.good()) {
        Log::Err("write failed: %s", file.string().c_str());
        return false;
    }
    Log::Debug("BP tarama dosyasi yazildi: %s", TxtName(game).c_str());
    return true;
}

} // namespace dumper
