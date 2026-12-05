#include "dump/ResultExport.h"
#include "dump/BpScanner.h"
#include "utils/Logger.h"
#include "utils/Progress.h"
#include "ue/ObjectArray.h"
#include "ue/NameArray.h"

#include <ctime>
#include <algorithm>

namespace dumper {

namespace {

// JSON string kacis (Dumps.cpp JsonEscDump ile ayni sozlasmA)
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

std::string HexW(u64 v, int width) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%0*llX", width, (unsigned long long)v);
    return buf;
}

std::string Hex64(u64 v) { return HexW(v, 12); }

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

void WriteParamCompact(std::ostream& os, const FuncJsonParam& p) {
    os << "{\"name\": \"" << JsonEsc(p.name)
       << "\", \"type\": \"" << JsonEsc(p.type)
       << "\", \"offset\": \"" << (p.offset < 0 ? std::string("0x0") : HexW((u64)p.offset, 2))
       << "\", \"size\": \"" << HexW((u64)(p.size < 0 ? 0 : p.size), 2)
       << "\", \"flags\": \"" << HexW(p.flags, 8)
       << "\", \"target\": \"" << JsonEsc(p.target) << "\"}";
}

// ---------------------------------------------------------------------------
// A-7 (0.7.0) native govde E8 rel32 callees taramasi.
//
// Esleme tablosu: tum UFunction'larin native isaretci VA'si -> "Cls:Ad".
// Cakisan VA'lar (birden fazla UFunction ayni isaretciiyi paylasir; orn.
// BP-only Func = UObject::ProcessInternal thunk'i) TABLODA BIRAKILMAZ -
// tekil ad verilemez, sessiz yanlis kenar uretilmesin.
// Govde ust siniri: bir sonraki native VA (sirali) ve 2 KiB kepeni.
// Yontem: CallGraph E8 taramasi ile ayni kaydirma felsefesi (yalnis hizali
// E8'ler tabloda islenmis bir VA'ya nadir eslesir; eslesenler raporlanir).
// ---------------------------------------------------------------------------
constexpr size_t kMaxNativeScan = 2048;      // fonksiyon govdesi okuma kepeni
constexpr size_t kMaxCalleesPerFunc = 16;    // kayit basina callee kepeni
constexpr size_t kMaxBpCallsPerClass = 32;   // sinif basina BP cagri kepeni
constexpr size_t kMaxScriptBytes = 1 << 18;  // UClass::Script okuma kepeni (256 KiB)
constexpr u32   kMaxOuterHopsA7 = 8;         // callee sahip UClass adi icin Outer derinligi

std::unordered_map<u64, std::string> BuildNativeNameMap(const std::vector<FuncJsonRec>& funcs) {
    std::unordered_map<u64, std::string> out;
    std::unordered_set<u64> conflict;
    for (const FuncJsonRec& r : funcs) {
        if (!r.native || !r.rvaOk) continue;
        if (r.name.empty()) continue;
        auto it = out.find(r.native);
        if (it == out.end()) {
            out.emplace(r.native, r.cls + ":" + r.name);
        } else if (it->second != r.cls + ":" + r.name) {
            conflict.insert(r.native);   // paylasilan isaretci -> tekil ad yok
        }
    }
    for (u64 va : conflict) out.erase(va);
    return out;
}

void CollectNativeCallees(UEContext& ctx, std::vector<FuncJsonRec>& funcs) {
    if (!ctx.mod || funcs.empty()) return;
    const auto nameByVa = BuildNativeNameMap(funcs);
    if (nameByVa.empty()) return;

    // govde ust siniri: bir sonraki native VA
    std::vector<u64> starts;
    starts.reserve(nameByVa.size());
    for (const auto& [va, n] : nameByVa) starts.push_back(va);
    std::sort(starts.begin(), starts.end());
    const u64 modEnd = ctx.mod->Base + ctx.mod->SizeOfImage();

    for (FuncJsonRec& r : funcs) {
        if (!r.native || !r.rvaOk) continue;
        auto nx = std::upper_bound(starts.begin(), starts.end(), r.native);
        const u64 hi = (nx != starts.end() ? *nx : modEnd);
        size_t len = (hi > r.native) ? (size_t)std::min<u64>(hi - r.native, kMaxNativeScan)
                                     : kMaxNativeScan;
        const u8* body = ctx.mod->VaPtr(r.native);
        if (!body) continue;
        const u64 span = ctx.mod->SizeOfImage() - ctx.mod->VaToRva(r.native);
        if (len > span) len = (size_t)span;

        std::unordered_set<std::string> seen;
        for (size_t i = 0; i + 5 <= len && r.callees.size() < kMaxCalleesPerFunc; i++) {
            if (body[i] != 0xE8) continue;
            i32 rel;
            std::memcpy(&rel, body + i + 1, 4);
            const u64 target = r.native + (u64)i + 5 + (u64)(i64)rel;
            const auto hit = nameByVa.find(target);
            if (hit == nameByVa.end()) continue;
            if (seen.insert(hit->second).second) r.callees.push_back(hit->second);
        }
    }
}

// ---------------------------------------------------------------------------
// A-7 (0.7.0) BP bytecode EX_* taramasi (sinif duzeyi; CollectBpCalls icerigi).
// ---------------------------------------------------------------------------

// UFunction* adayini dogrula -> "Sahip:Ad" (sahip cozulemezse "Ad")
std::string TryResolveFunctionCallee(UEContext& ctx, u64 ptr) {
    if (!ctx.IsValidHeapPtr(ptr)) return "";
    UEObject fn(&ctx, ptr, -1);
    if (!fn.IsFunctionObj()) return "";
    const std::string fname = fn.GetName();
    if (fname.empty()) return "";
    // sahip UClass: Outer (UFunction Outer'i genellikle dogrudan UClass'tir);
    // derinlik kepeni ile yukari yuruyus (paket icine gomulmus nadir durumlarda)
    u64 cur = fn.GetOuter();
    for (u32 hop = 0; cur && hop < kMaxOuterHopsA7; hop++) {
        UEObject owner(&ctx, cur, -1);
        if (owner.IsClassObj()) return owner.GetName() + ":" + fname;
        cur = owner.GetOuter();
    }
    return fname;
}

// FName adayini dogrula -> isim (GNames indeksi; tanimlayici gorunumlu gate)
std::string TryResolveNameCallee(UEContext& ctx, i32 idx, i32 num) {
    if (!ctx.names || !ctx.names->IsReady()) return "";
    if (idx < 1 || idx >= ctx.names->Num()) return "";
    if (num < 0 || num > 0xFFFF) return "";
    std::string n = ctx.names->Get(idx);
    if (n.size() < 2 || n == "None") return "";
    const unsigned char c0 = (unsigned char)n[0];
    if (!std::isalpha(c0) && c0 != '_') return "";   // gurultu gate'i (sayi/bayt dizileri)
    for (unsigned char c : n) {
        if (!std::isalnum(c) && c != '_') return "";  // tanimlayici olmayan isim = aday degil
    }
    if (num > 0) n += "_" + std::to_string(num);
    return n;
}

} // namespace

// ============================================================================
// CollectFunctionsJson - GObjects -> UClass -> GetFunctions
// ============================================================================

bool CollectFunctionsJson(UEContext& ctx, std::vector<FuncJsonRec>& out) {
    ObjectArray* objs = ctx.objects;
    if (!objs || !objs->IsReady()) return false;
    const i32 num = objs->Num();
    if (num <= 0) return false;

    // paket adi cache: nesne adresi -> en ust Outer adi
    std::unordered_map<u64, std::string> pkgByAddr;
    pkgByAddr.reserve(4096);
    constexpr int kMaxHops = 64;

    Progress p("Functions", (u64)num);

    for (i32 i = 0; i < num; i++) {
        const u64 addr = objs->ObjectAt(i); // gecersiz indeks icin 0 doner
        p.Add();
        if (!addr) continue;

        UEObject obj(&ctx, addr, i);
        if (!obj.IsClassObj()) continue;
        const std::string cls = obj.GetName();
        if (cls.empty()) continue;

        // ---- paket adi: en ust Outer adi (SDKGenerator ile ayni kural) ----
        std::string pkg;
        const auto cached = pkgByAddr.find(addr);
        if (cached != pkgByAddr.end()) {
            pkg = cached->second;
        } else {
            std::vector<u64> chain;
            std::unordered_set<u64> visited;
            u64 cur = addr;
            std::string top;
            for (int hops = 0; cur != 0 && hops < kMaxHops; hops++) {
                if (!visited.insert(cur).second) break; // dongu korumasi
                chain.push_back(cur);
                const auto hit = pkgByAddr.find(cur);
                if (hit != pkgByAddr.end()) { top = hit->second; break; }
                UEObject node(&ctx, cur, -1);
                const u64 outer = node.GetOuter();
                if (!outer) { top = node.GetName(); break; }
                cur = outer;
            }
            if (top.empty()) top = "Core";
            for (u64 a : chain) pkgByAddr.emplace(a, top);
            pkg = top;
        }

        // ---- fonksiyonlar ----
        std::vector<UEObject::Func> fs = obj.GetFunctions();
        for (const UEObject::Func& f : fs) {
            FuncJsonRec r;
            r.cls = cls;
            r.pkg = pkg;
            r.name = f.name;
            r.clsAddr = addr;                       // A-7: BP taramasi icin sinif VA
            r.native = f.nativeFunc;
            r.ufunc = f.addr;
            r.paramsSize = f.paramsSize;
            r.flags = f.flags;
            if (ctx.mod && f.nativeFunc && ctx.mod->Contains(f.nativeFunc)) {
                r.rvaOk = true;
                r.rva = ctx.mod->VaToRva(f.nativeFunc);
            }
            for (const UEObject::Prop& pr : f.params) {
                FuncJsonParam jp;
                jp.name = pr.name;
                jp.type = pr.type;
                jp.target = pr.auxName;
                jp.offset = pr.offset;
                jp.size = pr.elementSize;
                jp.flags = pr.flags;
                r.params.push_back(std::move(jp));
            }
            if (f.ret) {
                r.hasRet = true;
                const UEObject::Prop& pr = *f.ret;
                r.ret.name = pr.name;
                r.ret.type = pr.type;
                r.ret.target = pr.auxName;
                r.ret.offset = pr.offset;
                r.ret.size = pr.elementSize;
                r.ret.flags = pr.flags;
            }
            out.push_back(std::move(r));
        }
    }
    p.Done(std::to_string(out.size()) + " functions");

    // ---- A-7 (0.7.0): native govde E8 callees (kayit duzeyi) ----
    CollectNativeCallees(ctx, out);
    return true;
}

// ============================================================================
// CollectBpCalls - A-7 BP bytecode EX_* taramasi (sinif duzeyi)
// ============================================================================

bool CollectBpCalls(UEContext& ctx, std::vector<BpCallsRec>& out) {
    out.clear();
    if (!ctx.reader || ctx.off.clsScriptOff == 0) return false;   // gate (sessiz)

    // sinif listesi: CollectFunctionsJson kayitlarindan degil, GObjects
    // UClass'lerinden yuruyus (cagiran bu modulu Collect'ten sonra kullaniyor;
    // burada sinif->cagri tablosu yeterli).
    ObjectArray* objs = ctx.objects;
    if (!objs || !objs->IsReady()) return false;

    // benzersiz UClass adi haritasi (Cls VA -> isim; tarama basina 1 okuma)
    std::unordered_map<u64, std::string> clsNames;
    const i32 num = objs->Num();
    for (i32 i = 0; i < num; i++) {
        const u64 addr = objs->ObjectAt(i);
        if (!addr) continue;
        UEObject o(&ctx, addr, i);
        if (!o.IsClassObj()) continue;
        const std::string n = o.GetName();
        if (!n.empty()) clsNames.emplace(addr, n);
    }
    if (clsNames.empty()) return true;

    u32 scanned = 0, resolved = 0;
    for (const auto& [clsAddr, clsName] : clsNames) {
        // UClass::Script TArray<u8>: ptr +0, Num +8 (TArray sozlesmesi)
        u64 dataPtr = 0;
        i32 dataNum = 0;
        if (!ctx.reader->ReadPtr(clsAddr + ctx.off.clsScriptOff, dataPtr)) continue;
        if (!ctx.reader->ReadI32(clsAddr + ctx.off.clsScriptOff + 8, dataNum)) continue;
        if (!ctx.IsValidHeapPtr(dataPtr) || dataNum <= 0 ||
            (size_t)dataNum > kMaxScriptBytes) continue;

        std::vector<u8> script((size_t)dataNum);
        if (!ctx.reader->Read(dataPtr, script.data(), (size_t)dataNum)) continue;
        scanned++;

        BpCallsRec rec;
        rec.cls = clsName;
        rec.clsAddr = clsAddr;
        std::unordered_set<std::string> seen;
        for (size_t i = 0; i + 9 <= script.size() && rec.calls.size() < kMaxBpCallsPerClass; i++) {
            const u8 op = script[i];
            if (op != 0x0E && op != 0x1B && op != 0x1C && op != 0x32) continue;
            if (op == 0x32) {
                i32 idx, nnum;
                std::memcpy(&idx, script.data() + i + 1, 4);
                std::memcpy(&nnum, script.data() + i + 5, 4);
                const std::string n = TryResolveNameCallee(ctx, idx, nnum);
                if (!n.empty() && seen.insert(n).second) rec.calls.push_back(n);
            } else {
                u64 fptr;
                std::memcpy(&fptr, script.data() + i + 1, 8);
                const std::string n = TryResolveFunctionCallee(ctx, fptr);
                if (!n.empty() && seen.insert(n).second) rec.calls.push_back(n);
            }
        }
        if (!rec.calls.empty()) { resolved++; out.push_back(std::move(rec)); }
    }

    Log::Info("BP bytecode taramasi: %u sinif Script'i okundu, %u sinifta isim cozulen cagilar var",
              scanned, resolved);
    return true;
}

// ============================================================================
// WriteFunctionsJson
// ============================================================================

bool WriteFunctionsJson(const fs::path& file,
                        const std::vector<FuncJsonRec>& funcs,
                        const std::string& game,
                        const std::string& ueVer,
                        const std::string& moduleName,
                        u64 moduleBase,
                        const std::vector<BpCallsRec>* bpCalls) {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    if (!out.good()) {
        Log::Err("cannot open %s for writing", file.string().c_str());
        return false;
    }

    out << "{\n  \"format\": \"dumperpro-functions\",\n  \"version\": 1,\n";
    out << "  \"tool\": \"DumperPro " << kDumperProVersion << "\",\n";
    out << "  \"count\": " << funcs.size() << ",\n";
    out << "  \"game\": \"" << JsonEsc(game) << "\",\n";
    out << "  \"ue\": \"" << JsonEsc(ueVer) << "\",\n";
    out << "  \"module\": { \"name\": \"" << JsonEsc(moduleName)
        << "\", \"base\": \"" << Hex64(moduleBase) << "\" },\n";

    // ---- A-7 (0.7.0): BP bytecode sinif-duzeyi cagri kumeleri ----
    const std::vector<BpCallsRec>& bp = bpCalls ? *bpCalls : std::vector<BpCallsRec>();
    out << "  \"bpCalls\": [\n";
    for (size_t b = 0; b < bp.size(); b++) {
        out << "    {\n      \"cls\": \"" << JsonEsc(bp[b].cls) << "\",\n";
        out << "      \"addr\": \"" << Hex64(bp[b].clsAddr) << "\",\n";
        if (bp[b].calls.empty()) {
            out << "      \"calls\": []\n    }";
        } else {
            out << "      \"calls\": [\n";
            for (size_t c = 0; c < bp[b].calls.size(); c++) {
                out << "        \"" << JsonEsc(bp[b].calls[c]) << "\""
                    << (c + 1 < bp[b].calls.size() ? "," : "") << "\n";
            }
            out << "      ]\n    }";
        }
        out << (b + 1 < bp.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"functions\": [\n";

    for (size_t i = 0; i < funcs.size(); i++) {
        const FuncJsonRec& r = funcs[i];
        out << "    {\n";
        out << "      \"cls\": \"" << JsonEsc(r.cls) << "\",\n";
        out << "      \"pkg\": \"" << JsonEsc(r.pkg) << "\",\n";
        out << "      \"name\": \"" << JsonEsc(r.name) << "\",\n";
        out << "      \"classAddr\": \"" << Hex64(r.clsAddr) << "\",\n";
        out << "      \"rva\": \"" << (r.rvaOk ? HexW(r.rva, 6) : std::string("0x0")) << "\",\n";
        out << "      \"va\": \"" << Hex64(r.native) << "\",\n";
        out << "      \"ufunction\": \"" << Hex64(r.ufunc) << "\",\n";
        out << "      \"native\": \"" << Hex64(r.native) << "\",\n";
        out << "      \"paramsSize\": \"" << HexW(r.paramsSize, 4) << "\",\n";
        out << "      \"flags\": \"" << HexW(r.flags, 8) << "\",\n";

        if (r.params.empty()) {
            out << "      \"params\": []";
        } else {
            out << "      \"params\": [\n";
            for (size_t k = 0; k < r.params.size(); k++) {
                out << "        ";
                WriteParamCompact(out, r.params[k]);
                out << (k + 1 < r.params.size() ? "," : "") << "\n";
            }
            out << "      ]";
        }
        if (r.hasRet) {
            out << ",\n      \"ret\": ";
            WriteParamCompact(out, r.ret);
        }
        // ---- A-7 (0.7.0): callees (native E8; BP kayit duzeyine yazilmaz) ----
        if (r.callees.empty()) {
            out << ",\n      \"callees\": []";
        } else {
            out << ",\n      \"callees\": [\n";
            for (size_t c = 0; c < r.callees.size(); c++) {
                out << "        \"" << JsonEsc(r.callees[c]) << "\""
                    << (c + 1 < r.callees.size() ? "," : "") << "\n";
            }
            out << "      ]";
        }
        out << "\n    }" << (i + 1 < funcs.size() ? "," : "") << "\n";
    }

    out << "  ]\n}\n";
    out.flush();
    if (!out.good()) {
        Log::Err("write failed: %s", file.string().c_str());
        return false;
    }
    Log::Ok("functions.json written (%llu functions)", (unsigned long long)funcs.size());
    return true;
}

// ============================================================================
// WriteResultManifest
// ============================================================================

bool WriteResultManifest(const fs::path& file, const ResultManifest& m) {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    if (!out.good()) {
        Log::Err("cannot open %s for writing", file.string().c_str());
        return false;
    }

    out << "{\n  \"format\": \"dumperpro-result\",\n  \"version\": 1,\n";
    out << "  \"tool\": \"DumperPro " << kDumperProVersion << "\",\n";
    out << "  \"generated\": \"" << NowStamp() << "\",\n";
    out << "  \"target\": { \"mode\": \"" << JsonEsc(m.mode)
        << "\", \"detail\": \"" << JsonEsc(m.target) << "\" },\n";
    out << "  \"game\": \"" << JsonEsc(m.game) << "\",\n";
    out << "  \"ue\": \"" << JsonEsc(m.ueVer) << "\",\n";
    out << "  \"module\": { \"name\": \"" << JsonEsc(m.moduleName)
        << "\", \"base\": \"" << Hex64(m.moduleBase)
        << "\", \"size\": \"" << HexW(m.moduleSize, 8) << "\" },\n";
    out << "  \"status\": \"" << JsonEsc(m.status) << "\",\n";
    out << "  \"counts\": { \"names\": " << m.namesCount
        << ", \"objects\": " << m.objectsCount
        << ", \"functions\": " << m.functionsCount << " },\n";
    out << "  \"artifacts\": [";
    for (size_t i = 0; i < m.artifacts.size(); i++) {
        out << (i ? ", " : "") << "\"" << JsonEsc(m.artifacts[i]) << "\"";
    }
    out << "]\n}\n";
    out.flush();
    if (!out.good()) {
        Log::Err("write failed: %s", file.string().c_str());
        return false;
    }
    return true;
}

} // namespace dumper
