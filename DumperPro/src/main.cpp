// ============================================================================
// DumperPro - main orchestration
//
// Live mode  : DumperPro.exe --process Game.exe [--kernel]
// PID mode   : DumperPro.exe --pid 1234
// File mode  : DumperPro.exe --file Game-Win64-Shipping.exe | oyun.apk | libUE4.so | classes.dex
// Device mode: DumperPro.exe --device "fpga" | "file://dump.bin" | "dump://x.dmp"
// Linux: leechcore.so (ufrisk/LeechCore make build) ayni ABI ile dlopen edilir.
//              (LeechCore device-level physical memory, docs/LEECH.md)
// Serve mode : DumperPro.exe --serve [port]   (online dosya yukleme, tarayici)
// ============================================================================

#include "framework.h"
#include "utils/Logger.h"
#include "utils/StrUtil.h"
#include "utils/Progress.h"
#include "core/MemoryReader.h"
#include "core/LeechReader.h"
#include "core/RspReader.h"
#include "core/Pattern.h"
#include "ue/UEVersion.h"
#include "ue/Offsets.h"
#include "ue/UEObject.h"
#include "ue/ObjectArray.h"
#include "ue/NameArray.h"
#include "ue/OffsetProbe.h"
#include "dump/Dumps.h"
#include "dump/SDKGenerator.h"
#include "dump/CdoScraper.h"
#include "dump/BpScanner.h"
#include "dump/VTableResolver.h"
#include "dump/ResultExport.h"
#include "dump/TypeAudit.h"
#include "sig/SigFinder.h"
#include "config/Config.h"
#include "file/StaticAnalyzer.h"
#include "net/HttpServer.h"
#include "hex/HexTool.h"
#include "asm/AsmTool.h"
#include "core/DataType.h"
#include "il2cpp/Il2CppBinary.h"
#include "il2cpp/Il2CppDummyDll.h"
#include "core/ModuleRegistry.h"
#include "binfold/BinFold.h"
#include "telemetry/Telemetry.h"
#include "graph/CallGraph.h"
#include "graph/Xref.h"

#include <iostream>
#include <ctime>

using namespace dumper;

struct Options {
    std::string process;     // process name (substring match, ci)
    u32 pid = 0;
    fs::path file;           // file mode
    std::string device;      // LeechCore device string (--device, docs/LEECH.md)
    std::string rsp;         // GDB RSP hedefi host:port (--rsp, docs/RESEARCH.md 2 - ELF canli)
    fs::path metadata;       // IL2CPP global-metadata.dat (binary eslestirme cifti)
    std::string moduleName;  // optional non-main module
    fs::path outDir;         // output dir
    fs::path iniPath = "games.ini";
    std::string pakKeyHex;   // pak/utoc sifreli index AES anahtari (32 hex / 0x...)
    bool kernel = false;
    bool verbose = false;
    bool noSdk = false;
    bool offlineSdkOnly = false;
    bool serve = false;      // HTTP upload server mode
    bool json = false;       // JSON outputs (names/objects/analysis report)
    u16 servePort = 8420;
    int probeCount = 400;
    bool listProcesses = false; // --list-processes: canli proses listesi + motor ipuclari
    bool deepScan = false;      // --deep: UE surum dizesini bellekte dogrula

    // ---- hex/aob view-editor-save ----
    bool hex = false;
    std::vector<std::string> hexViews;      // "0x1000" veya "0x1000:8" (off:rows)
    std::vector<std::string> hexCodes;      // "0x140001000:24"
    std::vector<std::string> hexBinaries;   // "0x1000:16" (off:bytes)
    std::vector<std::string> hexTypes;      // "0x1000:16:float" (off:count:type)
    std::vector<std::string> hexSearches;   // AOB / text:... / text16:... / f32:... / i32:...
    std::vector<std::string> hexPatches;    // "0x1000=90 E9;0x2000=CC"
    fs::path hexSave;                       // yamali kopyayi dosyaya yaz
    bool hexLive = false;                   // yamalari canli prosese uygula
    int hexBits = 64;                       // kod gorunumu bit
    int hexRows = 16;                       // gorunum satir sayisi

    // ---- binfold diff mode (binfold module, docs/modules.md) ----
    fs::path bindiffA;                      // --bindiff <A> <B> (reference)
    fs::path bindiffB;                      //                (target)
    fs::path bindiffJson;                   // opsiyonel JSON ciktisi

    // ---- asm modu (Zydis x86-64 ayristirici, D-2 faz 2, vendor/zydis) ----
    fs::path asmFile;                       // --asm <file>
    u64 asmOffset = 0;                      // [offset, offset+len) baslangici
    u64 asmLen = 0;                         // uzunluk (0 = dosya sonuna kadar, cap 1 MiB)
    fs::path asmJson;                       // --asm-json <file> opsiyonel JSON ciktisi

    // ---- kprobe telemetri modu (telemetry modulu, B-3, 0.7.7) ----
    std::vector<std::string> kprobes;       // --kprobe <spec> (tekrarlanir)
    std::string kprobeMode = "auto";        // --kprobe-mode <auto|bpf|tracefs>
    long kprobeMs = 2000;                   // --kprobe-ms <n> (1..60000)
    fs::path kprobeJson;                    // --kprobe-json <file> opsiyonel JSON ciktisi

    // ---- graph/flow/xref/cfg modu (cagri grafigi + akis izi + xref, 0.6.6/0.6.7; cfg 0.7.0) ----
    bool graph = false;                     // --graph: cagri grafigi (dot/json/csv/txt)
    bool flow = false;                      // --flow: acilis -> kapanis akis izi
    bool xref = false;                      // --graph-xref: string/api ters indeks (B-5/A-4)
    bool cfg = false;                       // --cfg: temel blok grafigi (B-4, 0.7.0)
    std::string xrefQuery;                  // --graph-xref sorgu metni (opsiyonel)
    int graphMax = 1500;                    // --graph-max: dugum kepeni

    // ---- SDK tip denetimi (B-9, 0.7.7) ----
    // Mod DEGIL: mevcut UE dump modunu (process/pid/file/device) guclendiren
    // bayrak; graph/flow alt-bayraklari gibi kisitlanir.
    bool typeAudit = false;                 // --type-audit: SDK tip denetimi + type_audit.json
};

static void PrintUsage() {
    fprintf(stdout,
        "DumperPro - Unreal Engine memory/SDK dumper (UE4 4.20-4.27, UE5 5.0-5.5)\n"
        "\n"
        "Usage:\n"
        "  DumperPro.exe --process Game.exe            attach to a running process\n"
        "  DumperPro.exe --pid 1234                    attach by pid\n"
        "  DumperPro.exe --list-processes              list running processes with engine hints\n"
        "  DumperPro.exe --list-processes --deep       verify UE version from live memory\n"
        "  DumperPro.exe --file Game-Win64-Shipping.exe      offline analysis of a PE file\n"
        "  DumperPro.exe --file oyun.apk               static analysis: APK/ZIP/ELF/DEX\n"
        "  DumperPro.exe --file global-metadata.dat    Unity IL2CPP metadata dump\n"
        "  DumperPro.exe --file libUE4.so              static analysis: ELF + UE strings\n"
        "  DumperPro.exe --file base.vdex | base.odex  ART container (vdex/oat/cdex)\n"
        "  DumperPro.exe --file oyun.pak               UE pak icerik listesi (FModel hizasi)\n"
        "  DumperPro.exe --file global.utoc            IoStore TOC icerik listesi (.ucas verisi)\n"
        "  DumperPro.exe --file oyun.pak --pakey 0x..  sifreli index icin AES anahtar\n"
        "  DumperPro.exe --device \"file://dump.bin\"    LeechCore device / dump file (docs/LEECH.md)\n"
        "  DumperPro.exe --rsp 127.0.0.1:5555          GDB gdbstub okuma katmani (Android emulatore ELF canli)\n"
        "  DumperPro.exe --serve                       local web upload mode (default port 8420)\n"
        "  DumperPro.exe --bindiff old.exe new.exe     binary diff: function GUIDs + similarity\n"
        "  DumperPro.exe --asm kod.bin 0x1000 64       Zydis x86-64 disassembly (Intel, gercek decoder)\n"
        "  DumperPro.exe --asm dump.bin --asm-json a.json  listing + JSON cikti\n"
        "  DumperPro.exe --kprobe __x64_sys_openat --kprobe-ms 3000   kprobe cagri telemetrisi (Linux, salt-okunur)\n"
        "  DumperPro.exe --file oyun.exe --graph       cagri grafigi (dot/json/csv/txt)\n"
        "  DumperPro.exe --file oyun.dex --graph       DEX cagri grafigi (invoke-kind + method_ids)\n"
        "  DumperPro.exe --file oyun.exe --cfg         temel blok grafigi (cfg.json + dongu ozeti)\n"
        "  DumperPro.exe --file oyun.exe --flow        program akis izi (acilis -> kapanis)\n"
        "  DumperPro.exe --file oyun.exe --graph-xref Health   string/api xref sorgu\n"
        "  DumperPro.exe --file lib.so --graph --graph-max 4000  dugum kepeni ayari\n"
        "  DumperPro.exe --file GameAssembly.dll --metadata m.dat --graph  il2cpp adli graf\n"
        "  DumperPro.exe --file Game-Win64-Shipping.exe --type-audit   SDK tip denetimi (type_audit.json)\n"
        "\n"
        "IL2CPP binary matching (Il2CppDumper second half):\n"
        "  DumperPro.exe --file GameAssembly.dll --metadata global-metadata.dat\n"
        "  DumperPro.exe --file libil2cpp.so  --metadata global-metadata.dat\n"
        "    (APK input auto-pairs metadata + libil2cpp.so when both are present)\n"
        "\n"
        "Live hex/byte/code/binary/typed-value/AOB view-editor-save:\n"
        "  DumperPro.exe --hex --file oyun.exe --hex-view 0x1000 --hex-code 0x140001000:16\n"
        "  DumperPro.exe --hex --file oyun.exe --hex-type 0x1000:16:float --hex-type 0x2000:8:ptr\n"
        "  DumperPro.exe --hex --file oyun.exe --hex-search \"48 8B 05 ?? ?? ?? ?? 48 85 C0\"\n"
        "  DumperPro.exe --hex --file oyun.exe --hex-search \"f32:3.14\" --hex-search \"str:Health\"\n"
        "  DumperPro.exe --hex --file oyun.exe --hex-patch \"0x1000=90 E9\" --hex-save patched.exe\n"
        "  DumperPro.exe --hex --process Game.exe --module Game.exe --hex-view 0x140001000\n"
        "  DumperPro.exe --hex --process Game.exe --hex-patch \"0x140001000=90\" --hex-live\n"
        "\n"
        "Options:\n"
        "  --module <name>       scan a specific module instead of the main module\n"
        "  --metadata <file>     pair with --file: Unity IL2CPP global-metadata.dat\n"
        "  --hex                 hex/aob mode (see examples above)\n"
        "  --hex-view <off[:r]>  hex+ascii table (rows r, default 16)\n"
        "  --hex-code <off[:r]>  x86/x64 code view (rows r)\n"
        "  --hex-binary <o[:b]>  bit-level binary view (bytes b)\n"
        "  --hex-type <o[:n:t]>  typed value view: 0x1000:16:float -> 16 float values\n"
        "                        types (little-endian): i8 i16 i32 i64 u8 u16 u32 u64,\n"
        "                        f32/float f64/double bool bit str str16 ptr vec2 vec3 vec4\n"
        "  --hex-search <aob>    AOB search: \"48 8B 05 ?? ??\" / \"488B05????\" / text:str / text16:str\n"
        "                        typed value: \"f32:3.14\" \"i32:1337\" \"u64:0x7FF6...\" \"bool:1\"\n"
        "                        \"str:Hello\" \"str16:Selam\" \"vec3:1 2 3\"\n"
        "  --hex-patch <spec>    patch buffer: \"0x1000=90 E9;0x2000=CC\"\n"
        "  --hex-save <file>     write patched copy to a NEW file\n"
        "  --hex-live            apply patches to the live process via Write\n"
        "  --hex-bits <32|64>    code view mode (default 64)\n"
        "  --hex-rows <n>        default row count (default 16)\n"
        "  --asm <file> [o] [l]  disassemble bytes [o, o+l) as x86-64, Intel syntax\n"
        "                        (Zydis vendored v4.1.1; offset/len hex 0x.. or dec;\n"
        "                        default offset 0, len to EOF, input cap 1 MiB,\n"
        "                        listing cap 8192 instructions; undecodable bytes -> db 0xXX)\n"
        "  --asm-json <file>     with --asm: also write the listing as JSON\n"
        "                        (fields: offset, bytes hex, text)\n"
        "  --kprobe <spec>       kprobe telemetry probe, repeatable: kernel symbol or\n"
        "                        symbol+0xNN (e.g. __x64_sys_openat, do_sys_open+0x10);\n"
        "                        read-only call counting on Linux (tracefs\n"
        "                        kprobe_events + raw bpf() counting program; docs/TELEMETRY.md)\n"
        "  --kprobe-mode <m>     telemetry backend: auto (default) | bpf | tracefs\n"
        "  --kprobe-ms <n>       capture window in ms (default 2000, max 60000)\n"
        "  --kprobe-json <file>  with --kprobe: also write a machine-readable JSON report\n"
        "  --out <dir>           output directory (default ./DumperPro_Out/<game>_<timestamp>)\n"
        "  --ini <games.ini>     config file (default ./games.ini)\n"
        "  --device <lc>         LeechCore device (fpga / file://dump.bin / dump://x.dmp - see docs/LEECH.md)\n"
        "  --rsp <host:port>     GDB RSP gdbstub hedefi (Android emulator/QEMU ELF canli okuma;\n"
        "                        emulator -qemu -gdb tcp::5554 sonrasi port 5555; RESEARCH.md 2)\n"
        "  --kernel              kernel-assisted memory access (see docs/KERNEL.md)\n"
        "  --serve [port]        online file upload: open http://127.0.0.1:<port> in a browser\n"
        "  --bindiff <A> <B>     binfold diff of two binaries (WARP function GUIDs,\n"
        "                        call-graph constraint matching, similarity score)\n"
        "  --bindiff-json <f>    with --bindiff: also write a machine-readable JSON report\n"
        "  --graph               call graph from --file (x64 PE / ELF64 x86-64): E8/E9/FF 15\n"
        "                        edges, IAT/PLT api refs, string refs, compute density;\n"
        "                        DEX input: invoke-kind opcodes + method_ids (dex graph);\n"
        "                        outputs callgraph.{txt,json,dot,csv} (DOT -> Graphviz);\n"
        "                        --metadata ile: il2cpp metod adlari dugumlere yazilir\n"
        "  --cfg                 temel blok grafigi (B-4): fonksiyon basina jcc/jmp/ret\n"
        "                        blok bolme (decoder-free uzunluk cozucu), successors +\n"
        "                        dongu adayi sayisi; outputs cfg.json (+ ozet); --graph\n"
        "                        ile birlikte kullanilabilir\n"
        "  --flow                program flow trace from --file: TLS/init_array -> entry ->\n"
        "                        DFS discovery order -> exit/fini paths, Turkish annotated\n"
        "                        (function/directory/string/call/computation notes);\n"
        "                        outputs flowtrace.{txt,json,dot} + callgraph.json\n"
        "  --graph-xref [metin]      string/api xref ters indeks from --file: tum veri\n"
        "                        bolum dizeleri (ASCII+UTF-16) -> referans veren\n"
        "                        fonksiyonlar (site VA ile) + api -> cagiranlar;\n"
        "                        opsiyonel metin ile case-insensitive sorgu;\n"
        "                        outputs xref.{txt,json,csv} (+ xref_query.txt)\n"
        "  --graph-max <n>       graph/flow/xref node cap (default 1500)\n"
        "  --type-audit          SDK tip denetimi (B-9): UE dump modu ciktilari uzerinde\n"
        "                        alan tipi/boyut cozulebilirlik + ofset cakismasi + bosluk\n"
        "                        + hizalama denetimi; TYPE AUDIT REPORT yazdirir +\n"
        "                        <out>/type_audit.json yazar (--no-sdk ile de calisir)\n"
        "  --modules             list engine modules (registry) and exit\n"
        "  --list-processes      list running processes + engine hints (UE / Unity IL2CPP)\n"
        "  --deep                with --list-processes: verify UE version from live memory\n"
        "  --json                machine-readable JSON outputs (names.json, objects.json,\n"
        "                        analysis_report.json) alongside the text dumps. functions.json\n"
        "                        + result.json (web platform import bundle) are written\n"
        "                        regardless of this flag\n"
        "  --probe <n>           offset probe sample count (default 400)\n"
        "  --no-sdk              dump names/objects/offsets only, skip SDK generation\n"
        "  --verbose             detailed logging\n"
        "  --list-profiles       show built-in game profiles\n"
        "  --help\n"
        "\n"
        "Intended for offline analysis, single-player modding and engine research\n"
        "on software you own or are licensed to analyze.\n");
}

static void PrintProfiles() {
    fprintf(stdout, "Built-in profiles:\n");
    for (const GameProfile& p : Config::Builtins()) {
        fprintf(stdout, "  %-10s UE%d.%d\n", p.name.c_str(), p.version.major, p.version.minor);
    }
}

static void PrintModules() {
    fprintf(stdout, "DumperPro engine modules:\n\n");
    fprintf(stdout, "%s", ModuleRegistry::BuildTable().c_str());
}

static bool ParseArgs(int argc, char** argv, Options& o, std::string& err) {
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) { err = "missing value for " + a; return false; }
            dst = argv[++i];
            return true;
        };
        if (a == "--help" || a == "-h") { PrintUsage(); exit(0); }
        else if (a == "--list-profiles") { PrintProfiles(); exit(0); }
        else if (a == "--modules") { PrintModules(); exit(0); }
        else if (a == "--list-processes") { o.listProcesses = true; }
        else if (a == "--deep") { o.deepScan = true; }
        else if (a == "--process") { if (!next(o.process)) return false; }
        else if (a == "--pid") {
            std::string v; if (!next(v)) return false;
            o.pid = (u32)std::atoi(v.c_str());
            if (!o.pid) { err = "invalid --pid"; return false; }
        }
        else if (a == "--file") { std::string v; if (!next(v)) return false; o.file = v; }
        else if (a == "--pakey") { if (!next(o.pakKeyHex)) return false; }
        else if (a == "--device") { if (!next(o.device)) return false; }
        else if (a == "--rsp")    { if (!next(o.rsp)) return false; }
        else if (a == "--metadata") { std::string v; if (!next(v)) return false; o.metadata = v; }
        else if (a == "--bindiff") {
            std::string v1, v2;
            if (!next(v1)) return false;
            if (!next(v2)) return false;
            o.bindiffA = v1;
            o.bindiffB = v2;
        }
        else if (a == "--bindiff-json") { std::string v; if (!next(v)) return false; o.bindiffJson = v; }
        else if (a == "--kprobe") { if (!next(o.kprobes.emplace_back())) return false; }
        else if (a == "--kprobe-mode") { if (!next(o.kprobeMode)) return false; }
        else if (a == "--kprobe-ms") {
            std::string v; if (!next(v)) return false;
            o.kprobeMs = std::atol(v.c_str());
        }
        else if (a == "--kprobe-json") { std::string v; if (!next(v)) return false; o.kprobeJson = v; }
        else if (a == "--graph") { o.graph = true; }
        else if (a == "--cfg") { o.cfg = true; }
        else if (a == "--flow") { o.flow = true; }
        else if (a == "--graph-xref") {
            o.xref = true;
            // opsiyonel sorgu: sonraki arg '-' ile baslamiyorsa metin olarak al
            if (i + 1 < argc && argv[i + 1][0] != '-') o.xrefQuery = argv[++i];
        }
        else if (a == "--graph-max") {
            std::string v; if (!next(v)) return false;
            o.graphMax = std::atoi(v.c_str());
            if (o.graphMax < 16 || o.graphMax > 1000000) { err = "--graph-max must be 16..1000000"; return false; }
        }
        else if (a == "--type-audit") { o.typeAudit = true; }
        else if (a == "--hex") { o.hex = true; }
        else if (a == "--asm") {
            // --asm <file> [offset] [len]: offset/len 0x.. hex veya ondalik;
            // sonraki arg '-' ile basliyorsa pozisyonel liste biter (bayan gecer)
            if (i + 1 >= argc || argv[i + 1][0] == '-') {
                err = "--asm needs a file: --asm <file> [offset] [len]"; return false;
            }
            o.asmFile = argv[++i];
            for (int pos = 0; pos < 2 && i + 1 < argc && argv[i + 1][0] != '-'; pos++) {
                std::string v = argv[++i];
                u64 num = 0;
                if (!asmtool::AsmTool::ParseNum(v, num)) {
                    err = std::string("invalid --asm ") + (pos ? "len" : "offset") + ": " + v;
                    return false;
                }
                if (pos == 0) o.asmOffset = num; else o.asmLen = num;
            }
        }
        else if (a == "--asm-json") { std::string v; if (!next(v)) return false; o.asmJson = v; }
        else if (a == "--hex-view") { if (!next(o.hexViews.emplace_back())) return false; }
        else if (a == "--hex-code") { if (!next(o.hexCodes.emplace_back())) return false; }
        else if (a == "--hex-binary") { if (!next(o.hexBinaries.emplace_back())) return false; }
        else if (a == "--hex-type") { if (!next(o.hexTypes.emplace_back())) return false; }
        else if (a == "--hex-search") { if (!next(o.hexSearches.emplace_back())) return false; }
        else if (a == "--hex-patch") { if (!next(o.hexPatches.emplace_back())) return false; }
        else if (a == "--hex-save") { std::string v; if (!next(v)) return false; o.hexSave = v; }
        else if (a == "--hex-live") { o.hexLive = true; }
        else if (a == "--hex-bits") {
            std::string v; if (!next(v)) return false;
            o.hexBits = std::atoi(v.c_str());
            if (o.hexBits != 32 && o.hexBits != 64) { err = "--hex-bits must be 32 or 64"; return false; }
        }
        else if (a == "--hex-rows") {
            std::string v; if (!next(v)) return false;
            o.hexRows = std::atoi(v.c_str());
            if (o.hexRows <= 0 || o.hexRows > 4096) { err = "--hex-rows must be 1..4096"; return false; }
        }
        else if (a == "--serve") {
            o.serve = true;
            // opsiyonel port: sonraki arguman sayi ise al, degilse default birak
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                o.servePort = (u16)std::atoi(argv[++i]);
                if (!o.servePort) { err = "invalid --serve port"; return false; }
            }
        }
        else if (a == "--module") { if (!next(o.moduleName)) return false; }
        else if (a == "--out") { std::string v; if (!next(v)) return false; o.outDir = v; }
        else if (a == "--ini") { std::string v; if (!next(v)) return false; o.iniPath = v; }
        else if (a == "--kernel") { o.kernel = true; }
        else if (a == "--verbose") { o.verbose = true; }
        else if (a == "--no-sdk") { o.noSdk = true; }
        else if (a == "--json") { o.json = true; }
        else if (a == "--probe") {
            std::string v; if (!next(v)) return false;
            o.probeCount = std::atoi(v.c_str());
        } else {
            err = "unknown argument: " + a;
            return false;
        }
    }

    int modes = (o.process.empty() ? 0 : 1) + (o.pid ? 1 : 0) + (o.file.empty() ? 0 : 1) +
                (o.device.empty() ? 0 : 1) + (o.rsp.empty() ? 0 : 1) + (o.serve ? 1 : 0) +
                (o.bindiffA.empty() ? 0 : 1) + (o.asmFile.empty() ? 0 : 1) +
                (o.kprobes.empty() ? 0 : 1);
    if (o.listProcesses) {
        // list modu baska hedeflerle kombine edilemez (exit-once komutu, --modules gibi)
        if (modes > 0) { err = "--list-processes cannot be combined with a target (--process/--pid/--file/--device/--rsp/--serve/--bindiff/--kprobe)"; return false; }
        return true;
    }
    if (o.deepScan) { err = "--deep requires --list-processes"; return false; }
    if (modes == 0) { err = "no target: use --process, --pid, --file, --device, --rsp, --serve, --bindiff, --asm or --kprobe"; return false; }
    if (modes > 1) { err = "only one of --process / --pid / --file / --device / --rsp / --serve / --bindiff / --asm / --kprobe can be used"; return false; }
    if (!o.bindiffA.empty() && o.bindiffB.empty()) { err = "--bindiff needs two files: --bindiff <fileA> <fileB>"; return false; }
    if (!o.bindiffJson.empty() && o.bindiffA.empty()) { err = "--bindiff-json requires --bindiff"; return false; }
    if (!o.asmJson.empty() && o.asmFile.empty()) { err = "--asm-json requires --asm"; return false; }
    // ---- kprobe telemetri dogrulamalari (B-3, 0.7.7) ----
    if (!o.kprobeJson.empty() && o.kprobes.empty()) { err = "--kprobe-json requires --kprobe"; return false; }
    if (!o.kprobes.empty() && (o.kprobeMs <= 0 || o.kprobeMs > 60000)) {
        err = "--kprobe-ms must be 1..60000"; return false;
    }
    if (!o.kprobes.empty() &&
        o.kprobeMode != "auto" && o.kprobeMode != "bpf" && o.kprobeMode != "tracefs") {
        err = "--kprobe-mode must be auto, bpf or tracefs"; return false;
    }
    if (!o.asmFile.empty() && (o.hex || o.graph || o.cfg || o.flow || o.xref ||
                               o.serve || !o.metadata.empty() || o.listProcesses)) {
        err = "--asm is a standalone file mode; combine only with --asm-json/--verbose"; return false;
    }
    // hex modu bir hedef gerektirir; serve ile kullanilamaz
    if (o.hex && !o.device.empty()) { err = "--hex cannot be combined with --device (no module model at device level)"; return false; }
    const bool anyHexAction = !o.hexViews.empty() || !o.hexCodes.empty() || !o.hexBinaries.empty() ||
                              !o.hexTypes.empty() ||
                              !o.hexSearches.empty() || !o.hexPatches.empty() || o.hexLive || !o.hexSave.empty();
    if (o.hex && o.serve) { err = "--hex cannot be combined with --serve"; return false; }
    if (o.hex && !anyHexAction) { err = "--hex needs an action: --hex-view/--hex-code/--hex-binary/--hex-type/--hex-search/--hex-patch"; return false; }
    if (o.hexLive && modes != 1) { err = "--hex-live requires --process or --pid"; return false; }
    if (!o.hex && anyHexAction) { err = "hex actions require --hex"; return false; }
    // ---- graph/flow/xref/cfg dogrulamalari (0.6.6/0.6.7; cfg 0.7.0) ----
    if (o.graph || o.cfg || o.flow || o.xref) {
        if (o.file.empty()) { err = "--graph/--cfg/--flow/--graph-xref requires --file <x64 PE veya ELF64>"; return false; }
        // graph+cfg birlikte kullanilabilir; flow/xref birbirinden ve grafikten ayrilir
        const int gmodes = ((o.graph || o.cfg) ? 1 : 0) + (o.flow ? 1 : 0) + (o.xref ? 1 : 0);
        if (gmodes > 1) { err = "use --graph/--cfg or --flow or --graph-xref, not more than one group"; return false; }
        if (o.hex) { err = "--graph/--cfg/--flow/--graph-xref cannot be combined with --hex"; return false; }
        if (!o.metadata.empty() && (o.flow || o.xref)) { err = "--flow/--graph-xref cannot be combined with --metadata"; return false; }
        if (!o.device.empty() || !o.rsp.empty() || !o.process.empty() || o.pid) {
            err = "--graph/--cfg/--flow works on offline files only (--file)"; return false;
        }
        if (modes > 1) { err = "--graph/--cfg/--flow requires exactly one target: --file"; return false; }
    } else if (modes > 0 && (o.graphMax != 1500)) {
        err = "--graph-max requires --graph or --flow"; return false;
    }
    // ---- SDK tip denetimi dogrulamalari (B-9, 0.7.7) ----
    // audit bir mod degildir: UE dump hattini (process/pid/file/device)
    // guclendirir; graph/flow alt-bayraklari gibi sadece kendi ailesiyle kullanilir.
    if (o.typeAudit) {
        if (o.hex || o.graph || o.cfg || o.flow || o.xref || o.serve ||
            !o.bindiffA.empty() || !o.asmFile.empty() || !o.kprobes.empty() ||
            !o.metadata.empty() || !o.rsp.empty()) {
            err = "--type-audit augments the UE dump pipeline only; it cannot be combined "
                  "with --hex/--graph/--cfg/--flow/--graph-xref/--serve/--bindiff/--asm/"
                  "--kprobe/--metadata/--rsp";
            return false;
        }
        if (o.process.empty() && !o.pid && o.file.empty() && o.device.empty()) {
            err = "--type-audit requires a dump target: --process/--pid/--file/--device";
            return false;
        }
    }
    return true;
}

static void FailWithHint(const std::string& msg, const std::string& hint) {
    Log::Err("%s", msg.c_str());
    if (!hint.empty()) {
        Log::Raw("  Hint: " + hint);
    }
}

// --device (LeechCore) best-effort scan window (docs/LEECH.md). LeechCore is a
// device-level API: no process/module model, so when Modules() is empty the UE
// pipeline runs over this raw physical-address window. The base starts at the
// reader's near-null guard (kMinValidVa = 0x10000), not at literal PA 0.
static constexpr u64 kDeviceScanBase = 0x10000;
// Window upper bound. When the device reports a max physical address (paMax,
// LC_OPT_CORE_ADDR_MAX) the window is clamped to that so file-backed dumps
// (raw module dumps easily exceed 64 MiB on UE5 shipping builds) are scanned
// in full; hardware devices are capped so a giant RAM dump cannot stall the
// CLI for minutes. Without a reported max the legacy 64 MiB window applies.
static constexpr u64 kDeviceScanFallback = 64ull * 1024 * 1024;  // legacy: 64 MiB
static constexpr u64 kDeviceScanCap      = 512ull * 1024 * 1024; // hard cap: 512 MiB

static std::string TimeStampDir() {
    std::time_t t = std::time(nullptr);
    std::tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char buf[64];
    snprintf(buf, sizeof(buf), "%04d%02d%02d_%02d%02d%02d",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

// result.json manifest icinde calisma modunu/hedefi turet (0.5.0 web koprusu)
static void FillRunMode(const Options& opt, ResultManifest& rm) {
    if (!opt.device.empty()) {
        rm.mode = "device";
        rm.target = opt.device;
    } else if (!opt.process.empty() || opt.pid) {
        rm.mode = opt.kernel ? "kernel" : "process";
        rm.target = opt.process.empty() ? ("pid:" + std::to_string(opt.pid)) : opt.process;
    } else {
        rm.mode = "file";
        rm.target = opt.file.string();
    }
}

// ---- B-9 (0.7.7): type-audit girdisi toplama (glue) ----
// Denetim cekirdegi dump/TypeAudit.cpp'te SAF'tir (harness yalnizca orayi
// linkler); burada UEContext/ObjectArray uzerinden AuditStruct tablolari
// doldurulur. SDKGenerator ile ayni gezinti kurallari: UClass + UScriptStruct,
// alan basina name/type/offset/elementSize/arrayDim/bool mask/auxName.
static size_t CollectTypeAuditInputs(UEContext& ctx, std::vector<dump::AuditStruct>& out) {
    out.clear();
    if (!ctx.objects || !ctx.objects->IsReady()) return 0;

    constexpr size_t kMaxAuditStructs = 20000;   // sert kepen (SDK kMaxProps ruhu)
    constexpr size_t kMaxAuditFields  = 512;     // struct basina alan kepeni

    const i32 n = ctx.objects->Num();
    for (i32 i = 0; i < n && out.size() < kMaxAuditStructs; i++) {
        const u64 addr = ctx.objects->ObjectAt(i);
        if (!addr) continue;
        UEObject o(&ctx, addr, i);
        const bool isClass  = o.IsClassObj();    // class name == "Class"
        const bool isStruct = o.IsStructObj();   // class name == "ScriptStruct"
        if (!isClass && !isStruct) continue;

        dump::AuditStruct s;
        s.name = o.GetName();
        if (s.name.empty()) continue;
        s.propertiesSize = o.GetPropertiesSize();
        const u64 superAddr = o.GetSuper();
        if (superAddr) {
            UEObject sup(&ctx, superAddr, -1);
            s.inheritedSize = sup.GetPropertiesSize();  // 0 = okunamadi/bilinmiyor
        }
        std::vector<UEObject::Prop> props = o.GetProperties();
        if (props.size() > kMaxAuditFields) props.resize(kMaxAuditFields);
        s.fields.reserve(props.size());
        for (const UEObject::Prop& p : props) {
            dump::AuditField f;
            f.name = p.name;
            f.type = p.type;
            f.offset = p.offset;
            f.elementSize = p.elementSize;
            f.arrayDim = p.arrayDim;
            f.byteMask = p.byteMask;
            f.fieldMask = p.fieldMask;
            f.auxName = p.auxName;
            s.fields.push_back(std::move(f));
        }
        out.push_back(std::move(s));
    }
    return out.size();
}

// dosyanin ilk 4 baytindan PE olup olmadigini anlamak icin hafif koklama
static bool SniffIsPe(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in.good()) return false;
    char b[4] = {};
    in.read(b, 4);
    return in.gcount() >= 2 && b[0] == 'M' && b[1] == 'Z';
}

// PE olmayan dosyalar icin statik analiz hatti (apk/zip/elf/dex/il2cpp/oat/vdex/pak/utoc)
static int RunStaticFileMode(const Options& opt, const std::string& gameName, const Config& cfg) {
    // pak/utoc AES anahtari: CLI --pakey > games.ini [game] pakey
    std::vector<u8> aesKeyBuf;
    const u8* aesKey = nullptr;
    std::string keyHex = !opt.pakKeyHex.empty() ? opt.pakKeyHex : cfg.Get(gameName, "pakey");
    if (!keyHex.empty()) {
        u8 k[16];
        if (PakLister::ParseAesKeyHex(keyHex, k)) {
            aesKeyBuf.assign(k, k + 16);
            aesKey = aesKeyBuf.data();
            Log::Info("Paket index AES anahtari yuklendi (%s kaynagi)",
                      opt.pakKeyHex.empty() ? "games.ini" : "--pakey");
        } else {
            Log::Warn("pakey gecersiz (32 hex / 0x... bekleniyor); sifreli index cozulmayacak");
        }
    }
    StaticReport rep;
    if (!StaticAnalyzer::AnalyzeFile(opt.file, rep, aesKey)) {
        FailWithHint("cannot read file: " + opt.file.string(),
                     "make sure the file exists and is under 2 GiB");
        return 2;
    }
    Log::Info("Static analysis kind: %s", rep.kind.c_str());

    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(gameName) + "_" + TimeStampDir())
        : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);

    const fs::path reportFile = outDir / "analysis_report.txt";
    {
        std::ofstream out(reportFile, std::ios::binary | std::ios::trunc);
        out << rep.text;
    }
    if (!rep.gamesIni.empty()) {
        std::ofstream ini(outDir / "games.ini.oneri.txt", std::ios::binary | std::ios::trunc);
        ini << rep.gamesIni;
    }
    if (opt.json) {
        std::ofstream jr(outDir / "analysis_report.json", std::ios::binary | std::ios::trunc);
        jr << StaticAnalyzer::BuildJsonReport(rep, opt.file.filename().string(),
                                              (size_t)fs::file_size(opt.file, ec));
        Log::Ok("analysis_report.json written");
    }

    // UE paketleri (.pak/.utoc): ayri icerik listesi ciktilari (RESEARCH 5)
    const std::string stem = opt.file.stem().string();
    if (rep.pak && rep.pak->listedOk && rep.pak->footer.valid) {
        const fs::path pkgTxt = outDir / (stem + "_packages.txt");
        {
            std::ofstream pf(pkgTxt, std::ios::binary | std::ios::trunc);
            pf << PakLister::BuildPackagesTxt(*rep.pak);
        }
        Log::Ok("%s written (%u kayit)", pkgTxt.filename().string().c_str(),
                (unsigned)rep.pak->entryCount);
        if (opt.json) {
            std::ofstream pj(outDir / (stem + "_packages.json"), std::ios::binary | std::ios::trunc);
            pj << PakLister::BuildPakJson(*rep.pak, opt.file.filename().string());
            Log::Ok("%s written", (stem + "_packages.json").c_str());
        }
    }
    if (rep.utoc && rep.utoc->listedOk && rep.utoc->header.valid) {
        const fs::path pkgTxt = outDir / (stem + "_packages.txt");
        {
            std::ofstream pf(pkgTxt, std::ios::binary | std::ios::trunc);
            pf << PakLister::BuildPackagesTxt(*rep.utoc);
        }
        Log::Ok("%s written (%u kayit)", pkgTxt.filename().string().c_str(),
                (unsigned)rep.utoc->fileCount);
        if (opt.json) {
            std::ofstream pj(outDir / (stem + "_packages.json"), std::ios::binary | std::ios::trunc);
            pj << PakLister::BuildUtocJson(*rep.utoc, opt.file.filename().string());
            Log::Ok("%s written", (stem + "_packages.json").c_str());
        }
    }

    // IL2CPP metadata: tam ciktilar (dump.cs benzeri iskelet + JSON + literals)
    if (rep.il2cppMeta && rep.il2cppMeta->valid) {
        Il2CppMetadataParser::WriteOutputs(*rep.il2cppMeta, outDir,
                                           opt.file.filename().string());
    }

    // IL2CPP binary es cifti (APK icinden otomatik eslestirildi)
    if (rep.il2cppBinary && rep.il2cppMeta) {
        Il2CppBinaryMatch::WriteOutputs(*rep.il2cppMeta, *rep.il2cppBinary, outDir,
                                        rep.il2cppSoName.empty() ? "binary" : rep.il2cppSoName,
                                        "global-metadata.dat",
                                        rep.il2cppBinaryData ? rep.il2cppBinaryData->data() : nullptr,
                                        rep.il2cppBinaryData ? rep.il2cppBinaryData->size() : 0);
        // DummyDll: image basina derlenebilir C# kaynak stub'lar
        Il2CppDummyDll::WriteOutputs(*rep.il2cppMeta, *rep.il2cppBinary, outDir,
                                     rep.il2cppBinaryData ? rep.il2cppBinaryData->data() : nullptr,
                                     rep.il2cppBinaryData ? rep.il2cppBinaryData->size() : 0);
    }

    // raporu konsola da yansit
    Log::Raw("");
    Log::Raw(rep.text);
    Log::Ok("analysis_report.txt written -> %s", reportFile.string().c_str());
    return 0;
}

// ---------------------------------------------------------------------------
// IL2CPP cift modu: --file <GameAssembly.dll | libil2cpp.so> --metadata <global-metadata.dat>
// Il2CppDumper'in tam hatti: metadata parse + binary eslestirme (CodeRegistration
// / MetadataRegistration taramasi) -> metod adresleri + gercek tip isimleri.
// ---------------------------------------------------------------------------
static int RunIl2CppPairMode(const Options& opt, const std::string& gameName) {
    // metadata yukle
    std::error_code ec;
    if (!fs::exists(opt.metadata, ec) || ec) {
        FailWithHint("metadata dosyasi bulunamadi: " + opt.metadata.string(),
                     "Unity IL2CPP projesinde assets/bin/Data/Managed/Metadata/ altindadir");
        return 2;
    }
    std::ifstream mf(opt.metadata, std::ios::binary);
    if (!mf.good()) { FailWithHint("metadata okunamadi", ""); return 2; }
    std::vector<u8> mdata((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());

    // binary yukle
    if (!fs::exists(opt.file, ec) || ec) {
        FailWithHint("binary dosyasi bulunamadi: " + opt.file.string(), "");
        return 2;
    }
    std::ifstream bf(opt.file, std::ios::binary);
    if (!bf.good()) { FailWithHint("binary okunamadi", ""); return 2; }
    std::vector<u8> bdata((std::istreambuf_iterator<char>(bf)), std::istreambuf_iterator<char>());

    Log::Info("IL2CPP pair mode: %s + %s", opt.file.string().c_str(), opt.metadata.string().c_str());

    Il2Metadata meta;
    if (!Il2CppMetadataParser::Parse(mdata.data(), mdata.size(), meta) || !meta.valid) {
        FailWithHint("metadata parse edilemedi: " + meta.lastError,
                     "desteklenen surumler: metadata v16..31");
        return 4;
    }
    Log::Ok("Metadata OK: surum %s (%s)", meta.versionStr.c_str(), meta.unityHint.c_str());
    Log::Info("Images=%llu Types=%llu Fields=%llu Methods=%llu",
              (unsigned long long)meta.images.size(), (unsigned long long)meta.types.size(),
              (unsigned long long)meta.fields.size(), (unsigned long long)meta.methods.size());

    Il2BinaryResult binres;
    const bool matched = Il2CppBinaryMatch::Match(bdata.data(), bdata.size(), meta, binres);
    if (!matched) {
        FailWithHint("binary eslestirme basarisiz: " + binres.lastError,
                     "metadata ile binary ayni build'den olmali (surumler birebir eslesmelidir)");
        // yine de metadata-yalniz ciktilari yaz
    } else {
        Log::Ok("Binary eslestirme BASARILI: %u / %llu metod adresi cozuldu (govdesiz %u)",
                binres.resolvedCount, (unsigned long long)meta.methods.size(), binres.nullCount);
        if (binres.metadataRegistrationFound)
            Log::Ok("Il2CppType tablosu cozuldu (types=%u) - dump.cs gercek tipler iceriyor",
                    binres.typesCount);
        for (const Il2ModuleMatch& m : binres.modules) {
            Log::Debug("  module: %-32s count=%u exec=%.0f%%", m.imageName.c_str(),
                       m.methodPointerCount, m.execRatio * 100.0);
        }
    }

    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(gameName) + "_il2cpp_" + TimeStampDir())
        : opt.outDir;
    fs::create_directories(outDir, ec);

    // metadata-yalniz ciktilar (rapor/json/literals) + binary ciktilar + DummyDll
    Il2CppMetadataParser::WriteOutputs(meta, outDir, opt.metadata.filename().string());
    Il2CppBinaryMatch::WriteOutputs(meta, binres, outDir,
                                    opt.file.filename().string(),
                                    opt.metadata.filename().string(),
                                    bdata.data(), bdata.size());
    Il2CppDummyDll::WriteOutputs(meta, binres, outDir, bdata.data(), bdata.size());

    Log::Raw("");
    Log::Raw(Il2CppBinaryMatch::BuildBinaryReport(meta, binres,
             opt.file.filename().string(), opt.metadata.filename().string()));
    Log::Ok("Cikti klasoru: %s", outDir.string().c_str());
    return matched ? 0 : 3;
}

// ---------------------------------------------------------------------------
// Canli IL2CPP hatti (0.5.2): --process/--pid + --metadata global-metadata.dat
// Il2CppDumper'in "canli yarisi": IL2CPP modulu (GameAssembly.dll) hedef
// prosesin bellekte mapped imaji olarak okunur, RAW PE dosya duzenine geri
// acilir (ModuleImage::UnmapToRawFile) ve metadata+binary eslestirme hattinin
// TAMAMI (Il2CppBinaryMatch + DummyDll) yeniden kullanilir. Paketli/sifreli
// GameAssembly.dll diskten okunamayan oyunlarda tek yol budur.
// ---------------------------------------------------------------------------
static int RunIl2CppLiveMode(const Options& opt) {
    Log::Banner("DumperPro - Canli IL2CPP (process + metadata)");

    // 1) metadata (diskten)
    std::error_code ec;
    if (!fs::exists(opt.metadata, ec) || ec) {
        FailWithHint("metadata dosyasi bulunamadi: " + opt.metadata.string(),
                     "Unity IL2CPP projesinde assets/bin/Data/Managed/Metadata/ altindadir");
        return 2;
    }
    std::ifstream mf(opt.metadata, std::ios::binary);
    if (!mf.good()) { FailWithHint("metadata okunamadi", ""); return 2; }
    std::vector<u8> mdata((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());
    Il2Metadata meta;
    if (!Il2CppMetadataParser::Parse(mdata.data(), mdata.size(), meta) || !meta.valid) {
        FailWithHint("metadata parse edilemedi: " + meta.lastError,
                     "desteklenen surumler: metadata v16..31");
        return 4;
    }
    Log::Ok("Metadata OK: surum %s (%s)", meta.versionStr.c_str(), meta.unityHint.c_str());

    // 2) canli hedef
    std::unique_ptr<IMemoryReader> reader = CreateProcessReader(opt.process, opt.pid, opt.kernel);
    if (!reader || !reader->IsOK()) {
        FailWithHint("cannot open target: " + (reader ? reader->LastError() : "?"),
                     "run as Administrator or check the process name");
        return 2;
    }
    Log::Info("Process mode: %s%s", reader->TargetName().c_str(),
              opt.kernel ? " [kernel-assisted]" : "");

    // 3) IL2CPP modulunu sec: --module verilirse o; yoksa bilinen adlar
    std::vector<ModuleInfo> mods = reader->Modules();
    if (mods.empty()) {
        FailWithHint("no modules in target", "target may be protected; try --kernel");
        return 3;
    }
    ModuleInfo target;
    bool found = false;
    if (!opt.moduleName.empty()) {
        for (const ModuleInfo& m : mods) {
            if (str::Contains(str::Lower(m.name), str::Lower(opt.moduleName))) { target = m; found = true; break; }
        }
        if (!found) { FailWithHint("module not found: " + opt.moduleName, "list modules with --verbose"); return 3; }
    } else {
        static const char* kIl2Names[] = { "gameassembly", "libil2cpp", "il2cpp" };
        for (const char* k : kIl2Names) {
            for (const ModuleInfo& m : mods) {
                if (str::Contains(str::Lower(m.name), k)) { target = m; found = true; break; }
            }
            if (found) break;
        }
        if (!found) {
            FailWithHint("IL2CPP module not found (GameAssembly.dll / libil2cpp.so)",
                         "add --module <name>, or list modules with --verbose");
            return 3;
        }
    }

    // 4) mapped imaji oku + RAW PE duzenine geri ac
    ModuleImage mod;
    if (!mod.LoadFromReader(*reader, target)) {
        FailWithHint("cannot read module image: " + target.name, "try --kernel");
        return 3;
    }
    std::vector<u8> raw;
    if (!mod.UnmapToRawFile(raw)) {
        FailWithHint("mapped image cannot be converted to raw PE layout (bad section table)",
                     "the module may be packed; file mode with an on-disk copy is more reliable");
        return 4;
    }
    Log::Info("Mapped image -> raw PE: %s base=%s size=%s", target.name.c_str(),
              Hex(target.base).c_str(), str::HumanSize(raw.size()).c_str());

    // 5) eslestirme (Il2CppDumper'in ikinci yarisi, tam ayni hattin yeniden kullanimi)
    Il2BinaryResult binres;
    const bool matched = Il2CppBinaryMatch::Match(raw.data(), raw.size(), meta, binres);
    if (!matched) {
        FailWithHint("binary eslestirme basarisiz: " + binres.lastError,
                     "metadata ile prosesin kullandigi build ayni olmali (surumler birebir eslesmelidir)");
    } else {
        Log::Ok("Binary eslestirme BASARILI (canli): %u / %llu metod adresi cozuldu (govdesiz %u)",
                binres.resolvedCount, (unsigned long long)meta.methods.size(), binres.nullCount);
        if (binres.metadataRegistrationFound)
            Log::Ok("Il2CppType tablosu cozuldu (types=%u) - dump.cs gercek tipler iceriyor",
                    binres.typesCount);
    }

    // 6) ciktilar
    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(reader->TargetName()) + "_il2cpp_live_" + TimeStampDir())
        : opt.outDir;
    fs::create_directories(outDir, ec);

    Il2CppMetadataParser::WriteOutputs(meta, outDir, opt.metadata.filename().string());
    Il2CppBinaryMatch::WriteOutputs(meta, binres, outDir, target.name,
                                    opt.metadata.filename().string(), raw.data(), raw.size());
    Il2CppDummyDll::WriteOutputs(meta, binres, outDir, raw.data(), raw.size());

    // ham PE imaji (offline yeniden kosum icin; --json ile)
    if (opt.json) {
        const fs::path rawFile = outDir / (str::SanitizeIdent(target.name) + "_live_raw.bin");
        std::ofstream rf(rawFile, std::ios::binary | std::ios::trunc);
        if (rf.good()) {
            rf.write((const char*)raw.data(), (std::streamsize)raw.size());
            Log::Ok("ham PE imaji yazildi: %s", rawFile.string().c_str());
        }
    }

    // 7) result.json (web platform import manifesti; status=il2cpp)
    {
        ResultManifest rm;
        rm.mode = opt.kernel ? "kernel" : "process";
        rm.target = opt.process.empty() ? ("pid:" + std::to_string(opt.pid)) : opt.process;
        rm.game = reader->TargetName();
        rm.moduleName = target.name;
        rm.moduleBase = target.base;
        rm.moduleSize = target.size;
        rm.status = "il2cpp";
        rm.artifacts = {"dump.cs", "script.json", "il2cpp_report.txt", "DummyDll"};
        if (opt.json) rm.artifacts.push_back("gameassembly_live_raw.bin");
        if (WriteResultManifest(outDir / "result.json", rm))
            Log::Ok("result.json yazildi (web platform import manifesti, status=il2cpp)");
    }

    Log::Raw("");
    Log::Raw(Il2CppBinaryMatch::BuildBinaryReport(meta, binres, target.name,
                                                  opt.metadata.filename().string()));
    Log::Ok("Cikti klasoru: %s", outDir.string().c_str());
    return matched ? 0 : 3;
}

// ---------------------------------------------------------------------------
// --list-processes (0.5.2): canli proses listesi + motor ipuclari.
// Hizli katman modul/imaj adlarindan ipucu uretir; --deep UE surum dizesini
// hedefin bellek imajindan dogrular. --json ile DumperPro_Out/processes.json.
// ---------------------------------------------------------------------------
static void PrintJsonEsc(std::ostream& os, const std::string& s) {
    os << '"';
    for (char c : s) {
        switch (c) {
            case '"':  os << "\\\""; break;
            case '\\': os << "\\\\"; break;
            case '\n': os << "\\n";  break;
            case '\r': os << "\\r";  break;
            case '\t': os << "\\t";  break;
            default:
                if ((u8)c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04X", (unsigned)(u8)c);
                    os << b;
                } else {
                    os << c;
                }
        }
    }
    os << '"';
}

static int RunListProcesses(const Options& opt) {
    Log::Banner(std::string("DumperPro - Canli Proses Listesi") + (opt.deepScan ? " (deep)" : ""));

    const auto procs = ListLiveProcesses(opt.deepScan);
    if (procs.empty()) {
        FailWithHint("proses listesi alinamadi (Toolhelp snapshot basarisiz)",
                     "run as Administrator");
        return 2;
    }

    // ipucu verilenler once, sonra pid sirasi (okunabilir tablo)
    std::vector<ProcessListEntry> sorted = procs;
    std::stable_sort(sorted.begin(), sorted.end(), [](const ProcessListEntry& a, const ProcessListEntry& b) {
        return (!a.hint.empty()) > (!b.hint.empty());
    });

    fprintf(stdout, "\n  %-8s %-34s %-5s %-13s %s\n", "PID", "AD", "MODUL", "MOTOR", "DETAY");
    fprintf(stdout, "  %s\n", std::string(86, '-').c_str());
    size_t hinted = 0;
    for (const ProcessListEntry& e : sorted) {
        if (!e.hint.empty()) hinted++;
        fprintf(stdout, "  %-8u %-34.34s %-5zu %-13.13s %s%s%s\n",
                e.pid, e.name.c_str(), e.moduleCount,
                e.hint.empty() ? "-" : e.hint.c_str(),
                e.hintDetail.c_str(),
                e.attachable ? "" : " [korumali]",
                e.deep && e.hint.empty() ? " (bellek taramasi ipucu bulamadi)" : "");
    }
    fprintf(stdout, "\n  %zu proses (%zu motor ipucli); attach icin: DumperPro.exe --pid <pid> | --process <ad>\n",
            sorted.size(), hinted);
    if (!opt.deepScan)
        fprintf(stdout, "  UE surumunu bellekten dogrulamak icin: DumperPro.exe --list-processes --deep\n");

    // JSON cikti (--json): DumperPro_Out/processes.json
    if (opt.json) {
        std::error_code ec;
        fs::path outDir = opt.outDir.empty() ? fs::path("DumperPro_Out") : opt.outDir;
        fs::create_directories(outDir, ec);
        const fs::path jsonFile = outDir / "processes.json";
        std::ofstream jf(jsonFile, std::ios::binary | std::ios::trunc);
        if (jf.good()) {
            jf << "{\"format\":\"dumperpro-processes\",\"version\":1,\"tool\":\"DumperPro "
               << kDumperProVersion << "\",\"deep\":" << (opt.deepScan ? "true" : "false")
               << ",\"count\":" << sorted.size() << ",\"processes\":[\n";
            for (size_t i = 0; i < sorted.size(); i++) {
                const ProcessListEntry& e = sorted[i];
                jf << "  {\"pid\":" << e.pid << ",\"name\":";
                PrintJsonEsc(jf, e.name);
                jf << ",\"modules\":" << e.moduleCount << ",\"hint\":";
                PrintJsonEsc(jf, e.hint);
                jf << ",\"detail\":";
                PrintJsonEsc(jf, e.hintDetail);
                jf << ",\"attachable\":" << (e.attachable ? "true" : "false")
                   << ",\"deep\":" << (e.deep ? "true" : "false") << "}";
                if (i + 1 < sorted.size()) jf << ",";
                jf << "\n";
            }
            jf << "]}\n";
            Log::Ok("processes.json yazildi -> %s", jsonFile.string().c_str());
        } else {
            Log::Warn("processes.json yazilamadi: %s", jsonFile.string().c_str());
        }
    }
    return 0;
}

static void WriteSignatureFiles(const std::string& game, const SigFinder& sf, const UEVersion& ver, const fs::path& outDir) {
    auto primary = [&](const SigHit& h) -> std::string {
        if (!h.va) return "";
        if (!h.pattern.empty() && h.pattern.find("??") == std::string::npos) return h.pattern;
        return h.extended; // heuristic hits: extended bytes pattern is reusable
    };

    std::ofstream out(outDir / "signatures.txt", std::ios::binary | std::ios::trunc);
    if (out.good()) {
        out << "; DumperPro signatures for " << game << "\n";
        out << "; primary + extended (16-byte context) signatures, reusable in games.ini\n\n";
        if (sf.GNamesHit.va && !primary(sf.GNamesHit).empty()) {
            out << "; via: " << sf.GNamesHit.via << "  va: 0x" << std::hex << sf.GNamesHit.va << "\n" << std::dec;
            out << "GNames = " << primary(sf.GNamesHit) << "\n";
            out << "GNamesExtended = " << sf.GNamesHit.extended << "\n\n";
        }
        if (sf.GObjectsHit.va && !primary(sf.GObjectsHit).empty()) {
            out << "; via: " << sf.GObjectsHit.via << "  va: 0x" << std::hex << sf.GObjectsHit.va << "\n" << std::dec;
            out << "GObjects = " << primary(sf.GObjectsHit) << "\n";
            out << "GObjectsExtended = " << sf.GObjectsHit.extended << "\n\n";
        }
        if (sf.GWorldHit.va && !primary(sf.GWorldHit).empty()) {
            out << "GWorld = " << primary(sf.GWorldHit) << " ; va: 0x" << std::hex << sf.GWorldHit.va << "\n" << std::dec;
        }
        if (sf.GEngineHit.va && !primary(sf.GEngineHit).empty()) {
            out << "GEngine = " << primary(sf.GEngineHit) << " ; va: 0x" << std::hex << sf.GEngineHit.va << "\n" << std::dec;
        }
        if (sf.GInstanceHit.va && !primary(sf.GInstanceHit).empty()) {
            out << "GInstance = " << primary(sf.GInstanceHit) << " ; va: 0x" << std::hex << sf.GInstanceHit.va << "\n" << std::dec;
        }
    }

    std::ofstream out2(outDir / (game + "_sigs.txt"), std::ios::binary | std::ios::trunc);
    if (out2.good()) {
        out2 << "[" << game << "]\n";
        if (ver.IsValid()) out2 << "version = " << ver.major << "." << ver.minor << "\n";
        if (sf.GNamesHit.va) out2 << "gnames_pattern = " << primary(sf.GNamesHit) << "\n";
        if (sf.GObjectsHit.va) out2 << "gobjects_pattern = " << primary(sf.GObjectsHit) << "\n";
        out2 << "; drop these lines into games.ini to skip scanning next time\n";
    }

    Log::Ok("signatures.txt + %s_sigs.txt written", game.c_str());
}

static void WriteVTableFuncsTxt(const fs::path& outDir, const std::vector<VTResult>& results) {
    std::ofstream out(outDir / "vtable_funcs.txt", std::ios::binary | std::ios::trunc);
    if (!out.good()) return;
    out << "; DumperPro vtable-resolved functions\n";
    for (const VTResult& r : results) {
        out << r.note << ": ";
        if (!r.found) {
            out << "NOT_FOUND\n";
            continue;
        }
        out << "FOUND_IN_VTABLE [" << r.via << "]"
            << " slot=0x" << std::hex << r.slot
            << " RVA=0x" << r.rva
            << " VA=0x" << r.funcVA
            << " SlotRVA=0x" << r.slotRVA
            << std::dec
            << " thunkDepth=" << r.thunkDepth
            << " votes=" << r.votes << "\n";
    }
    Log::Ok("vtable_funcs.txt written");
}

// ---------------------------------------------------------------------------
// --bindiff modu: binfold modulu - iki binary arasinda fonksiyon seviyesinde
// diff + benzerlik (WARP GUID'leri + call-graph constraint eslestirme).
// Detay: docs/modules.md ve src/binfold/BinFold.h
// ---------------------------------------------------------------------------
static int RunBindiffMode(const Options& opt) {
    Log::Banner("DumperPro - BinFold Binary Diff");

    std::vector<u8> a, b;
    std::string err;
    if (!binfold::BinFold::LoadFile(opt.bindiffA, a, err)) {
        FailWithHint(err, "check the file path and size (cap 1 GiB)");
        return 2;
    }
    if (!binfold::BinFold::LoadFile(opt.bindiffB, b, err)) {
        FailWithHint(err, "check the file path and size (cap 1 GiB)");
        return 2;
    }
    Log::Info("File A (reference): %s (%s)", opt.bindiffA.string().c_str(), str::HumanSize(a.size()).c_str());
    Log::Info("File B (target)   : %s (%s)", opt.bindiffB.string().c_str(), str::HumanSize(b.size()).c_str());

    binfold::BfDiffResult res;
    if (!binfold::BinFold::Diff(a.data(), a.size(), b.data(), b.size(), res, err)) {
        FailWithHint("binfold diff failed: " + err, "");
        return 4;
    }

    Log::Raw(binfold::BinFold::BuildReport(res, opt.bindiffA.filename().string(),
                                           opt.bindiffB.filename().string()));

    if (!opt.bindiffJson.empty()) {
        std::ofstream out(opt.bindiffJson, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            FailWithHint("cannot write JSON: " + opt.bindiffJson.string(), "");
            return 2;
        }
        out << binfold::BinFold::BuildJson(res, opt.bindiffA.filename().string(),
                                           opt.bindiffB.filename().string());
        Log::Ok("JSON written: %s", opt.bindiffJson.string().c_str());
    }
    return 0;
}

// ---------------------------------------------------------------------------
// --kprobe modu: telemetry modulu (B-3, 0.7.7) - salt-okunur kprobe cagri
// sayaci. Backend zinciri auto: raw bpf() sayaç programi (CAP_BPF) ->
// tracefs kprobe_events + trace_pipe okuyucu -> aciklayan hata. Detay:
// docs/TELEMETRY.md ve src/telemetry/Telemetry.h
// ---------------------------------------------------------------------------
static int RunTelemetryMode(const Options& opt) {
    Log::Banner("DumperPro - Kprobe Telemetri");

    telemetry::TelemetryOptions topt;
    for (const std::string& spec : opt.kprobes) {
        telemetry::KprobeSpec sp;
        sp.symbol = spec;                  // "symbol" veya "symbol+0xNN"
        topt.probes.push_back(sp);
    }
    topt.durationMs = opt.kprobeMs;
    topt.mode = opt.kprobeMode == "bpf"     ? telemetry::TelemetryMode::Bpf
              : opt.kprobeMode == "tracefs" ? telemetry::TelemetryMode::Tracefs
                                            : telemetry::TelemetryMode::Auto;

    telemetry::TelemetryResult res;
    if (!telemetry::Run(topt, res)) {
        for (const std::string& w : res.warnings)
            Log::Warn("%s", w.c_str());
        FailWithHint("kprobe telemetry failed: " + res.error,
                     "this mode needs root (or CAP_BPF + writable tracefs) on Linux; "
                     "container sandboxes usually disable bpf() and tracefs; "
                     "verify on a kernel 5.x+ machine you own");
        return 4;
    }

    Log::Raw(telemetry::BuildReport(res, "DumperPro - Kprobe Telemetri"));

    if (!opt.kprobeJson.empty()) {
        std::ofstream out(opt.kprobeJson, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            FailWithHint("cannot write JSON: " + opt.kprobeJson.string(), "");
            return 2;
        }
        out << telemetry::BuildJson(res, "DumperPro - Kprobe Telemetri");
        Log::Ok("JSON written: %s", opt.kprobeJson.string().c_str());
    }
    return 0;
}

// ---------------------------------------------------------------------------
// --asm modu: Zydis tabanli gercek x86/x86-64 ayristirici (D-2 faz 2,
// vendor/zydis - Zydis v4.1.1 + Zycore, MIT). Ham dosya araligini linear
// sweep ile listeler: 0xRVA <hex baytlar> <mnemonik> <operandlar>.
// --asm-json: ayni listenin minimal JSON ciktisi (bindiff-json deseninin aynisi).
// ---------------------------------------------------------------------------
static int RunAsmMode(const Options& opt) {
    Log::Banner("DumperPro - Zydis Disassembler (x86-64)");

    std::vector<u8> data;
    u64 realOffset = opt.asmOffset;
    std::string err;
    if (!asmtool::AsmTool::LoadRange(opt.asmFile, opt.asmOffset, opt.asmLen,
                                     data, realOffset, err)) {
        FailWithHint(err, "check the path/offset (giris capi 1 MiB)");
        return 2;
    }
    Log::Info("Dosya: %s | aralik: %s + %s bayt",
              opt.asmFile.string().c_str(),
              Hex(realOffset).c_str(), Hex((u64)data.size()).c_str());

    const asmtool::AsmListing l = asmtool::AsmTool::Disassemble(
        data.data(), data.size(), realOffset);
    if (!l.ok) {
        FailWithHint("asm decode failed: " + l.lastError, "");
        return 4;
    }

    Log::Raw(asmtool::AsmTool::BuildReport(l, opt.asmFile.filename().string()));
    if (l.truncated) {
        Log::Warn("listing %zu talimatta kesildi (devam icin: --asm %s %s)",
                  asmtool::AsmTool::kMaxInstrs, opt.asmFile.string().c_str(),
                  Hex(realOffset + (u64)l.rangeLen).c_str());
    }

    if (!opt.asmJson.empty()) {
        std::ofstream out(opt.asmJson, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            FailWithHint("cannot write JSON: " + opt.asmJson.string(), "");
            return 2;
        }
        out << asmtool::AsmTool::BuildJson(l, opt.asmFile.filename().string(),
                                           realOffset, opt.asmLen);
        Log::Ok("JSON written: %s", opt.asmJson.string().c_str());
    }
    return 0;
}

// ---------------------------------------------------------------------------
// --graph modu: cagri grafigi (call graph) - PE x86/x64 / ELF64 x86-64 (0.6.6);
// DEX (A-6, 0.7.0): invoke-kind opkodlari + method_ids cozumu.
// Ciktilar: callgraph.txt (Turkce), callgraph.json, callgraph.dot, callgraph.csv
// --cfg (B-4, 0.7.0): temel blok grafigi -> cfg.json + ozet.
// --metadata (A-8, 0.7.0): il2cpp metod adlari graf dugumlerine yazilir.
// ---------------------------------------------------------------------------
static int RunGraphMode(const Options& opt) {
    Log::Banner("DumperPro - Cagri Grafigi");

    std::vector<u8> data;
    std::string err;
    if (!binfold::BinFold::LoadFile(opt.file, data, err)) {
        FailWithHint(err, "check the file path and size (cap 1 GiB)");
        return 2;
    }
    Log::Info("Dosya: %s (%s)", opt.file.string().c_str(), str::HumanSize(data.size()).c_str());

    graph::CgGraph g;
    g.file = opt.file.filename().string();
    const bool isDex = data.size() >= 4 && memcmp(data.data(), "dex\n", 4) == 0;
    if (isDex) {
        if (!graph::CallGraph::BuildDex(data.data(), data.size(), (size_t)opt.graphMax, g)) {
            FailWithHint("DEX cagri grafigi kurulamadi: " + g.err,
                         "beklenen: gecerli DEX (dex\n magic) + class_data + code_item");
            return 4;
        }
    } else if (!graph::CallGraph::Build(data.data(), data.size(), (size_t)opt.graphMax, g)) {
        FailWithHint("cagri grafigi kurulamadi: " + g.err,
                     "desteklenen formatlar: x64 PE (exe/dll/sys), ELF64 x86-64 (so) ve DEX");
        return 4;
    }
    Log::Info("Format: %s | arch: %s", g.format.c_str(), g.arch.c_str());
    Log::Info("Dugumler: %zu | Kenarlar: %zu | API refs: %zu | Dize refs: %zu%s",
              g.nodes.size(), g.edges.size(), g.apis.size(), g.strings.size(),
              g.truncated ? " [kepeni]" : "");

    // ---- A-8 (0.7.0): il2cpp metod adresleri -> dugum adlari (--metadata) ----
    if (!opt.metadata.empty()) {
        Il2Metadata meta;
        Il2BinaryResult binres;
        bool okPair = false;
        std::error_code mec;
        if (fs::exists(opt.metadata, mec) && !mec) {
            std::ifstream mf(opt.metadata, std::ios::binary);
            std::vector<u8> mdata((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());
            if (Il2CppMetadataParser::LooksLikeMetadata(mdata.data(), mdata.size()) &&
                Il2CppMetadataParser::Parse(mdata.data(), mdata.size(), meta) && meta.valid) {
                okPair = Il2CppBinaryMatch::Match(data.data(), data.size(), meta, binres);
            }
        }
        if (okPair && binres.resolvedCount) {
            const auto vaName = Il2CppBinaryMatch::BuildVaNameMap(meta, binres);
            u32 renamed = 0;
            for (graph::CgNode& n : g.nodes) {
                auto it = vaName.find(n.va);
                if (it == vaName.end()) continue;
                // yalnizca otomatik adlar degisir (sub_/loc_/bos); export/dynsym adi korunur
                if (n.name.empty() || n.name.rfind("sub_", 0) == 0 || n.name.rfind("loc_", 0) == 0) {
                    n.name = it->second;
                    renamed++;
                }
            }
            Log::Ok("il2cpp dugum adlari: %u / %llu metod adresi eslesti (%s)",
                    renamed, (unsigned long long)binres.resolvedCount, opt.metadata.filename().string().c_str());
        } else {
            Log::Warn("il2cpp eslestirme basarisiz - dugum adlari degismedi: %s",
                      binres.lastError.empty() ? "metadata okunamadi" : binres.lastError.c_str());
        }
    }

    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(opt.file.stem().string()) + "_graph_" + TimeStampDir())
        : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);

    const std::string txt = graph::CallGraph::BuildTxt(g);
    Log::Raw(txt);
    std::vector<std::pair<const char*, std::string>> files = {
        {"callgraph.txt", txt},
        {"callgraph.json", graph::CallGraph::BuildJson(g)},
        {"callgraph.dot", graph::CallGraph::BuildDot(g)},
        {"callgraph.csv", graph::CallGraph::BuildCsv(g)},
    };

    // ---- B-4 (0.7.0): temel blok grafigi (--cfg) ----
    if (opt.cfg) {
        if (isDex) {
            Log::Warn("--cfg DEX girisinde desteklenmez (yalnizca PE/ELF)");
        } else {
            graph::CallGraph::CfgGraph cfg;
            if (graph::CallGraph::BuildCfg(g, data.data(), data.size(), cfg)) {
                Log::Raw(graph::CallGraph::BuildCfgTxt(cfg));
                files.push_back({"cfg.json", graph::CallGraph::BuildCfgJson(cfg)});
                Log::Ok("CFG tamam: %u fonksiyon, %u blok%s", (unsigned)cfg.funcs.size(),
                        cfg.blockCount, cfg.truncatedFuncs ? " [kepeni]" : "");
            } else {
                Log::Warn("CFG kurulamadi: %s", cfg.err.c_str());
            }
        }
    }

    for (const auto& [name, content] : files) {
        const fs::path p = outDir / name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (!out.good()) { FailWithHint("cannot write: " + p.string(), ""); return 2; }
        out << content;
        Log::Ok("Yazildi: %s", p.string().c_str());
    }
    Log::Ok("Cagri grafigi tamam (DOT dosyasini Graphviz ile acabilirsiniz: dot -Tsvg callgraph.dot -o callgraph.svg)");
    return 0;
}

// ---------------------------------------------------------------------------
// --flow modu: program akis izi - acilistan kapanisa sirali aciklamali (0.6.6)
// Ciktilar: flowtrace.txt (Turkce), flowtrace.json, flowtrace.dot (+ callgraph.json)
// ---------------------------------------------------------------------------
static int RunFlowMode(const Options& opt) {
    Log::Banner("DumperPro - Program Akis Izi");

    std::vector<u8> data;
    std::string err;
    if (!binfold::BinFold::LoadFile(opt.file, data, err)) {
        FailWithHint(err, "check the file path and size (cap 1 GiB)");
        return 2;
    }
    Log::Info("Dosya: %s (%s)", opt.file.string().c_str(), str::HumanSize(data.size()).c_str());

    graph::CgGraph g;
    g.file = opt.file.filename().string();
    if (!graph::CallGraph::Build(data.data(), data.size(), (size_t)opt.graphMax, g)) {
        FailWithHint("graf kurulamadi: " + g.err,
                     "desteklenen formatlar: x64 PE (exe/dll/sys) ve ELF64 x86-64 (so)");
        return 4;
    }

    std::vector<graph::CallGraph::FlowStep> steps;
    if (!graph::CallGraph::BuildFlow(g, steps)) {
        FailWithHint("akis izi uretilemedi", "");
        return 4;
    }
    Log::Info("Format: %s | Adim: %zu", g.format.c_str(), steps.size());

    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(opt.file.stem().string()) + "_flow_" + TimeStampDir())
        : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);

    const std::string txt = graph::CallGraph::BuildFlowTxt(steps, g);
    Log::Raw(txt);
    const std::pair<const char*, std::string> files[] = {
        {"flowtrace.txt", txt},
        {"flowtrace.json", graph::CallGraph::BuildFlowJson(steps, g)},
        {"flowtrace.dot", graph::CallGraph::BuildFlowDot(steps, g)},
        {"callgraph.json", graph::CallGraph::BuildJson(g)},   // graf verisi (akisin kaynagi)
    };
    for (const auto& [name, content] : files) {
        const fs::path p = outDir / name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (!out.good()) { FailWithHint("cannot write: " + p.string(), ""); return 2; }
        out << content;
        Log::Ok("Yazildi: %s", p.string().c_str());
    }
    Log::Ok("Akis izi tamam (baslangic-oncesi -> baslangic -> calisma -> kapanis)");
    return 0;
}

// --graph-xref modu: string/api xref ters indeks + sorgu (0.6.7; B-5 + A-4)
// Ciktilar: xref.txt (Turkce), xref.json, xref.csv; sorgu verilirse sorgu
// raporu da xref_query.txt olarak yazilir.
// ---------------------------------------------------------------------------
static int RunXrefMode(const Options& opt) {
    Log::Banner("DumperPro - String/API Xref");

    std::vector<u8> data;
    std::string err;
    if (!binfold::BinFold::LoadFile(opt.file, data, err)) {
        FailWithHint(err, "check the file path and size (cap 1 GiB)");
        return 2;
    }
    Log::Info("Dosya: %s (%s)", opt.file.string().c_str(), str::HumanSize(data.size()).c_str());

    xref::XrefTable t;
    t.file = opt.file.filename().string();
    if (!xref::Xref::Build(data.data(), data.size(), (size_t)opt.graphMax, t)) {
        FailWithHint("xref kurulamadi: " + t.err,
                     "desteklenen formatlar: x64 PE (exe/dll/sys) ve ELF64 x86-64 (so)");
        return 4;
    }
    Log::Info("Format: %s | arch: %s", t.format.c_str(), t.arch.c_str());
    Log::Info("Fonksiyon: %zu | Dize: %zu | Api: %zu%s",
              t.funcCount, t.strings.size(), t.apis.size(), t.truncated ? " [kepeni]" : "");

    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (str::SanitizeIdent(opt.file.stem().string()) + "_xref_" + TimeStampDir())
        : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);

    std::pair<const char*, std::string> files[] = {
        {"xref.txt", xref::Xref::BuildTxt(t)},
        {"xref.json", xref::Xref::BuildJson(t)},
        {"xref.csv", xref::Xref::BuildCsv(t)},
    };
    for (const auto& [name, content] : files) {
        const fs::path p = outDir / name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (!out.good()) { FailWithHint("cannot write: " + p.string(), ""); return 2; }
        out << content;
        Log::Ok("Yazildi: %s", p.string().c_str());
    }

    if (!opt.xrefQuery.empty()) {
        std::vector<xref::XrefHit> strHits, apiHits;
        xref::Xref::Query(t, opt.xrefQuery, strHits, apiHits);
        Log::Info("Sorgu \"%s\": %zu dize hit, %zu api hit",
                  opt.xrefQuery.c_str(), strHits.size(), apiHits.size());
        const std::string qtxt = xref::Xref::BuildTxtQuery(strHits, apiHits, t, opt.xrefQuery);
        Log::Raw(qtxt);
        const fs::path qp = outDir / "xref_query.txt";
        std::ofstream qo(qp, std::ios::binary | std::ios::trunc);
        if (qo.good()) { qo << qtxt; Log::Ok("Yazildi: %s", qp.string().c_str()); }
    } else {
        Log::Ok("Xref tamam (sorgu icin: --graph-xref <metin>)");
    }
    return 0;
}

// ---------------------------------------------------------------------------
// A-2 (0.6.8): ELF canli snapshot hatti (--process/--pid Linux'ta ana modul
// ELF'tir; PE pipeline'i yerine bu hat calisir).
// Ciktilar: <name>_mapped.so (uniform snapshot; Il2CppDumper/UE4SO uyumlu
// kaynak), elf_report.txt, result.json.
// ---------------------------------------------------------------------------
static int RunElfDumpMode(const Options& opt, IMemoryReader& reader,
                          const ModuleInfo& targetMod, ModuleImage& mod) {
    Log::Banner("DumperPro - ELF Canli Snapshot (A-2 hatti)");

    std::vector<UeVersionHit> ueHits;
    ueHits = UniFormat::UeVersionStrings(mod.Data.data(), mod.Data.size(), 8);

    // mapped ELF facts. bias = calisma-zamani taban adresi (her zaman Base):
    // - EXEC (non-PIE): d_val/p_vaddr mutlak link VA'si -> offset = val - Base
    // - PIE/glibc (Linux exe): .dynamic isaretcalari rtld tarafindan relocate
    //   edilir -> DT_* degerleri calisma VA'si (val >= Base) -> val - Base
    // - .so/bionic (Android): .dynamic relocate edilmez -> d_val image-
    //   relative (val < Base) -> val oldugu gibi kullanilir
    // ParseElfMapped bu uc durumu "val >= bias ? val - bias : val" kuraliyle
    // otomatik ayirt eder; bias=Base gecisi hepsini dogru cozumler.
    UniFormat::ElfMappedInfo mi;
    UniFormat::ParseElfMapped(mod.Data.data(), mod.Data.size(), mi, mod.Base);
    if (!mi.valid) {
        FailWithHint("ELF snapshot cozumlenemedi (kafalari bozuk?)", "try --verbose");
        return 4;
    }

    // dynsym: toplam + ilk N sembol
    std::vector<ElfDynSym> syms;
    u32 symTotal = 0;
    UniFormat::ParseElfDynSymMapped(mod.Data.data(), mod.Data.size(), mi,
                                    syms, 64, &symTotal, 4096);

    // output dizini
    const std::string stem = str::SanitizeIdent(mod.Name);
    fs::path outDir = opt.outDir.empty()
        ? fs::path("DumperPro_Out") / (stem + "_elf_" + TimeStampDir())
        : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);

    // 1) uniform snapshot'i diske yaz (Il2CppDumper/UE4SO/baska araclara kaynak)
    const fs::path dumpPath = outDir / (stem + "_mapped.so");
    {
        std::ofstream out(dumpPath, std::ios::binary | std::ios::trunc);
        if (!out.good()) { FailWithHint("cannot write: " + dumpPath.string(), ""); return 2; }
        out.write((const char*)mod.Data.data(), (std::streamsize)mod.Data.size());
    }
    Log::Ok("Snapshot yazildi: %s (%s)", dumpPath.string().c_str(),
            str::HumanSize(mod.Data.size()).c_str());

    // 2) rapor
    std::string R;
    auto line = [&](const std::string& s) { R += s + "\n"; };
    line("================================================================");
    line(" DumperPro - ELF Canli Snapshot Raporu (A-2, 0.6.8)");
    line("================================================================");
    line("Hedef        : " + reader.TargetName() + (opt.pid ? (" (pid " + std::to_string(opt.pid) + ")") : ""));
    line("Modul        : " + mod.Name + "  base=" + Hex(mod.Base));
    line("Snapshot     : " + str::HumanSize(mod.Data.size()) + " (mapped/uniform; offset == va - base)");
    line("Mimari       : " + std::to_string(mi.bits) + "-bit " + mi.machine + " (" + mi.endian + ")");
    line("Tip          : " + mi.type + (mi.type == "DYN" ? " (PIE / .so)" : " (non-PIE)"));
    line("Entry        : " + Hex(mi.entryPoint));
    line("PT_LOAD      : " + std::to_string(std::count_if(mi.phdrs.begin(), mi.phdrs.end(),
                                    [](const UniFormat::ElfPhdr& p) { return p.typeName == "LOAD"; })) + " segment");
    size_t shown = 0;
    for (const UniFormat::ElfPhdr& p : mi.phdrs) {
        if (p.typeName != "LOAD" || shown >= 8) continue;
        char b[192];
        snprintf(b, sizeof(b), "  %-8s va=%s off=%s filesz=%s memsz=%s %s%s%s",
                 p.typeName.c_str(), Hex(p.va).c_str(), Hex(p.off).c_str(),
                 Hex(p.filesz).c_str(), Hex(p.memsz).c_str(),
                 p.read ? "R" : "-", p.write ? "W" : "-", p.exec ? "X" : "-");
        line(b);
        shown++;
    }
    line("PT_DYNAMIC   : " + std::string(mi.hasDynamic ? "var" : "yok") +
         " (" + std::to_string(mi.dynamicCount) + " girisi)");
    if (mi.hasDynamic) {
        line("  symtab@   : " + Hex(mi.symTabOff) + "  strtab@: " + Hex(mi.strTabOff) +
             " (strsz=" + Hex(mi.strTabSize) + ")");
        line("  hash      : DT_HASH=" + std::string(mi.hasDtHash ? "var" : "yok") +
             "  DT_GNU_HASH=" + std::string(mi.hasDtGnuHash ? "var" : "yok"));
    }
    line("Semboller    : toplam " + std::to_string(symTotal) +
         " dynsym; ilk " + std::to_string(syms.size()) + ":");
    for (const ElfDynSym& s : syms) {
        char b[256];
        // st_value == 0 -> tanimsiz import (PLT uzerinden); tanimliyse runtime VA
        const u64 va = s.value ? (mi.type == "DYN" ? mod.Base + s.value : s.value) : 0;
        snprintf(b, sizeof(b), "  %-32s %-7s %-6s %s",
                 s.name.c_str(), s.type.c_str(), s.bind.c_str(),
                 va ? Hex(va).c_str() : "(import)");
        line(b);
    }
    if (!ueHits.empty()) {
        const UeVersionHit& h = ueHits.front();
        line("UE surumu    : " + h.raw + " (bellek dizesi)");
    }
    const std::string nameLower = str::Lower(mod.Name);
    if (nameLower.find("gameassembly") != std::string::npos) {
        line("Il2Cpp       : GameAssembly benzeri modul; --metadata ile eslestirilebilir");
        line("Ileri adim   : --file <bu-snapshot> --metadata global-metadata.dat");
    } else {
        line("Ileri adim   : --file " + dumpPath.string() + "  (tam statik analiz)");
        line("               --file " + dumpPath.string() + " --graph  (cagri grafigi)");
    }
    line("================================================================");

    Log::Raw(R);
    {
        const fs::path p = outDir / "elf_report.txt";
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (out.good()) out << R;
        Log::Ok("Rapor yazildi: %s", p.string().c_str());
    }

    // 3) result.json (web platform manifesti; status=elf-dump)
    ResultManifest rm;
    FillRunMode(opt, rm);
    rm.game = stem;
    rm.ueVer = ueHits.empty() ? "" : ueHits.front().raw;
    rm.moduleName = mod.Name;
    rm.moduleBase = mod.Base;
    rm.moduleSize = mod.Data.size();
    rm.status = "elf-dump";
    rm.artifacts = { dumpPath.filename().string(), "elf_report.txt" };
    if (WriteResultManifest(outDir / "result.json", rm))
        Log::Ok("result.json yazildi (web platform import manifesti, status=elf-dump)");

    (void)targetMod;
    Log::Ok("ELF snapshot hatti tamam");
    return 0;
}

// ---------------------------------------------------------------------------
// --hex modu: live code/hex/byte/binary/AOB view-editor-save
// ---------------------------------------------------------------------------
static bool ParseOffRows(const std::string& spec, u64& off, int& rows) {
    const size_t colon = spec.find(':');
    const std::string offPart = colon == std::string::npos ? spec : spec.substr(0, colon);
    if (!str::ParseU64(offPart, off)) return false;
    rows = 0;
    if (colon != std::string::npos) rows = std::atoi(spec.substr(colon + 1).c_str());
    return true;
}

static std::string HexOf(u64 v) {
    char b[32];
    snprintf(b, sizeof(b), "%llX", (unsigned long long)v);
    return b;
}

static int RunHexMode(const Options& opt) {
    Log::Banner("DumperPro - Hex/AOB View-Editor-Save");

    std::unique_ptr<IMemoryReader> reader;
    std::unique_ptr<HexTool> hx;

    if (!opt.file.empty()) {
        hx = HexTool::OpenFile(opt.file);
    } else {
        if (!opt.rsp.empty()) {
            // GDB RSP gdbstub hedefi (ELF canli - Android emulatore/QEMU)
            reader = TryCreateRspReader(opt.rsp);
            if (!reader || !reader->IsOK()) {
                FailWithHint("cannot open RSP target: " + opt.rsp,
                             "start the gdbstub first: emulator -qemu -gdb tcp::5554 (port 5555), "
                             "qemu-system-* -gdb tcp::1234, or gdbserver :1234 ./libtest.so");
                return 2;
            }
        } else {
            reader = CreateProcessReader(opt.process, opt.pid, opt.kernel);
            if (!reader || !reader->IsOK()) {
                FailWithHint("cannot open target: " + (reader ? reader->LastError() : "?"),
                             "run as Administrator or check the process name");
                return 2;
            }
        }
        std::vector<ModuleInfo> mods = reader->Modules();
        if (mods.empty()) { FailWithHint("no modules in target", ""); return 3; }
        ModuleInfo m = mods.front();
        if (!opt.moduleName.empty()) {
            bool found = false;
            for (const ModuleInfo& x : mods) {
                if (str::Contains(str::Lower(x.name), str::Lower(opt.moduleName))) { m = x; found = true; break; }
            }
            if (!found) { FailWithHint("module not found: " + opt.moduleName, ""); return 3; }
        }
        hx = HexTool::OpenLive(*reader, m);
    }
    if (!hx || !hx->OK()) {
        FailWithHint("hex kaynagi acilamadi: " + (hx ? hx->LastError() : std::string("?")),
                     "--file <dosya> veya --process <proses> --module <modul> deneyin");
        return 2;
    }
    Log::Info("Kaynak : %s  base=0x%llX  boyut=%s%s", hx->Label().c_str(),
              (unsigned long long)hx->BaseAddr(), str::HumanSize(hx->Size()).c_str(),
              hx->IsLive() ? "  [CANLI]" : "");

    // ---- views ----
    auto ShowView = [&](const std::string& title, const std::string& body) {
        Log::Raw("");
        Log::Raw(title);
        Log::Raw(body);
    };
    for (const std::string& spec : opt.hexViews) {
        u64 off = 0; int rows = 0;
        if (!ParseOffRows(spec, off, rows)) {
            Log::Warn("gecersiz --hex-view: %s", spec.c_str());
            continue;
        }
        if (!rows) rows = opt.hexRows;
        ShowView("HEX VIEW (offset 0x" + HexOf(off) + ")",
                 hx->RenderHex(off, (size_t)rows));
    }
    for (const std::string& spec : opt.hexCodes) {
        u64 off = 0; int rows = 0;
        if (!ParseOffRows(spec, off, rows)) {
            Log::Warn("gecersiz --hex-code: %s", spec.c_str());
            continue;
        }
        if (!rows) rows = opt.hexRows;
        ShowView(std::string("CODE VIEW x") + std::to_string(opt.hexBits) +
                 " (offset 0x" + HexOf(off) + ")",
                 hx->RenderCode(off, (size_t)rows, opt.hexBits));
    }
    for (const std::string& spec : opt.hexBinaries) {
        u64 off = 0; int bytes = 0;
        if (!ParseOffRows(spec, off, bytes)) {
            Log::Warn("gecersiz --hex-binary: %s", spec.c_str());
            continue;
        }
        if (!bytes) bytes = 16;
        ShowView("BINARY VIEW (offset 0x" + HexOf(off) + ")",
                 hx->RenderBinary(off, (size_t)bytes));
    }

    // ---- typed value views: "0x1000" | "0x1000:16" | "0x1000:16:float" ----
    for (const std::string& spec : opt.hexTypes) {
        // off : count : type  (count default 16, type default u32)
        std::vector<std::string> parts = str::Split(spec, ':');
        if (parts.empty() || parts[0].empty()) {
            Log::Warn("gecersiz --hex-type: %s", spec.c_str());
            continue;
        }
        u64 off = 0;
        if (!str::ParseU64(parts[0], off)) {
            Log::Warn("gecersiz offset: %s", spec.c_str());
            continue;
        }
        int count = 16;
        if (parts.size() >= 2 && !parts[1].empty()) {
            count = std::atoi(parts[1].c_str());
            if (count <= 0 || count > 256) {
                Log::Warn("gecersiz adet (1..256): %s", spec.c_str());
                continue;
            }
        }
        std::string typeStr = "u32";
        if (parts.size() >= 3 && !parts[2].empty()) typeStr = parts[2];
        DType t;
        if (!DataType::FromName(typeStr, t)) {
            Log::Warn("bilinmeyen tip '%s' (%s)", typeStr.c_str(), spec.c_str());
            Log::Raw(DataType::TypeTable());
            continue;
        }
        ShowView(std::string("TYPED VIEW (offset 0x") + HexOf(off) + ", tip " +
                 DataType::Name(t) + ", " + std::to_string(count) + " deger)",
                 hx->RenderTyped(off, t, (size_t)count));
    }

    // ---- searches ----
    for (const std::string& q : opt.hexSearches) {
        std::vector<u8> bytes;
        std::vector<bool> wild;
        std::string err;
        if (!HexTool::ParseQuery(q, bytes, wild, err)) {
            Log::Warn("AOB sorgu hatasi: %s (%s)", q.c_str(), err.c_str());
            continue;
        }
        auto hits = hx->Search(bytes, wild, 256);
        Log::Info("AOB: %s -> %zu eslesme", q.c_str(), hits.size());
        for (size_t k = 0; k < hits.size() && k < 64; k++) {
            Log::Raw("  [" + std::to_string(k + 1) + "] VA=0x" + HexOf(hits[k].addr) +
                     "  fileOff=0x" + HexOf(hits[k].offset));
        }
        if (hits.size() > 64)
            Log::Raw("  ... (" + std::to_string(hits.size() - 64) + " daha; cikti 64 ile sinirli)");
    }

    // ---- patches ----
    bool hadPatch = false;
    for (const std::string& spec : opt.hexPatches) {
        // bicim: "0x1000=90 E9;0x2000=CC"
        std::vector<std::string> parts = str::Split(spec, ';');
        for (const std::string& partRaw : parts) {
            const std::string part = str::Trim(partRaw);
            if (part.empty()) continue;
            const size_t eq = part.find('=');
            if (eq == std::string::npos) {
                Log::Warn("gecersiz --hex-patch parcalari (off=BYTES): %s", part.c_str());
                continue;
            }
            u64 off = 0;
            if (!str::ParseU64(part.substr(0, eq), off)) {
                Log::Warn("gecersiz offset: %s", part.c_str());
                continue;
            }
            // hex baytlarini jokerli/normal ayristir
            std::vector<u8> bytes;
            std::vector<bool> wild;
            std::string err;
            if (!HexTool::ParseQuery(part.substr(eq + 1), bytes, wild, err)) {
                Log::Warn("gecersiz yama baytlari: %s (%s)", part.c_str(), err.c_str());
                continue;
            }
            bool anyWild = false;
            for (bool w : wild) anyWild |= w;
            if (anyWild) { Log::Warn("yama baytlarinda joker olamaz: %s", part.c_str()); continue; }
            if (hx->Patch(off, bytes, err)) {
                hadPatch = true;
                Log::Ok("Yama @0x%llX (%zu bayt)", (unsigned long long)hx->BaseAddr() + off, bytes.size());
            } else {
                Log::Warn("Yama reddedildi: %s", err.c_str());
            }
        }
    }

    // ---- save / live apply ----
    if (!opt.hexSave.empty()) {
        std::string err;
        if (hx->SaveToFile(opt.hexSave, err))
            Log::Ok("Yamali kopya yazildi: %s", opt.hexSave.string().c_str());
        else
            Log::Warn("Kaydetme basarisiz: %s", err.c_str());
    }
    if (opt.hexLive) {
        if (!reader) { Log::Warn("--hex-live icin canli hedef gerekli (--process/--pid)"); }
        else {
            std::string err;
            if (hx->ApplyLive(*reader, err))
                Log::Ok("Canli yamalar uygulandi");
            else
                Log::Warn("Canli uygulama basarisiz: %s", err.c_str());
        }
    }
    if (hadPatch && opt.hexSave.empty() && !opt.hexLive) {
        Log::Warn("Yamalar yalnizca buffer'da kaldı: --hex-save <dosya> veya --hex-live ile kaydedin");
    }
    if (!hadPatch && !opt.hexSave.empty() && opt.hexPatches.empty() && !opt.hexLive) {
        Log::Warn("--hex-save verildi ama --hex-patch yok; yama yok, dosya yazilmadi");
    }
    return 0;
}

int main(int argc, char** argv) {
    Log::Banner("DumperPro - UE Memory & SDK Dumper");

    Options opt;
    std::string err;
    if (!ParseArgs(argc, argv, opt, err)) {
        FailWithHint(err, "run with --help to see usage");
        return 1;
    }
    Log::SetVerbose(opt.verbose);

    // ---- binfold diff modu: iki binary karsilastirma (binfold module) ----
    if (!opt.bindiffA.empty()) {
        return RunBindiffMode(opt);
    }

    // ---- asm modu: Zydis x86-64 ayristirici (--asm <file> [offset] [len]) ----
    if (!opt.asmFile.empty()) {
        return RunAsmMode(opt);
    }

    // ---- kprobe telemetri modu (telemetry module, B-3/0.7.7) ----
    if (!opt.kprobes.empty()) {
        return RunTelemetryMode(opt);
    }

    // ---- cagri grafigi / akis izi / xref / cfg modu (0.6.6-0.7.0, yalniz --file) ----
    if (opt.graph || opt.cfg) {
        return RunGraphMode(opt);
    }
    if (opt.flow) {
        return RunFlowMode(opt);
    }
    if (opt.xref) {
        return RunXrefMode(opt);
    }

    // ---- hex modu: live code/hex/byte/binary/AOB view-editor-save ----
    if (opt.hex) {
        return RunHexMode(opt);
    }

    // ---- canli proses listesi (--list-processes): 0.5.2 ----
    if (opt.listProcesses) {
        return RunListProcesses(opt);
    }

    // ---- serve mode: online dosya yukleme (tarayici -> http://127.0.0.1:<port>) ----
    if (opt.serve) {
        Log::Banner("DumperPro - Online Dosya Analiz Sunucusu");
        Log::Info("Adres     : http://127.0.0.1:%u  (Ctrl+C ile kapatilir)", opt.servePort);
        Log::Info("Canli     : ana sayfada 'Canli Hedefler' - proses listesi + tek tik dump");
        Log::Info("Raporlar  : DumperPro_Out/serve/");
        Log::Info("Formatlar : exe / dll / sys / apk / so / dex / zip / metadata / vdex / oat");
        HttpServer srv(opt.servePort);
        srv.Run();
        FailWithHint("server stopped: " + srv.LastError(), "port kullanimda olabilir; --serve 8421 gibi baska bir port deneyin");
        return 0;
    }

    auto t0 = std::chrono::steady_clock::now();

    // ---- config ----
    Config cfg;
    cfg.LoadIni(opt.iniPath);

    // ---- IL2CPP cift modu: --file <so/dll> --metadata global-metadata.dat ----
    if (!opt.file.empty() && !opt.metadata.empty()) {
        const std::string gname = opt.file.stem().string();
        return RunIl2CppPairMode(opt, gname);
    }

    // ---- canli IL2CPP modu (0.5.2): --process/--pid + --metadata ----
    // IL2CPP modulu prosesin bellekten okunur (mapped), RAW PE duzenine acilir
    // ve eslestirme hatti yeniden kullanilir. Detay: RunIl2CppLiveMode()
    if ((!opt.process.empty() || opt.pid) && !opt.metadata.empty()) {
        return RunIl2CppLiveMode(opt);
    }

    // ---- reader ----
    std::unique_ptr<IMemoryReader> reader;
    std::string gameName;

    if (!opt.file.empty()) {
        gameName = opt.file.stem().string();

        // PE olmayan dosyalar (apk/zip/so/dex) dogrudan statik analiz hattina girer
        if (!SniffIsPe(opt.file)) {
            Log::Info("Non-PE file: static analysis mode (apk/zip/elf/dex)");
            return RunStaticFileMode(opt, gameName, cfg);
        }

        reader = CreateFileReader(opt.file);
        if (reader && reader->IsOK()) {
            Log::Info("File mode: %s", opt.file.string().c_str());
        }
    } else if (!opt.device.empty()) {
        // LeechCore device mode: dynamic leechcore.dll binding (docs/LEECH.md).
        reader = TryCreateLeechReader(opt.device);
        gameName = reader ? reader->TargetName() : ("device_" + str::SanitizeIdent(opt.device));
        if (reader && reader->IsOK()) {
            Log::Info("Device mode: %s (LeechCore)", reader->TargetName().c_str());
        }
    } else if (!opt.rsp.empty()) {
        // GDB RSP gdbstub modu (ELF canli - Android emulatore/QEMU, docs/RESEARCH.md 2).
        reader = TryCreateRspReader(opt.rsp);
        gameName = reader ? reader->TargetName() : ("rsp_" + str::SanitizeIdent(opt.rsp));
        if (reader && reader->IsOK()) {
            Log::Info("RSP mode: %s (ELF canli gdbstub)", reader->TargetName().c_str());
        }
    } else {
        reader = CreateProcessReader(opt.process, opt.pid, opt.kernel);
        gameName = reader ? reader->TargetName() : opt.process;
        if (reader && reader->IsOK()) {
            Log::Info("Process mode: %s (pid %u)%s", reader->TargetName().c_str(), opt.pid, opt.kernel ? " [kernel-assisted]" : "");
        }
    }

    if (!reader || !reader->IsOK()) {
        if (!opt.device.empty() && !reader) {
            // factory returns nullptr gracefully (missing dll / failed LcCreate);
            // the concrete reason was already logged by TryCreateLeechReader()
            FailWithHint("cannot open LeechCore device: " + opt.device,
                         "leechcore.dll must sit next to DumperPro.exe or in PATH (the MemProcFS "
                         "release ships it); device strings: fpga / file://dump.bin (+,write=1) / dump://x.dmp - "
                         "see docs/LEECH.md");
            return 2;
        }
        if (!opt.rsp.empty() && !reader) {
            // the concrete reason was already logged by TryCreateRspReader()
            FailWithHint("cannot open RSP target: " + opt.rsp,
                         "start the gdbstub first: emulator -qemu -gdb tcp::5554 (port 5555), "
                         "qemu-system-* -gdb tcp::1234, or gdbserver :1234 ./libtest.so");
            return 2;
        }
        std::string le = reader ? reader->LastError() : "unknown error";
        FailWithHint("cannot open target: " + le,
            opt.file.empty()
                ? "run as Administrator, check the process name (use the exact image name), or try --kernel"
                : "make sure the file exists and is a x64 PE image (.exe/.dll)");
        return 2;
    }

    // ---- module image ----
    ModuleInfo targetMod;
    bool leechRawScan = false; // --device without module model: best-effort raw window
    {
        std::vector<ModuleInfo> mods = reader->Modules();
        if (mods.empty()) {
            if (!opt.device.empty()) {
                // LeechCore is a device-level API (raw physical memory): there is
                // no process/module model here - that layer belongs to MemProcFS
                // (vmm.dll, VMMDLL_Map_GetModule / VMMDLL_Map_GetVad). Run the UE
                // pipeline best-effort over a raw window instead (docs/LEECH.md).
                if (!opt.moduleName.empty())
                    Log::Warn("--module is ignored in LeechCore device mode (no module model)");
                Log::Warn("LeechCore device '%s' reports no modules: the UE SDK needs "
                          "MemProcFS-level module info (vmm.dll VMMDLL_*) or a raw dump + "
                          "memmap (docs/LEECH.md).", reader->TargetName().c_str());
                const u64 devMax = reader->MaxAddress();
                u64 scanSize = kDeviceScanFallback;
                if (devMax > kDeviceScanBase)
                    scanSize = std::min<u64>(devMax - kDeviceScanBase, kDeviceScanCap);
                Log::Warn("Falling back to a best-effort %s signature scan from %s "
                          "(device max=%s; GObjects/GNames candidates only; heuristic "
                          "struct scans stay disabled without a PE module image).",
                          str::HumanSize(scanSize).c_str(), Hex(kDeviceScanBase).c_str(),
                          devMax ? Hex(devMax).c_str() : "unknown");
                targetMod.name = reader->TargetName();
                targetMod.base = kDeviceScanBase; // reader rejects near-null PAs
                // kDeviceScanCap (512 MiB) u32'ye sigar - MSVC C4244 icin acik cast
                targetMod.size = (u32)scanSize;
                leechRawScan = true;
            } else {
                FailWithHint("no modules found in target", "target may be protected; try --kernel or file mode");
                return 3;
            }
        } else if (opt.moduleName.empty()) {
            targetMod = mods.front();
        } else {
            for (const ModuleInfo& m : mods) {
                if (str::Contains(str::Lower(m.name), str::Lower(opt.moduleName))) { targetMod = m; break; }
            }
            if (!targetMod.base) {
                FailWithHint("module not found: " + opt.moduleName, "list modules with --verbose");
                return 3;
            }
        }
    }

    ModuleImage mod;
    {
        if (leechRawScan) {
            // raw device window: chunked read with zero-filled holes and NO PE
            // parse (physical memory at the window base is not a guaranteed PE)
            mod.Name = targetMod.name;
            mod.Base = targetMod.base;
            mod.Data.assign(targetMod.size, 0);
            constexpr u64 kChunk = 1ull << 20; // 1 MB, same as ModuleImage::LoadFromReader
            const u64 totalChunks = (targetMod.size + kChunk - 1) / kChunk;
            Progress p("Device", totalChunks);
            u64 holes = 0;
            for (u64 done = 0; done < targetMod.size; done += kChunk) {
                const u64 take = std::min<u64>(kChunk, targetMod.size - done);
                if (!reader->Read(targetMod.base + done, mod.Data.data() + done, (size_t)take)) {
                    holes++;
                    // keep the zero fill for the missing chunk, continue best-effort
                }
                p.Add();
                if (take < kChunk) break;
            }
            p.Done(str::HumanSize(mod.Data.size()));
            if (holes)
                Log::Warn("device scan: %llu/%llu chunks unreadable (left zero-filled)",
                          (unsigned long long)holes, (unsigned long long)totalChunks);
            mod.pe.reset(); // raw physical memory: no PE mapping guarantees
        } else {
            Progress p("Module", 1);
            if (!mod.LoadFromReader(*reader, targetMod)) {
                FailWithHint("cannot read module image: " + targetMod.name, "try --kernel or file mode with the on-disk binary");
                return 3;
            }
            p.Add();
            p.Done(str::HumanSize(mod.Data.size()));
        }
    }
    if (leechRawScan) {
        Log::Info("Device window: %s base=0x%llX size=%s", mod.Name.c_str(),
                  (unsigned long long)mod.Base, str::HumanSize(mod.Data.size()).c_str());
    } else {
        Log::Info("Module: %s base=0x%llX size=%s", mod.Name.c_str(),
                  (unsigned long long)mod.Base, str::HumanSize(mod.Data.size()).c_str());
    }

    // ---- A-2 (0.6.8): ELF canli snapshot hatti (Linux ana modulu ELF'tir) ----
    // PE pipeline'i (VersionDetector/SDK) x64 PE bekler; ELF imajda bu hat
    // devreye girer: uniform snapshot diske + mapped-ELF raporu + result.json
    if (mod.IsElfImage()) {
        return RunElfDumpMode(opt, *reader, targetMod, mod);
    }

    // ---- version ----
    UEVersion ver;
    if (!VersionDetector::Detect(mod, ver)) {
        ver = UEVersion{0, 0};
        Log::Warn("UE version not detected from image strings");
    } else {
        Log::Ok("Detected UE version: %s (%s mode)", ver.Str().c_str(), ver.IsUE5() ? "UE5" : "UE4");
    }

    // ---- profile (ini -> builtin) ----
    UEOffsets off;
    GameProfile profile;
    std::string profileSrc = "defaults";
    off.SetDefaultsFor(ver);

    if (cfg.FindProfile(gameName, profile)) {
        off = profile.offsets;
        profileSrc = "games.ini [" + profile.name + "]";
    } else if (const GameProfile* bp = Config::BuiltinForVersion(ver)) {
        off = bp->offsets;
        profileSrc = "builtin [" + bp->name + "]";
    }
    cfg.ApplyIniToOffsets(gameName, off); // dotted keys directly on game section also apply
    Log::Info("Offsets profile: %s", profileSrc.c_str());

    UEContext ctx;
    ctx.reader = reader.get();
    ctx.mod = &mod;
    ctx.ver = ver;
    ctx.off = off;

    // ---- output dir ----
    fs::path outDir = opt.outDir.empty() ? fs::path("DumperPro_Out") / (str::SanitizeIdent(gameName) + "_" + TimeStampDir())
                                         : opt.outDir;
    std::error_code ec;
    fs::create_directories(outDir, ec);
    Log::Info("Output: %s", outDir.string().c_str());

    // ---- GNames ----
    NameArray names;
    ctx.names = &names;
    SigFinder sigFinder(*reader, mod, ctx.off, ver, nullptr, cfg);
    {
        Log::Info("Searching GNames...");
        std::string via;
        u64 va = sigFinder.FindGNames(&via);
        if (!va) {
            FailWithHint("GNames not found",
                "add to games.ini:  [" + gameName + "]\n  gnames = 0x<address>\nor a gnames_pattern = 48 8D 35 ... line");
            return 4;
        }
        Log::Ok("GNames @ 0x%llX (via %s)", (unsigned long long)va, via.c_str());
        std::string perr;
        if (!names.TryInit(*reader, ctx.off, ver, &perr)) {
            if (names.EncPoolDetected()) {
                // kapali (sifreli) havuz: XOR-32 kurtarma basarisiz - cikis 0
                FailWithHint("GNames parse failed: " + perr,
                    "the game ships an ENCRYPTED FName pool; XOR-32 key recovery failed -\n"
                    "no name output was written (no silent corrupt names).\n"
                    "rolling/RSA-style key schemes cannot be recovered offline");
                return 4;
            }
            FailWithHint("GNames parse failed: " + perr,
                "if the game uses a custom name pool, add pool offsets to games.ini");
            return 4;
        }
        Log::Ok("Names parsed: %llu entries (%s)", (unsigned long long)names.Num(), names.ModeInfo().c_str());
        // B-9 (0.7.7): GNames saglik metrikleri - cikti kumesi uzerinden tek satir
        // (count/printable/unique/None-anchor; NameArray parse-aninda ayni oraklari
        // kullanir, burasi cikti-uzerinden serbest dogrulama)
        Log::Info("GNames health: %s", dump::FormatNameHealth(dump::ComputeNameHealth(names.All())).c_str());
    }

    // ---- GObjects ----
    // Partial-output path (1b lesson, real UE5.1 shipping binary): a COLD
    // module image (static file / module dump) cannot contain runtime GObjects
    // heap state - the array numbers are zero on disk. GNames, however, often
    // IS present (populated pool data). So when GObjects fails AFTER names
    // parsed, still write Names.txt + signature files instead of exiting with
    // nothing.
    auto writeNamesOnly = [&](const char* why) {
        Log::Warn("%s", why);
        if (opt.typeAudit)
            Log::Warn("--type-audit skipped (names-only partial output: GObjects unavailable)");
        DumpNames(ctx, outDir / "Names.txt");
        if (opt.json) DumpNamesJson(ctx, outDir / "names.json");
        WriteSignatureFiles(gameName, sigFinder, ver, outDir);

        // result.json: names-only manifest (web platformu da bunu icebilir)
        {
            ResultManifest rm;
            FillRunMode(opt, rm);
            rm.game = gameName;
            rm.ueVer = ver.Str();
            rm.moduleName = mod.Name;
            rm.moduleBase = mod.Base;
            rm.moduleSize = mod.SizeOfImage();
            rm.status = "names-only";
            rm.namesCount = (size_t)(ctx.names ? ctx.names->Num() : 0);
            rm.artifacts.push_back("Names.txt");
            if (opt.json) rm.artifacts.push_back("names.json");
            rm.artifacts.push_back("signatures.txt");
            if (WriteResultManifest(outDir / "result.json", rm))
                Log::Ok("result.json written (names-only manifest)");
        }

        Log::Ok("Partial output written: %s (Names.txt)", outDir.string().c_str());
        Log::Warn("Full SDK needs runtime GObjects: re-run against the live process "
                  "(--process/--pid) or a full memory dump (--device \"file://ram.bin\")");
    };
    ObjectArray objects;
    ctx.objects = &objects;
    SigFinder sigFinder2(*reader, mod, ctx.off, ver, &names, cfg);
    {
        Log::Info("Searching GObjects...");
        std::string via;
        u64 va = sigFinder2.FindGObjects(&via);
        if (!va) {
            writeNamesOnly("GObjects: no valid candidate (sigs + struct scan failed; "
                           "cold module image has no runtime array state)");
            FailWithHint("GObjects not found",
                "add to games.ini:  [" + gameName + "]\n  gobjects = 0x<address>\nor a gobjects_pattern = 48 8B 05 ... line");
            return 5;
        }
        Log::Ok("GObjects @ 0x%llX (via %s)", (unsigned long long)va, via.c_str());
        std::string perr;
        if (!objects.TryInit(*reader, ctx.off, ver, &names, &perr)) {
            writeNamesOnly("GObjects parse failed - writing partial GNames output");
            FailWithHint("GObjects parse failed: " + perr,
                "try adding array.item_stride=0x18 / array.chunk_size=0x10000 (UE4: 0x2800) to games.ini");
            return 5;
        }
        Log::Ok("Objects parsed: %llu entries (%s)", (unsigned long long)objects.Num(), objects.LayoutInfo().c_str());
    }

    // ---- GWorld / GEngine / GInstance (optional, shape scan) ----
    {
        std::string via;
        u64 gw = sigFinder2.FindGWorld(&via);
        if (gw) Log::Ok("GWorld @ 0x%llX (via %s)", (unsigned long long)gw, via.c_str());

        std::string viaE;
        u64 ge = sigFinder2.FindGEngine(&viaE);
        if (ge) Log::Ok("GEngine @ 0x%llX (via %s)", (unsigned long long)ge, viaE.c_str());

        std::string viaI;
        u64 gi = sigFinder2.FindGInstance(&viaI);
        if (gi) Log::Ok("GInstance @ 0x%llX (via %s)", (unsigned long long)gi, viaI.c_str());
    }

    // ---- offset probing ----
    {
        Log::Info("Probing runtime offsets (max %d objects)...", opt.probeCount);
        OffsetProbe probe(ctx);
        ProbeResult pr = probe.Run(opt.probeCount);
        for (const std::string& w : pr.warnings) Log::Warn("%s", w.c_str());
        if (pr.applied || pr.confirmed) {
            Log::Ok("Offsets: %d auto-detected, %d confirmed by probe (%d sampled)",
                    pr.applied, pr.confirmed, pr.probed);
        }
        probe.WriteOffsetsTxt(outDir / "offsets.txt");
        Log::Ok("offsets.txt written");
    }

    // ---- names / objects dumps ----
    DumpNames(ctx, outDir / "Names.txt");
    DumpObjects(ctx, outDir / "Objects.txt");
    if (opt.json) {
        DumpNamesJson(ctx, outDir / "names.json");
        DumpObjectsJson(ctx, outDir / "objects.json");
    }

    // ---- vtable resolution ----
    std::map<std::string, VTResult> vtMap;
    std::vector<VTResult> vtList;
    if (!opt.noSdk || true) {
        Log::Info("Resolving tracked virtual functions...");
        VTableResolver vt(ctx);
        vt.minIndexSlot = cfg.KeyInt(gameName, "vtable.minindex", 8);

        VTResult pe = vt.ResolveProcessEvent();
        pe.note = "ProcessEvent (UObject)";
        vtList.push_back(pe);

        VTResult pr2 = vt.ResolvePostRender();
        pr2.note = "PostRender (UGameViewportClient)";
        vtList.push_back(pr2);

        VTResult prf = vt.ResolveProcessRemoteFunction();
        prf.note = "ProcessRemoteFunction (UNetDriver)";
        vtList.push_back(prf);

        for (const VTResult& r : vtList) vtMap[r.note.substr(0, r.note.find(' '))] = r;

        for (const VTResult& r : vtList) {
            if (r.found) {
                Log::Ok("%s: slot 0x%X [vtable>%s] RVA 0x%llX", r.note.c_str(), r.slot, r.via.c_str(),
                        (unsigned long long)r.rva);
            } else {
                Log::Warn("%s: not found in vtable (fingerprints may need tuning)", r.note.c_str());
            }
        }
        WriteVTableFuncsTxt(outDir, vtList);
    }

    // ---- CDO varsayilan degerleri (toplama asamasi) ----
    // SDK header'larina gomulcek ornek yorumlar icin SDK uretiminden ONCE
    // toplanir; <game>_defaults.txt/.json yan dosyalari SDK'den SONRA yazilir.
    // ObjectArray hazir degilse Collect bos sonuc dondurur (sifir maliyet).
    CdoResult cdoRes = CdoScraper::Collect(ctx);

    // ---- Blueprint yuzey taramasi (12.5 shallow pass: flag + isim duzeyi) ----
    // SDK header isaretleri icin SDK uretiminden ONCE toplanir;
    // <game>_blueprints.txt SDK'den SONRA yazilir. BP uretilmis sinif yoksa
    // hicbir dosya yazilmaz (sifir maliyetli mod).
    BpResult bpRes = BpScanner::Collect(ctx);

    // ---- SDK ----
    if (!opt.noSdk) {
        SDKOptions so;
        so.outDir = outDir / "SDK";
        so.vtResults = &vtMap;
        so.cdoDefaults = cdoRes.Empty() ? nullptr : &cdoRes;
        so.bpInfo = bpRes.Empty() ? nullptr : &bpRes;
        SDKGenerator gen(ctx, so);
        if (!gen.Generate()) {
            FailWithHint("SDK generation failed", "check --verbose output; dumps are still valid");
        }
    }

    // ---- B-9 (0.7.7): SDK tip denetimi (--type-audit) ----
    // --no-sdk ile de calisir: denetim yalnizca GObjects alan tablolarini okur,
    // SDK uretimiyle bagli degildir. Cikti: TYPE AUDIT REPORT (stdout) +
    // <out>/type_audit.json yan dosyasi (stabil schema, dumperpro-type-audit).
    bool typeAuditWritten = false;
    if (opt.typeAudit) {
        std::vector<dump::AuditStruct> auditInputs;
        const size_t auditCount = CollectTypeAuditInputs(ctx, auditInputs);
        if (!auditCount) {
            Log::Warn("type audit: no class/struct fields collected (GObjects empty or unreadable)");
        } else {
            dump::NameHealth nh;
            const bool haveNames = ctx.names && ctx.names->Num() > 0;
            if (haveNames) nh = dump::ComputeNameHealth(ctx.names->All());
            dump::TypeAuditReport rep = dump::AuditAll(auditInputs, haveNames ? &nh : nullptr);
            Log::Raw(rep.BuildText());

            std::ofstream af(outDir / "type_audit.json", std::ios::binary);
            if (af.good()) {
                af << rep.BuildJson();
                af.flush();
            }
            if (af.good()) {
                typeAuditWritten = true;
                Log::Ok("type_audit.json written (%llu structs, %llu fields, %.1f%% resolvable, %llu gap bytes)",
                        (unsigned long long)rep.totals.structs, (unsigned long long)rep.totals.fields,
                        rep.totals.resolvablePct, (unsigned long long)rep.totals.gapBytes);
            } else {
                Log::Warn("type_audit.json could not be written");
            }
        }
    }

    // ---- signature files ----
    WriteSignatureFiles(gameName, sigFinder2, ver, outDir);

    // ---- CDO varsayilan degerleri (yan dosyalar; SDK'den sonra) ----
    // Uygun CDO yoksa hicbir dosya yazilmaz (bos yan dosya olusturulmaz).
    bool cdoWritten = false;
    size_t cdoClassCount = 0, cdoMemberCount = 0;
    if (!cdoRes.Empty()) {
        cdoClassCount = cdoRes.classes.size();
        cdoMemberCount = cdoRes.MemberCount();
        cdoWritten = CdoScraper::WriteFiles(cdoRes, gameName, outDir);
        if (cdoWritten) {
            Log::Ok("CDO varsayilanlari: %u sinif, %u uyelik -> %s + %s",
                    (unsigned)cdoClassCount, (unsigned)cdoMemberCount,
                    CdoScraper::TxtName(gameName).c_str(),
                    CdoScraper::JsonName(gameName).c_str());
        } else {
            Log::Warn("CDO defaults dosyalari yazilamadi");
        }
    } else {
        Log::Info("CDO cikarimi atlandi (uygun CDO yok)");
    }

    // ---- Blueprint yuzey taramasi (yan dosya; SDK'den sonra) ----
    // BP uretilmis sinif yoksa hicbir dosya yazilmaz ve sadece bilgi log'u verilir.
    bool bpWritten = false;
    size_t bpClassCount = 0, bpFuncCount = 0;
    if (!bpRes.Empty()) {
        bpClassCount = bpRes.classes.size();
        bpFuncCount = bpRes.BpFunctionCount();
        bpWritten = BpScanner::WriteFiles(bpRes, gameName, outDir);
        if (bpWritten) {
            Log::Ok("BP yuzey taramasi: %u uretilmis sinif, %u BP fonksiyon -> %s",
                    (unsigned)bpClassCount, (unsigned)bpFuncCount,
                    BpScanner::TxtName(gameName).c_str());
        } else {
            Log::Warn("Blueprint tarama dosyasi yazilamadi");
        }
    } else {
        Log::Info("BP yuzey taramasi: uretilmis sinif yok");
    }

    // ---- functions.json + result.json (0.5.0: web platformu koprusu) ----
    // functions.json her zaman yazilir (--json'dan bagimsiz): GObjects uzerinden
    // tum UClass fonksiyonlari; web tarafindaki ice aktarma bu iki dosyayi bekler.
    {
        std::vector<FuncJsonRec> funcs;
        size_t funcCount = 0;
        if (CollectFunctionsJson(ctx, funcs)) {
            // A-7 (0.7.0): BP bytecode sinif-duzeyi cagri kumeleri (yalnizca
            // games.ini class.scriptoff acikken dolu; aksi halde bos liste)
            std::vector<BpCallsRec> bpCalls;
            CollectBpCalls(ctx, bpCalls);
            if (WriteFunctionsJson(outDir / "functions.json", funcs,
                                   gameName, ver.Str(), mod.Name, mod.Base, &bpCalls)) {
                funcCount = funcs.size();
            }
        }

        ResultManifest rm;
        FillRunMode(opt, rm);
        rm.game = gameName;
        rm.ueVer = ver.Str();
        rm.moduleName = mod.Name;
        rm.moduleBase = mod.Base;
        rm.moduleSize = mod.SizeOfImage();
        rm.status = "full";
        rm.namesCount = (size_t)(ctx.names ? ctx.names->Num() : 0);
        rm.objectsCount = (size_t)(ctx.objects ? ctx.objects->Num() : 0);
        rm.functionsCount = funcCount;
        rm.artifacts = {"Names.txt", "Objects.txt", "offsets.txt", "signatures.txt"};
        if (opt.json) rm.artifacts.push_back("names.json");
        if (opt.json) rm.artifacts.push_back("objects.json");
        if (funcCount) rm.artifacts.push_back("functions.json");
        if (!opt.noSdk) rm.artifacts.push_back("SDK/");
        rm.artifacts.push_back("vtable_funcs.txt");
        if (cdoWritten) {
            rm.artifacts.push_back(CdoScraper::TxtName(gameName));
            rm.artifacts.push_back(CdoScraper::JsonName(gameName));
        }
        if (bpWritten) {
            rm.artifacts.push_back(BpScanner::TxtName(gameName));
        }
        if (typeAuditWritten) rm.artifacts.push_back("type_audit.json");
        if (WriteResultManifest(outDir / "result.json", rm))
            Log::Ok("result.json written (web platform import manifest)");
    }

    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    char doneBuf[512];
    if (cdoWritten) {
        snprintf(doneBuf, sizeof(doneBuf), "Done in %.1fs -> %s | CDO defaults: %u sinif / %u uyelik",
                 secs, outDir.string().c_str(),
                 (unsigned)cdoClassCount, (unsigned)cdoMemberCount);
    } else {
        snprintf(doneBuf, sizeof(doneBuf), "Done in %.1fs -> %s", secs, outDir.string().c_str());
    }
    Log::Banner(doneBuf);
    return 0;
}
