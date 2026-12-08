// ============================================================================
// DumperPro - telemetry_harness.cpp
//
// Telemetry modulu unit testleri (B-3, 0.7.7). Kernel yetkisi GEREKMEZ:
// ParseTraceLines / BuildReport / BuildJson saf fonksiyonlardir; Run()
// davranisi yetkisiz konteynerde "temiz basarisizlik" sozlesmesi olarak
// test edilir (ok=false + aciklayan hata; crash/hang yasak - bpf()/tracefs
// sandbox'ta genellikle kapalidir).
//
// Derleme (xref_harness.cpp basligindaki manuel desen):
//   g++ -std=c++20 -O1 -Wall -Wextra -Wno-unused-parameter -Isrc
//       -o build/telemetry_harness tests/telemetry_harness.cpp
//       src/telemetry/Telemetry.cpp
//   ./build/telemetry_harness
// Cikis kodu: 0 = PASS, 1 = hata
// ============================================================================

#include "../src/telemetry/Telemetry.h"

#include <cstdio>
#include <string>
#include <vector>

using namespace dumper;
using namespace dumper::telemetry;

static int gTotal = 0, gFail = 0;

static void CheckTrue(bool cond, const std::string& label) {
    gTotal++;
    if (cond) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s\n", label.c_str()); }
}

static void CheckEq(i64 got, i64 want, const std::string& label) {
    gTotal++;
    if (got == want) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (got %lld, want %lld)\n", label.c_str(),
                          (long long)got, (long long)want); }
}

static void CheckStr(const std::string& got, const std::string& needle, const std::string& label) {
    gTotal++;
    if (got.find(needle) != std::string::npos) { printf("[PASS] %s\n", label.c_str()); }
    else { gFail++; printf("[FAIL] %s (aranan: \"%s\" yok)\n", label.c_str(), needle.c_str()); }
}

int main() {
    // =========================================================================
    printf("== 1) ParseTraceLines: trace_pipe satir formatlari ==\n");
    // =========================================================================
    {
        std::vector<std::string> lines = {
            // klasik ftrace kprobe satiri (comm-pid [cpu] flags ts: event: (...))
            "            <idle>-0     [004] d..1  1234.567890: dp_telm_1: (do_sys_open+0x0/0x20) arg0=0x0 arg1=0x7ffd",
            // farkli event
            "              cat-5322  [003] d..1  3142.342342: dp_telm_2: (vfs_write+0x0/0x40) arg1=0x1",
            // tireli comm (son '-' pid ayiracidir)
            "  agent-ctx-123  [000] d..2     9.876543: dp_telm_1: (do_sys_open+0x10/0x20) arg0=0x3",
            // common_pid= bagimsiz alani (header yok)
            "dp_telm_3: (vfs_write+0x0/0x40) common_pid=321 arg1=0x1",
            // bos / bosluk satirlari sayilmaz
            "",
            "   ",
            // bozuk satirlar unparsed'a duser
            "total garbage without event",
            "dp_telm_9 (missing colon separator)",
        };
        const TraceLineStats st = ParseTraceLines(lines);
        CheckEq((i64)st.hits.size(), 3, "parse: 3 farkli event adi");
        CheckEq((i64)st.hits.count("dp_telm_1") ? (i64)st.hits.at("dp_telm_1") : -1, 2,
                "parse: dp_telm_1 hit=2");
        CheckEq((i64)st.hits.count("dp_telm_2") ? (i64)st.hits.at("dp_telm_2") : -1, 1,
                "parse: dp_telm_2 hit=1");
        CheckEq((i64)st.hits.count("dp_telm_3") ? (i64)st.hits.at("dp_telm_3") : -1, 1,
                "parse: dp_telm_3 hit=1");
        CheckEq((i64)st.unparsed, 2, "parse: 2 bozuk satir unparsed");
        CheckEq((i64)st.pids.count("dp_telm_1") ? (i64)st.pids.at("dp_telm_1").size() : -1, 2,
                "parse: dp_telm_1 pid kumesi 2 kisilik");
        CheckTrue(st.pids.count("dp_telm_1") && st.pids.at("dp_telm_1").count(0) &&
                  st.pids.at("dp_telm_1").count(123),
                  "parse: dp_telm_1 pidleri {0,123} (idle=0, agent-ctx=123)");
        CheckTrue(st.pids.count("dp_telm_2") && st.pids.at("dp_telm_2").count(5322),
                  "parse: dp_telm_2 pid 5322");
        CheckTrue(st.pids.count("dp_telm_3") && st.pids.at("dp_telm_3").count(321),
                  "parse: dp_telm_3 common_pid=321 (header'siz satir)");
    }

    // =========================================================================
    printf("== 2) UAPI sabitleri (Telemetry.h static_assert'lerin calisma-zamani aynasi) ==\n");
    // =========================================================================
    {
        CheckEq((i64)kOpMov64Imm, 0xB7, "uapi: mov64 imm 0xB7");
        CheckEq((i64)kOpMov64Reg, 0xBF, "uapi: mov64 reg 0xBF");
        CheckEq((i64)kOpAdd64Imm, 0x07, "uapi: add64 imm 0x07");
        CheckEq((i64)kOpJeqImm,   0x15, "uapi: jeq imm 0x15");
        CheckEq((i64)kOpJa,       0x05, "uapi: ja 0x05");
        CheckEq((i64)kOpExit,     0x95, "uapi: exit 0x95");
        CheckEq((i64)kOpCall,     0x85, "uapi: call 0x85");
        CheckEq((i64)kOpStImm32,  0x62, "uapi: st imm32 0x62");
        CheckEq((i64)kOpXaddW,    0xC3, "uapi: xadd w 0xC3");
        CheckEq((i64)kOpLdImm64,  0x18, "uapi: ld_imm64 0x18");
        CheckEq((i64)kPerfEventIocEnable, 0x2400, "uapi: PERF_EVENT_IOC_ENABLE 0x2400");
        CheckEq((i64)kPerfEventIocDisable, 0x2401, "uapi: PERF_EVENT_IOC_DISABLE 0x2401");
        CheckEq((i64)kPerfEventIocSetBpf, 0x40042408, "uapi: SET_BPF 0x40042408 (x86-64 _IOW)");
        CheckEq((i64)sizeof(BpfInsn), 8, "uapi: bpf_insn 8 bayt");
        CheckEq((i64)sizeof(PerfEventAttrMin), 64, "uapi: perf_event_attr VER0 64 bayt");
    }

    // =========================================================================
    printf("== 3) BuildReport: satirlar + toplamlar ==\n");
    // =========================================================================
    std::string report;
    {
        TelemetryResult r;
        r.ok = true;
        r.backend = "eBPF(kprobe)";
        r.durationMs = 2000;
        r.bpfAvailable = true;
        r.tracefsWritable = false;
        ProbeStat p1;
        p1.name = "dp_telm_1";
        p1.symbol = "__x64_sys_openat";
        p1.hits = 7;
        p1.attached = true;
        p1.note = "attached via perf tracepoint + BPF counting prog (4 cpus)";
        ProbeStat p2;
        p2.name = "dp_telm_2";
        p2.symbol = "do_sys_open+0x10";
        p2.attached = false;
        p2.note = "cannot create kprobe event";
        r.probes = {p1, p2};
        r.totalEvents = 7;
        r.droppedEstimate = 3;
        r.warnings.push_back("symbol 'do_sys_open' not found in /proc/kallsyms");

        report = BuildReport(r, "DumperPro - Kprobe Telemetri");
        CheckStr(report, "DumperPro - Kprobe Telemetri", "report: baslik");
        CheckStr(report, "KPROBE TELEMETRY REPORT", "report: rapor etiketi");
        CheckStr(report, "Backend      : eBPF(kprobe)", "report: backend satiri");
        CheckStr(report, "Capabilities : bpf=yes tracefs=no", "report: capability satiri");
        CheckStr(report, "__x64_sys_openat", "report: sembol satiri");
        CheckStr(report, "dp_telm_1", "report: probe ad satiri");
        CheckStr(report, "Total events    : 7", "report: total events");
        CheckStr(report, "Drops (est.)    : 3", "report: drops satiri");
        CheckStr(report, "Attached probes : 1/2", "report: attached sayaci");
        CheckStr(report, "Summary: backend eBPF(kprobe) | 7 events in 2.0s | drops 3 | attached 1/2",
                 "report: summary satiri");
        CheckStr(report, "symbol 'do_sys_open' not found in /proc/kallsyms", "report: uyari listesi");
        // per-sec: 7 hit / 2.0s = 3.5
        CheckStr(report, "3.5", "report: per-sec degeri (7/2.0s)");
    }

    // =========================================================================
    printf("== 4) BuildJson: alan adlari + sayilar ==\n");
    // =========================================================================
    {
        TelemetryResult r;
        r.ok = true;
        r.backend = "tracefs-kprobe";
        r.durationMs = 1500;
        r.bpfAvailable = false;
        r.tracefsWritable = true;
        ProbeStat p1;
        p1.name = "dp_telm_1";
        p1.symbol = "__x64_sys_openat";
        p1.hits = 42;
        p1.attached = true;
        r.probes = {p1};
        r.totalEvents = 42;
        r.droppedEstimate = 0;
        r.warnings.push_back("quote\\backslash test");

        const std::string json = BuildJson(r, "DumperPro - Kprobe Telemetri");
        // sondaki \n rapor dosyasi yazimina uygun; son gorunur karakter '}' olmali
        {
            std::string t = json;
            while (!t.empty() && (t.back() == '\n' || t.back() == '\r' || t.back() == ' '))
                t.pop_back();
            CheckTrue(t.front() == '{' && t.back() == '}', "json: {} sarimi");
        }
        CheckStr(json, "\"backend\": \"tracefs-kprobe\"", "json: backend alani");
        CheckStr(json, "\"duration_ms\": 1500", "json: duration_ms alani");
        CheckStr(json, "\"bpf_available\": false", "json: bpf_available alani");
        CheckStr(json, "\"tracefs_writable\": true", "json: tracefs_writable alani");
        CheckStr(json, "\"name\": \"dp_telm_1\"", "json: probe.name alani");
        CheckStr(json, "\"symbol\": \"__x64_sys_openat\"", "json: probe.symbol alani");
        CheckStr(json, "\"hits\": 42", "json: probe.hits sayisi");
        CheckStr(json, "\"per_sec\": 28", "json: probe.per_sec (42/1.5s)");
        CheckStr(json, "\"total_events\": 42", "json: total_events alani");
        CheckStr(json, "\"dropped_estimate\": 0", "json: dropped_estimate alani");
        CheckStr(json, "\"warnings\": [\"quote\\\\backslash test\"]", "json: warnings + escape");
        CheckTrue(json.find("error") == std::string::npos, "json: ok=true iken error yok");
    }

    // =========================================================================
    printf("== 5) Run() sozlesmesi: yetkisiz konteynerde temiz basarisizlik / zarif calisma ==\n");
    // =========================================================================
    {
        // Auto: bpf() dene -> tracefs'e dus -> ikisi de yoksa aciklayan hata.
        TelemetryOptions opt;
        KprobeSpec sp;
        sp.symbol = "__x64_sys_openat";
        opt.probes = {sp};
        opt.mode = TelemetryMode::Auto;
        opt.durationMs = 100;

        TelemetryResult out;
        const bool ok = Run(opt, out);
        CheckTrue(out.probes.size() == 1, "run: probe listesi korunur");
        CheckTrue(out.durationMs >= 1, "run: durationMs >= 1");
        if (ok) {
            // imkansiza yakin ama makine yetkili olabilir
            CheckTrue(out.totalEvents == out.probes[0].hits || out.totalEvents == 0,
                      "run(ok): total_events == probe.hits");
            CheckTrue(!out.backend.empty(), "run(ok): backend etiketi dolu");
            printf("[INFO] Run() basarili oldu (yetkili ortam): backend=%s events=%zu\n",
                   out.backend.c_str(), out.totalEvents);
        } else {
            CheckTrue(!out.error.empty(), "run(!ok): hata metni bos degil");
            CheckTrue(!out.backend.empty(), "run(!ok): backend etiketi dolu");
            const bool hintish = out.error.find("CAP_BPF") != std::string::npos ||
                                 out.error.find("root") != std::string::npos ||
                                 out.error.find("bpf") != std::string::npos ||
                                 out.error.find("tracefs") != std::string::npos ||
                                 out.error.find("Linux") != std::string::npos;
            CheckTrue(hintish, "run(!ok): hata ipucu icerir (CAP_BPF/root/bpf/tracefs)");
            printf("[INFO] Run() temiz reddetti: backend=%s bpf=%d tracefs=%d\n",
                   out.backend.c_str(), (int)out.bpfAvailable, (int)out.tracefsWritable);
        }

        // Tracefs acik modu: tracefs yazilabilir degilse aciklayan hata (zarif)
        TelemetryOptions opt2;
        opt2.probes = {sp};
        opt2.mode = TelemetryMode::Tracefs;
        opt2.durationMs = 100;
        TelemetryResult out2;
        const bool ok2 = Run(opt2, out2);
        CheckTrue(!out2.backend.empty(), "run(tracefs): backend etiketi dolu");
        if (!ok2) CheckTrue(!out2.error.empty(), "run(tracefs,!ok): hata metni bos degil");
        CheckTrue(out2.durationMs >= 1, "run(tracefs): durationMs >= 1");

        // bos probe listesi -> anlamlı hata, crash yok
        TelemetryOptions opt3;
        opt3.mode = TelemetryMode::Auto;
        opt3.durationMs = 10;
        TelemetryResult out3;
        CheckTrue(!Run(opt3, out3) && !out3.error.empty(),
                  "run(bos): probe yok -> temiz hata");
        CheckStr(out3.error, "--kprobe", "run(bos): hata CLI bayragini isaret eder");
    }

    printf("\ntelemetry harness: %d/%d PASS\n", gTotal - gFail, gTotal);
    return gFail ? 1 : 0;
}
