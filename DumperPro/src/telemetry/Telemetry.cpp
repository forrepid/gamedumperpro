// ============================================================================
// DumperPro - Telemetry.cpp
//
// Kprobe/eBPF read-only call-count telemetry (module "telemetry", 0.1.0;
// suggestion-pool item B-3 / CROSSPLATFORM.md 2.1). Pure C++20 + POSIX,
// ZERO external dependencies: linux/bpf.h / perf_event.h / libbpf are never
// included or linked - the minimal UAPI subset lives in Telemetry.h.
//
// Backends (docs/TELEMETRY.md has the research/design notes):
//   1. "tracefs-kprobe": write `p:dp_telm_N <symbol>` into kprobe_events,
//      enable, poll+read trace_pipe on a reader thread, aggregate with
//      ParseTraceLines, disable + best-effort cleanup (`-:dp_telm_N`).
//      Needs root / writable tracefs (kernel 4.x+).
//   2. "eBPF(kprobe)": tiny BPF_MAP_TYPE_ARRAY map + hand-assembled
//      counting program (map_lookup_elem -> BPF_XADD or map_update_elem
//      init; NO argument reads -> verifier-safe) loaded via bpf(BPF_PROG_
//      LOAD, prog_type=KPROBE, license="GPL"). Attach per probe: create the
//      kprobe event via tracefs (needed for the event id), read
//      events/kprobes/<name>/id, perf_event_open(PERF_TYPE_TRACEPOINT, id)
//      per CPU, ioctl(PERF_EVENT_IOC_SET_BPF, prog_fd) + ENABLE, sleep,
//      DISABLE, read() perf counters, map-lookup the BPF counter; the
//      difference is the drop estimate. Needs CAP_BPF/CAP_SYS_ADMIN (or
//      unprivileged bpf enabled; kernel 5.x+).
//
// Scope: counters only. Nothing in the BPF program reads target memory or
// arguments - this is NOT an anti-cheat bypass (CAPABILITIES.md section 3).
// ============================================================================
#include "telemetry/Telemetry.h"

#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <chrono>
#include <atomic>
#include <thread>

#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/ioctl.h>
#endif

namespace dumper {
namespace telemetry {

// ---------------------------------------------------------------------------
// Pure helpers (platform independent)
// ---------------------------------------------------------------------------

namespace {

inline bool IsSpaceChar(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

inline std::string Trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && IsSpaceChar(s[b])) b++;
    while (e > b && IsSpaceChar(s[e - 1])) e--;
    return s.substr(b, e - b);
}

inline std::string JsonEsc(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if ((u8)c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); o += b; }
                else o += c;
        }
    }
    return o;
}

inline std::string ErrText(int e) {
    // strerror is fine here: backend paths run outside reader threads
    return std::string(strerror(e));
}

} // namespace

TraceLineStats ParseTraceLines(const std::vector<std::string>& lines) {
    TraceLineStats st;
    for (const std::string& line : lines) {
        bool blank = true;
        for (char c : line) { if (!IsSpaceChar(c)) { blank = false; break; } }
        if (blank) continue;   // trace_pipe separator lines are ignored

        // ftrace kprobe line shape:
        //   comm-pid [cpu] flags timestamp: event_name: (sym+off/size) args...
        // The event name is the non-space token ending right before " ("
        // with a ':' separator (the second colon of the line).
        const size_t lparen = line.find('(');
        if (lparen == std::string::npos) { st.unparsed++; continue; }

        size_t e = lparen;
        while (e > 0 && IsSpaceChar(line[e - 1])) e--;
        if (e == 0 || line[e - 1] != ':') { st.unparsed++; continue; }

        size_t b = e - 1;                       // at the ':' after the name
        while (b > 0 && !IsSpaceChar(line[b - 1])) b--;
        const std::string name = line.substr(b, (e - 1) - b);
        if (name.empty()) { st.unparsed++; continue; }

        // pid: common_pid=NNN argument wins, else classic "comm-pid [cpu]" header
        i64 pid = -1;
        const size_t cp = line.find("common_pid=");
        if (cp != std::string::npos)
            pid = std::strtoll(line.c_str() + cp + 11, nullptr, 10);  // skip "common_pid="
        if (pid < 0) {
            const size_t br = line.find('[');
            if (br != std::string::npos && br > 0) {
                const size_t dash = line.rfind('-', br);
                if (dash != std::string::npos)
                    pid = std::strtoll(line.c_str() + dash + 1, nullptr, 10);
            }
        }

        st.hits[name]++;
        if (pid >= 0) st.pids[name].insert(pid);
    }
    return st;
}

std::string BuildReport(const TelemetryResult& r, const std::string& title) {
    std::string L;
    auto line = [&](const std::string& s) { L += s; L += '\n'; };
    char buf[256];

    line(title);
    line("KPROBE TELEMETRY REPORT");
    snprintf(buf, sizeof(buf), "Backend      : %s", r.backend.c_str()); line(buf);
    snprintf(buf, sizeof(buf), "Capabilities : bpf=%s tracefs=%s",
             r.bpfAvailable ? "yes" : "no", r.tracefsWritable ? "yes" : "no");
    line(buf);
    snprintf(buf, sizeof(buf), "Duration     : %ld ms", r.durationMs); line(buf);

    line("");
    line("---- probes ----");
    snprintf(buf, sizeof(buf), "%-12s %-30s %8s  %10s  %s",
             "NAME", "SYMBOL", "HITS", "PER-SEC", "NOTE");
    line(buf);
    for (const ProbeStat& p : r.probes) {
        const double secs = r.durationMs > 0 ? (double)r.durationMs / 1000.0 : 0.0;
        const double perSec = secs > 0 ? (double)p.hits / secs : 0.0;
        snprintf(buf, sizeof(buf), "%-12s %-30s %8zu  %10.1f  %s",
                 p.name.c_str(), p.symbol.c_str(), p.hits, perSec,
                 p.attached ? p.note.c_str() : (p.note.empty() ? "not attached" : p.note.c_str()));
        line(buf);
    }

    line("");
    line("---- totals ----");
    size_t attached = 0;
    for (const ProbeStat& p : r.probes) if (p.attached) attached++;
    snprintf(buf, sizeof(buf), "Total events    : %zu", r.totalEvents); line(buf);
    snprintf(buf, sizeof(buf), "Drops (est.)    : %zu", r.droppedEstimate); line(buf);
    snprintf(buf, sizeof(buf), "Attached probes : %zu/%zu", attached, r.probes.size()); line(buf);

    if (!r.warnings.empty()) {
        line("");
        line("Warnings:");
        for (const std::string& w : r.warnings) line("  - " + w);
    }

    line("");
    const double secs = r.durationMs > 0 ? (double)r.durationMs / 1000.0 : 0.0;
    snprintf(buf, sizeof(buf), "Summary: backend %s | %zu events in %.1fs | drops %zu | attached %zu/%zu",
             r.backend.c_str(), r.totalEvents, secs, r.droppedEstimate,
             attached, r.probes.size());
    line(buf);
    return L;
}

std::string BuildJson(const TelemetryResult& r, const std::string& title) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"title\": \"" << JsonEsc(title) << "\",\n";
    o << "  \"ok\": " << (r.ok ? "true" : "false") << ",\n";
    if (!r.ok) o << "  \"error\": \"" << JsonEsc(r.error) << "\",\n";
    o << "  \"backend\": \"" << JsonEsc(r.backend) << "\",\n";
    o << "  \"duration_ms\": " << r.durationMs << ",\n";
    o << "  \"bpf_available\": " << (r.bpfAvailable ? "true" : "false") << ",\n";
    o << "  \"tracefs_writable\": " << (r.tracefsWritable ? "true" : "false") << ",\n";
    o << "  \"probes\": [\n";
    for (size_t i = 0; i < r.probes.size(); i++) {
        const ProbeStat& p = r.probes[i];
        const double secs = r.durationMs > 0 ? (double)r.durationMs / 1000.0 : 0.0;
        const double perSec = secs > 0 ? (double)p.hits / secs : 0.0;
        o << "    {\"name\": \"" << JsonEsc(p.name)
          << "\", \"symbol\": \"" << JsonEsc(p.symbol)
          << "\", \"hits\": " << p.hits
          << ", \"per_sec\": " << perSec
          << ", \"attached\": " << (p.attached ? "true" : "false") << "}"
          << (i + 1 < r.probes.size() ? "," : "") << "\n";
    }
    o << "  ],\n";
    o << "  \"total_events\": " << r.totalEvents << ",\n";
    o << "  \"dropped_estimate\": " << r.droppedEstimate << ",\n";
    o << "  \"warnings\": [";
    for (size_t i = 0; i < r.warnings.size(); i++)
        o << (i ? ", " : "") << "\"" << JsonEsc(r.warnings[i]) << "\"";
    o << "]\n";
    o << "}\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// Linux implementation
// ---------------------------------------------------------------------------
#if defined(__linux__)

namespace {

// RAII fd closer
struct FdGuard {
    int fd = -1;
    FdGuard() = default;
    explicit FdGuard(int f) : fd(f) {}
    ~FdGuard() { if (fd >= 0) ::close(fd); }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
};

// bpf() syscall wrapper. The kernel-side union bpf_attr is larger than the
// subset defined above; libbpf passes the full zeroed union and the kernel
// validates only the tail. To be byte-safe across kernel versions we pass a
// fully zeroed 128-byte buffer with the typed subset copied at the head
// (tail bytes beyond the kernel's expected size are checked to be zero -
// they are, which is exactly what bpf_check_uarg_tail_zero wants).
long BpfCall(int cmd, const BpfAttr& typed) {
    u64 raw[16] = {};                       // 128 zeroed bytes
    static_assert(sizeof(typed) <= sizeof(raw), "BpfAttr subset too large");
    memcpy(raw, &typed, sizeof(typed));
    return ::syscall(SYS_bpf, cmd, raw, (unsigned)sizeof(raw));
}

// LINUX_VERSION_CODE derived from uname (bcc/libbpf do the same for kprobes)
u32 KernelVersionCode() {
    struct utsname un;
    if (::uname(&un) != 0) return 0;
    unsigned a = 0, b = 0, c = 0;
    if (sscanf(un.release, "%u.%u.%u", &a, &b, &c) != 3) return 0;
    return (u32)((a << 16) | (b << 8) | c);
}

// perf_event_open(struct perf_event_attr*, pid, cpu, group_fd, flags)
int PerfEventOpen(const PerfEventAttrMin& attr, pid_t pid, int cpu,
                  int groupFd, unsigned long flags) {
    return (int)::syscall(SYS_perf_event_open, &attr, (long)pid, cpu,
                          groupFd, flags);
}

// ---------------------------------------------------------------------------
// tracefs helpers (shared by both backends: eBPF attach also needs tracefs
// to create the kprobe event and read its id)
// ---------------------------------------------------------------------------

// returns true when kprobe_events is writable; fills dir with the best
// candidate either way (first mount, or the first existing one, so error
// messages always name a concrete path)
bool FindTracefs(std::string& dir, bool& writable) {
    const char* cands[2] = { "/sys/kernel/tracing", "/sys/kernel/debug/tracing" };
    dir = cands[0];
    writable = false;
    for (const char* c : cands) {
        const std::string ke = std::string(c) + "/kprobe_events";
        if (::access(ke.c_str(), W_OK) == 0) { dir = c; writable = true; return true; }
        if (::access(c, F_OK) == 0) dir = c;
    }
    return false;
}

// write a sysfs/tracefs control file; returns 0 or the errno
int WriteSysFile(const std::string& path, const std::string& content) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    ssize_t w = ::write(fd, content.data(), content.size());
    int e = errno;
    ::close(fd);
    if (w != (ssize_t)content.size()) return (w < 0) ? e : EIO;
    return 0;
}

// read a (small) sysfs/tracefs file; trims the trailing newline
bool ReadSysFile(const std::string& path, std::string& out) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    FdGuard g(fd);
    char buf[256];
    ssize_t n;
    out.clear();
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) out.append(buf, (size_t)n);
    if (n < 0) return false;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' '))
        out.pop_back();
    return true;
}

// create the kprobe event `p:<name> <symbol>` (leftover events from a
// previous crashed run are removed first). Returns 0 or errno.
int CreateKprobeEvent(const std::string& dir, const std::string& name,
                      const std::string& symbol) {
    const std::string ke = dir + "/kprobe_events";
    WriteSysFile(ke, "-:" + name);          // best-effort leftover cleanup
    return WriteSysFile(ke, "p:" + name + " " + symbol);
}

// remove the event (`-:<name>`); best-effort
bool RemoveKprobeEvent(const std::string& dir, const std::string& name) {
    return WriteSysFile(dir + "/kprobe_events", "-:" + name) == 0;
}

// best-effort symbol validation against /proc/kallsyms (never fails the run;
// kptr_restrict may hide names)
void ValidateSymbols(const std::vector<KprobeSpec>& probes,
                     std::vector<std::string>& warnings) {
    std::ifstream in("/proc/kallsyms");
    if (!in.good()) {
        warnings.push_back("cannot read /proc/kallsyms (kptr_restrict?); "
                           "symbol names are attempted unvalidated");
        return;
    }
    std::set<std::string> names;
    std::string ln;
    size_t cap = 0;
    while (std::getline(in, ln)) {
        const size_t s1 = ln.find(' ');
        if (s1 == std::string::npos) continue;
        const size_t s2 = ln.find(' ', s1 + 1);
        if (s2 == std::string::npos) continue;
        const size_t s3 = ln.find(' ', s2 + 1);
        names.insert(s3 == std::string::npos ? ln.substr(s2 + 1) : ln.substr(s2 + 1, s3 - s2 - 1));
        if (++cap > 4000000u) break;
    }
    for (const KprobeSpec& p : probes) {
        std::string base = p.symbol;
        const size_t plus = base.find('+');
        if (plus != std::string::npos) base = base.substr(0, plus);
        if (!base.empty() && names.find(base) == names.end())
            warnings.push_back("symbol '" + base + "' not found in /proc/kallsyms "
                               "(kptr_restrict or module-local?); attempting anyway");
    }
}

// /sys/devices/system/cpu/online -> cpu ids ("0-3,8" style), capped
std::vector<int> ListCpus(size_t cap, bool& truncated) {
    std::vector<int> out;
    std::string s;
    if (ReadSysFile("/sys/devices/system/cpu/online", s) && !s.empty()) {
        size_t i = 0;
        while (i < s.size() && out.size() < cap) {
            size_t j = i;
            while (j < s.size() && s[j] != ',') j++;
            const std::string seg = s.substr(i, j - i);
            const size_t dash = seg.find('-');
            if (dash == std::string::npos) {
                out.push_back(std::atoi(seg.c_str()));
            } else {
                const int lo = std::atoi(seg.substr(0, dash).c_str());
                const int hi = std::atoi(seg.substr(dash + 1).c_str());
                for (int c = lo; c <= hi && out.size() < cap; c++) out.push_back(c);
            }
            i = j + 1;
        }
        truncated = out.size() >= cap;
    }
    if (out.empty()) {
        const int n = (int)sysconf(_SC_NPROCESSORS_ONLN);
        for (int c = 0; c < n && (size_t)c < cap; c++) out.push_back(c);
        truncated = n > (int)cap;
    }
    return out;
}

// ---------------------------------------------------------------------------
// eBPF counting program (hand-assembled, ~22 insn slots incl. ld_imm64 tail)
//
//   0  st  *(u32*)(r10-4) = 0            ; key = 0 on stack
//   1  ld_imm64 r6 = map_fd              ; BPF_PSEUDO_MAP_FD (2 slots)
//   3  mov64 r1, r6                      ; lookup: arg1 = map fd
//   4  mov64 r2, r10
//   5  add64 imm r2, -4                  ; arg2 = &key
//   6  call map_lookup_elem              ; r0 = value ptr or NULL
//   7  jeq imm r0, 0 -> +3               ; miss -> 11
//   8  mov64 imm r2, 1
//   9  xadd *(u32*)(r0+0) += r2          ; hit: counter++ (atomic)
//  10  ja -> +9                          ; -> 20
//  11  st  *(u32*)(r10-8)  = 0           ; miss: value (u64 LE) = 1
//  12  st  *(u32*)(r10-12) = 1
//  13  mov64 r1, r6                      ; update: arg1 = map fd (saved)
//  14  mov64 r2, r10
//  15  add64 imm r2, -4                  ; arg2 = &key
//  16  mov64 r3, r10
//  17  add64 imm r3, -12                 ; arg3 = &value
//  18  mov64 imm r4, 0                   ; arg4 = flags
//  19  call map_update_elem
//  20  mov64 imm r0, 0
//  21  exit
//
// Verifier-safe: no ctx dereference, no argument/memory reads, GPL-only
// helpers are map functions (GPL-compatible) -> license "GPL".
// ---------------------------------------------------------------------------
std::vector<BpfInsn> AssembleCountProg(int mapFd) {
    std::vector<BpfInsn> p;
    p.reserve(22);
    auto emit = [&](u8 code, u8 dst, u8 src, i16 off, i32 imm) {
        BpfInsn i{};
        i.code = code;
        i.regs = (u8)(((src & 0x0F) << 4) | (dst & 0x0F));
        i.off = off;
        i.imm = imm;
        p.push_back(i);
    };
    emit(kOpStImm32, 10, 0, -4, 0);                  // 0  key = 0
    {   // 1-2  ld_imm64 r6 = map fd (16-byte record, src=BPF_PSEUDO_MAP_FD)
        BpfInsn a{}, b{};
        a.code = kOpLdImm64;
        a.regs = (u8)((kBpfPseudoMapFd << 4) | 6);
        a.off = 0;
        a.imm = mapFd;
        b.code = 0; b.regs = 0; b.off = 0; b.imm = 0;
        p.push_back(a); p.push_back(b);
    }
    emit(kOpMov64Reg, 1, 6, 0, 0);                   // 3  r1 = map fd
    emit(kOpMov64Reg, 2, 10, 0, 0);                  // 4  r2 = fp
    emit(kOpAdd64Imm, 2, 0, 0, -4);                  // 5  &key
    emit(kOpCall, 0, 0, 0, (i32)kBpfFuncMapLookupElem);   // 6
    emit(kOpJeqImm, 0, 0, 3, 0);                     // 7  miss -> 11
    emit(kOpMov64Imm, 2, 0, 0, 1);                   // 8  r2 = 1
    emit(kOpXaddW, 0, 2, 0, 0);                      // 9  *(u32*)(r0+0) += r2
    emit(kOpJa, 0, 0, 9, 0);                         // 10 -> 20
    emit(kOpStImm32, 10, 0, -8, 0);                  // 11 value hi = 0
    emit(kOpStImm32, 10, 0, -12, 1);                 // 12 value lo = 1
    emit(kOpMov64Reg, 1, 6, 0, 0);                   // 13 r1 = map fd
    emit(kOpMov64Reg, 2, 10, 0, 0);                  // 14 r2 = fp
    emit(kOpAdd64Imm, 2, 0, 0, -4);                  // 15 &key
    emit(kOpMov64Reg, 3, 10, 0, 0);                  // 16 r3 = fp
    emit(kOpAdd64Imm, 3, 0, 0, -12);                 // 17 &value
    emit(kOpMov64Imm, 4, 0, 0, 0);                   // 18 flags = 0
    emit(kOpCall, 0, 0, 0, (i32)kBpfFuncMapUpdateElem);   // 19
    emit(kOpMov64Imm, 0, 0, 0, 0);                   // 20 r0 = 0
    emit(kOpExit, 0, 0, 0, 0);                       // 21 exit
    return p;
}

// tiny array map as the bpf() capability probe (fast; closed immediately)
bool ProbeBpf(std::string& why) {
    BpfAttr a{};
    a.map_create.map_type   = kBpfMapTypeArray;
    a.map_create.key_size   = 4;
    a.map_create.value_size = 8;
    a.map_create.max_entries = 1;
    a.map_create.map_flags  = 0;
    long fd = BpfCall(kBPFCmdMapCreate, a);
    if (fd >= 0) { ::close(fd); return true; }
    why = ErrText(errno);
    return false;
}

// load the counting program; on failure retries with the verifier log to
// produce an actionable error string
int LoadCountProg(const std::vector<BpfInsn>& insns, std::string& err) {
    BpfAttr a{};
    a.prog_load.prog_type    = kBpfProgTypeKprobe;
    a.prog_load.insn_cnt     = (u32)insns.size();
    a.prog_load.insns        = (void*)insns.data();
    a.prog_load.license      = "GPL";
    a.prog_load.log_level    = 0;
    a.prog_load.log_size     = 0;
    a.prog_load.log_buf      = nullptr;
    a.prog_load.kern_version = KernelVersionCode();
    long fd = BpfCall(kBPFCmdProgLoad, a);
    if (fd >= 0) return (int)fd;

    const int e = errno;
    char log[8192];
    memset(log, 0, sizeof(log));
    BpfAttr b{};
    b.prog_load.prog_type    = kBpfProgTypeKprobe;
    b.prog_load.insn_cnt     = (u32)insns.size();
    b.prog_load.insns        = (void*)insns.data();
    b.prog_load.license      = "GPL";
    b.prog_load.log_level    = 1;
    b.prog_load.log_size     = sizeof(log);
    b.prog_load.log_buf      = log;
    b.prog_load.kern_version = a.prog_load.kern_version;
    BpfCall(kBPFCmdProgLoad, b);                    // best-effort log fetch

    err = "bpf(BPF_PROG_LOAD) failed: " + ErrText(e);
    if (e == EPERM)
        err += " (unprivileged bpf() disabled or CAP_BPF/CAP_SYS_ADMIN missing)";
    // first meaningful verifier line
    std::istringstream ls(log);
    std::string ln;
    while (std::getline(ls, ln)) {
        ln = Trim(ln);
        if (!ln.empty() && ln.find("permission") == std::string::npos) {
            err += "; verifier: " + ln;
            break;
        }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// eBPF backend: all probes attach first (map + counting prog + per-CPU perf
// tracepoint events wired with PERF_EVENT_IOC_SET_BPF), ONE capture window,
// then disable + read totals + map lookups
// ---------------------------------------------------------------------------
namespace {

struct BpfProbeCtx {
    int      mapFd = -1;        // counting map (1 x u64)
    int      progFd = -1;       // counting program bound to mapFd
    std::vector<int> perfFds;   // per-CPU tracepoint events
    bool     eventCreated = false;
};

void CloseBpfProbeCtx(BpfProbeCtx& c) {
    for (int fd : c.perfFds)
        if (fd >= 0) ::ioctl(fd, kPerfEventIocDisable, 0);
    for (int fd : c.perfFds)
        if (fd >= 0) ::close(fd);
    c.perfFds.clear();
    if (c.progFd >= 0) ::close(c.progFd);
    c.progFd = -1;
    if (c.mapFd >= 0) ::close(c.mapFd);
    c.mapFd = -1;
}

} // namespace

bool RunBpf(const TelemetryOptions& opt, TelemetryResult& out) {
    out.backend = "eBPF(kprobe)";

    std::string dir;
    bool wr = false;
    FindTracefs(dir, wr);                 // needed for the kprobe event id
    if (!wr) {
        out.error = "eBPF attach needs tracefs to create the kprobe event, but "
                    "kprobe_events is not writable (" + dir +
                    "); run as root (CAP_BPF alone is not enough for tracefs)";
        return false;
    }

    bool cpuTrunc = false;
    const std::vector<int> cpus = ListCpus(128, cpuTrunc);
    if (cpuTrunc)
        out.warnings.push_back("cpu list truncated to the first 128 cpus "
                               "(counting covers only those)");

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<BpfProbeCtx> ctxs(out.probes.size());
    std::vector<std::string> perProbeErr;

    // ---- phase A: attach every probe (failures are per-probe) ----
    for (size_t pi = 0; pi < out.probes.size(); pi++) {
        ProbeStat& ps = out.probes[pi];
        BpfProbeCtx& c = ctxs[pi];

        // 1) counting map (1 x u64)
        BpfAttr ma{};
        ma.map_create.map_type   = kBpfMapTypeArray;
        ma.map_create.key_size   = 4;
        ma.map_create.value_size = 8;
        ma.map_create.max_entries = 1;
        ma.map_create.map_flags  = 0;
        const long mapFd = BpfCall(kBPFCmdMapCreate, ma);
        if (mapFd < 0) {
            ps.note = "bpf(BPF_MAP_CREATE) failed: " + ErrText(errno);
            perProbeErr.push_back(ps.name + ": " + ps.note);
            continue;
        }
        c.mapFd = (int)mapFd;

        // 2) counting program bound to this map fd
        const std::vector<BpfInsn> insns = AssembleCountProg(c.mapFd);
        std::string loadErr;
        const int progFd = LoadCountProg(insns, loadErr);
        if (progFd < 0) {
            ps.note = loadErr;
            perProbeErr.push_back(ps.name + ": " + loadErr);
            continue;
        }
        c.progFd = progFd;

        // 3) kprobe event via tracefs (also gives the tracepoint id)
        const int ce = CreateKprobeEvent(dir, ps.name, ps.symbol);
        if (ce != 0) {
            ps.note = "cannot create kprobe event '" + ps.name + "': " + ErrText(ce) +
                      (ce == ENOENT || ce == EINVAL
                       ? " [check /proc/kallsyms symbol name (kptr_restrict may hide "
                         "it); try symbol+offset]"
                       : "");
            perProbeErr.push_back(ps.name + ": " + ps.note);
            continue;
        }
        c.eventCreated = true;

        // 4) tracepoint id -> per-CPU perf events -> SET_BPF -> ENABLE
        std::string idStr;
        if (!ReadSysFile(dir + "/events/kprobes/" + ps.name + "/id", idStr)) {
            ps.note = "cannot read event id (" + dir + "/events/kprobes/" +
                      ps.name + "/id)";
            perProbeErr.push_back(ps.name + ": " + ps.note);
            continue;
        }
        const int id = std::atoi(idStr.c_str());

        bool attached = true;
        std::string attErr;
        for (int cpu : cpus) {
            PerfEventAttrMin pa{};
            pa.type          = kPerfTypeTracepoint;
            pa.size          = (u32)sizeof(PerfEventAttrMin);
            pa.config        = (u32)id;
            pa.sample_period = 0;               // counting-only
            pa.flags         = kPerfAttrDisabled;
            const int pfd = PerfEventOpen(pa, (pid_t)-1, cpu, -1, 0);
            if (pfd < 0) {
                attErr = "perf_event_open(cpu " + std::to_string(cpu) + ") failed: " +
                         ErrText(errno) + " (kernel.perf_event_paranoid / CAP_PERFMON?)";
                attached = false;
                break;
            }
            c.perfFds.push_back(pfd);
            if (::ioctl(pfd, kPerfEventIocSetBpf, (unsigned long)c.progFd) != 0) {
                attErr = "ioctl(PERF_EVENT_IOC_SET_BPF) failed: " + ErrText(errno);
                attached = false;
                break;
            }
            if (::ioctl(pfd, kPerfEventIocEnable, 0) != 0) {
                attErr = "ioctl(PERF_EVENT_IOC_ENABLE) failed: " + ErrText(errno);
                attached = false;
                break;
            }
        }
        if (!attached) {
            ps.note = attErr;
            perProbeErr.push_back(ps.name + ": " + attErr);
            continue;
        }
        ps.attached = true;
        ps.note = "attached via perf tracepoint + BPF counting prog (" +
                  std::to_string(cpus.size()) + " cpus)";
    }

    // ---- phase B: one shared capture window ----
    const bool anyAttached =
        std::any_of(out.probes.begin(), out.probes.end(),
                    [](const ProbeStat& p) { return p.attached; });
    if (anyAttached)
        std::this_thread::sleep_for(std::chrono::milliseconds(opt.durationMs));

    // ---- phase C: disable + read perf totals + map lookups ----
    for (size_t pi = 0; pi < out.probes.size(); pi++) {
        ProbeStat& ps = out.probes[pi];
        BpfProbeCtx& c = ctxs[pi];
        if (!ps.attached) {
            CloseBpfProbeCtx(c);
            if (c.eventCreated) RemoveKprobeEvent(dir, ps.name);
            continue;
        }

        u64 total = 0;
        for (int fd : c.perfFds) {
            ::ioctl(fd, kPerfEventIocDisable, 0);
            u64 v = 0;
            if (::read(fd, &v, sizeof(v)) == (ssize_t)sizeof(v)) total += v;
        }

        u64 counted = 0;
        {
            u32 key = 0;
            BpfAttr la{};
            la.elem.map_fd = (u32)c.mapFd;
            la.elem.key    = &key;
            la.elem.value  = &counted;
            la.elem.flags  = 0;
            if (BpfCall(kBPFCmdMapLookupElem, la) != 0) counted = 0;
        }

        ps.hits = (size_t)counted;
        out.droppedEstimate += (total > counted) ? (size_t)(total - counted) : 0;
        CloseBpfProbeCtx(c);
        RemoveKprobeEvent(dir, ps.name);           // cleanup
    }

    out.durationMs = (long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    for (const std::string& e : perProbeErr)
        out.warnings.push_back(e);
    if (!anyAttached) {
        out.error = perProbeErr.empty()
            ? "no probes requested"
            : "no kprobe could be attached over eBPF (" + perProbeErr.front() + ")";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// tracefs backend: kprobe_events + trace_pipe reader thread
// ---------------------------------------------------------------------------
bool RunTracefs(const TelemetryOptions& opt, TelemetryResult& out) {
    out.backend = "tracefs-kprobe";

    std::string dir;
    bool wr = false;
    if (!FindTracefs(dir, wr) || !wr) {
        out.error = "tracefs not writable (" + dir +
                    "/kprobe_events); kprobe telemetry needs root";
        return false;
    }

    const auto t0 = std::chrono::steady_clock::now();

    // reader thread owns trace_pipe; poll with timeout slices, collect lines
    std::atomic<bool> stop{false};
    std::vector<std::string> lines;
    std::string readerErr;
    std::thread reader([&]() {
        const int fd = ::open((dir + "/trace_pipe").c_str(),
                              O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            readerErr = "cannot open trace_pipe: " + ErrText(errno);
            return;
        }
        FdGuard g(fd);
        std::string pend;
        char chunk[65536];
        while (!stop.load(std::memory_order_relaxed)) {
            struct pollfd p{};
            p.fd = fd;
            p.events = POLLIN;
            const int r = ::poll(&p, 1, 100);       // 100 ms slices
            if (r <= 0) continue;
            const ssize_t n = ::read(fd, chunk, sizeof(chunk));
            if (n <= 0) continue;
            pend.append(chunk, (size_t)n);
            size_t pos;
            while ((pos = pend.find('\n')) != std::string::npos) {
                lines.push_back(pend.substr(0, pos));
                pend.erase(0, pos + 1);
            }
        }
        if (!pend.empty()) lines.push_back(pend);   // flush partial tail
    });

    // create + enable events
    bool anyAttached = false;
    std::vector<std::string> perProbeErr;
    for (ProbeStat& ps : out.probes) {
        const int ce = CreateKprobeEvent(dir, ps.name, ps.symbol);
        if (ce != 0) {
            ps.note = "cannot create kprobe event '" + ps.name + "': " + ErrText(ce) +
                      (ce == ENOENT || ce == EINVAL
                       ? " [check /proc/kallsyms symbol name (kptr_restrict may hide "
                         "it); try symbol+offset]"
                       : "");
            perProbeErr.push_back(ps.name + ": " + ps.note);
            out.warnings.push_back(ps.note);
            continue;
        }
        const int ee = WriteSysFile(dir + "/events/kprobes/" + ps.name + "/enable", "1");
        if (ee != 0) {
            ps.note = "cannot enable event: " + ErrText(ee);
            perProbeErr.push_back(ps.name + ": " + ps.note);
            out.warnings.push_back(ps.note);
            RemoveKprobeEvent(dir, ps.name);
            continue;
        }
        ps.attached = true;
        ps.note = "attached (trace_pipe reader)";
        anyAttached = true;
    }

    if (anyAttached) {
        std::this_thread::sleep_for(std::chrono::milliseconds(opt.durationMs));
    }
    stop.store(true);
    reader.join();

    out.durationMs = (long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    // disable + cleanup (best-effort; leftover event removal is hinted)
    for (ProbeStat& ps : out.probes) {
        if (!ps.attached) continue;
        WriteSysFile(dir + "/events/kprobes/" + ps.name + "/enable", "0");
        if (!RemoveKprobeEvent(dir, ps.name))
            out.warnings.push_back("leftover kprobe event '" + ps.name +
                                   "' could not be removed; remove manually with "
                                   "echo '-:" + ps.name + "' > " + dir + "/kprobe_events");
    }

    if (!readerErr.empty())
        out.warnings.push_back(readerErr);

    if (anyAttached) {
        // aggregate: hit counts land on the matching probe by event name
        const TraceLineStats st = ParseTraceLines(lines);
        for (ProbeStat& ps : out.probes) {
            auto it = st.hits.find(ps.name);
            if (it != st.hits.end()) ps.hits = it->second;
        }
    } else {
        out.error = perProbeErr.empty()
            ? "no kprobe event could be created"
            : "no kprobe could be attached (" + perProbeErr.front() + ")";
        return false;
    }
    return true;
}

} // namespace

bool Run(const TelemetryOptions& opt, TelemetryResult& out) {
    out = TelemetryResult{};
    long dur = opt.durationMs > 0 ? opt.durationMs : 1;
    if (dur > 60000) dur = 60000;
    out.durationMs = dur;

    // probe list -> stats with auto event names dp_telm_<n>
    for (size_t i = 0; i < opt.probes.size(); i++) {
        ProbeStat ps;
        ps.symbol = opt.probes[i].symbol;
        ps.name = !opt.probes[i].name.empty()
            ? opt.probes[i].name
            : ("dp_telm_" + std::to_string(i + 1));
        out.probes.push_back(ps);
    }
    // duplicate event names would fight over one tracefs event
    {
        std::set<std::string> seen;
        for (const ProbeStat& ps : out.probes) {
            if (!seen.insert(ps.name).second) {
                out.backend = "unsupported";
                out.error = "duplicate kprobe event name: " + ps.name;
                return false;
            }
        }
    }
    if (out.probes.empty()) {
        out.backend = "unsupported";
        out.error = "no probes requested (--kprobe <symbol>)";
        return false;
    }

    // ---- capability probe ----
    std::string bpfWhy;
    out.bpfAvailable = ProbeBpf(bpfWhy);
    std::string dir;
    bool wr = false;
    out.tracefsWritable = FindTracefs(dir, wr);
    ValidateSymbols(opt.probes, out.warnings);

    const auto finish = [&]() {
        size_t total = 0;
        for (const ProbeStat& p : out.probes) total += p.hits;
        out.totalEvents = total;
        return out.ok;
    };

    switch (opt.mode) {
        case TelemetryMode::Bpf: {
            if (!out.bpfAvailable) {
                out.backend = "unsupported";
                out.error = "bpf() unavailable: " + bpfWhy +
                            " (CAP_BPF/CAP_SYS_ADMIN required, or enable "
                            "kernel.unprivileged_bpf_disabled=0; kernel 5.x+)";
                return false;
            }
            out.ok = RunBpf(opt, out);
            finish();
            return out.ok;
        }
        case TelemetryMode::Tracefs: {
            if (!out.tracefsWritable) {
                out.backend = "unsupported";
                out.error = "tracefs not writable (" + dir +
                            "/kprobe_events); run as root";
                return false;
            }
            out.ok = RunTracefs(opt, out);
            finish();
            return out.ok;
        }
        case TelemetryMode::Auto:
        default: {
            // auto degradation chain: eBPF -> tracefs -> combined error
            if (out.bpfAvailable) {
                if (RunBpf(opt, out)) { out.ok = true; finish(); return true; }
                out.warnings.push_back("eBPF backend failed: " + out.error +
                                       "; falling back to tracefs");
            }
            if (out.tracefsWritable) {
                const std::string bpfErr = out.error;
                if (RunTracefs(opt, out)) { out.ok = true; finish(); return true; }
                out.warnings.push_back("tracefs backend failed: " + out.error);
                out.error = "no telemetry backend available: eBPF (" + bpfErr +
                            ") and tracefs (" + out.error + ")";
            } else {
                // always a combined explanation: bpf() probe result + tracefs
                // permission reality (both need privileges; containers differ)
                out.error = "no telemetry backend available: eBPF (" + out.error +
                            ") and tracefs is not writable (" + dir +
                            "/kprobe_events). Both need root/CAP_BPF; container "
                            "sandboxes usually disable both.";
            }
            if (out.backend.empty()) out.backend = "unsupported";
            finish();
            return false;
        }
    }
}

#else // !__linux__ - clean unsupported stub (same API, mirrors ProcessReader)

bool Run(const TelemetryOptions& opt, TelemetryResult& out) {
    (void)opt;
    out = TelemetryResult{};
    out.backend = "unsupported";
    out.error = "telemetry requires Linux";
    return false;
}

#endif // __linux__

} // namespace telemetry
} // namespace dumper
