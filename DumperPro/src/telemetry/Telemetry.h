// ============================================================================
// DumperPro - Telemetry.h
//
// Kprobe/eBPF read-only call-count telemetry module ("telemetry", 0.1.0).
//
// Two zero-dependency backends (research/design: docs/TELEMETRY.md):
//   1. tracefs: kprobe_events creation + trace_pipe reader thread
//      (ftrace, kernel 4.x+; needs root / writable tracefs)
//   2. raw eBPF: bpf() syscall with a hand-assembled BPF_PROG_TYPE_KPROBE
//      counting program + BPF_MAP_TYPE_ARRAY map; attach = tracefs kprobe
//      event id + perf_event_open(PERF_TYPE_TRACEPOINT) + ioctl
//      PERF_EVENT_IOC_SET_BPF + ENABLE (the official path without libbpf;
//      kernel 5.x+, CAP_BPF/CAP_SYS_ADMIN or unprivileged bpf)
//
// Scope: COUNTER-ONLY telemetry. No argument/memory reads inside the BPF
// program (verifier-safe, read-only, NOT an anti-cheat bypass; legal note:
// docs/CAPABILITIES.md section 3).
//
// UAPI subset: to stay dependency-free this header defines the minimal
// subset of the kernel UAPI it needs (uapi/linux/bpf.h, uapi/linux/
// perf_event.h, uapi/linux/filter.h) with static_assert size/opcode checks
// referencing the original names. linux/bpf.h / libbpf are NEVER included
// or linked.
//
// CLI: --kprobe <symbol> [+ --kprobe-mode auto|bpf|tracefs --kprobe-ms <n>
//      --kprobe-json <file>]
// ============================================================================
#pragma once
#include "../framework.h"

namespace dumper {
namespace telemetry {

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// one probe request; `name` empty -> auto event name "dp_telm_<n>"
struct KprobeSpec {
    std::string name;    // kprobe event name (tracefs-safe identifier)
    std::string symbol;  // e.g. "__x64_sys_openat" or "do_sys_open+0x10"
};

enum class TelemetryMode { Auto, Bpf, Tracefs };

struct TelemetryOptions {
    std::vector<KprobeSpec> probes;
    long durationMs = 2000;                 // capture window (CLI cap 60000)
    TelemetryMode mode = TelemetryMode::Auto;
};

struct ProbeStat {
    std::string name;      // event name actually used
    std::string symbol;    // requested symbol (+offset passthrough)
    size_t hits = 0;       // counted events in the window
    bool attached = false;
    std::string note;      // backend detail / per-probe error text
};

// backend label written into TelemetryResult::backend
//   "eBPF(kprobe)" | "tracefs-kprobe" | "unsupported"
struct TelemetryResult {
    bool ok = false;
    std::string error;      // non-empty when !ok (always actionable)
    std::string backend;
    long durationMs = 0;    // actual elapsed window (ms)
    std::vector<ProbeStat> probes;
    size_t totalEvents = 0;       // sum of probe hits
    size_t droppedEstimate = 0;   // perf total - bpf counted (eBPF backend)
    bool bpfAvailable = false;    // bpf() syscall probe (tiny map create)
    bool tracefsWritable = false; // kprobe_events writable
    std::vector<std::string> warnings;
};

// aggregated trace_pipe lines (unit-testable, no kernel access needed)
struct TraceLineStats {
    std::map<std::string, size_t> hits;              // event name -> lines
    std::map<std::string, std::set<i64>> pids;       // event name -> pid set
    size_t unparsed = 0;                             // non-blank junk lines
};

// pure helpers (platform independent)
TraceLineStats ParseTraceLines(const std::vector<std::string>& lines);
std::string BuildReport(const TelemetryResult& r, const std::string& title);
std::string BuildJson(const TelemetryResult& r, const std::string& title);

// Linux: real implementation (tracefs / raw bpf()). Other platforms: stub
// that returns ok=false with error "telemetry requires Linux" (same API,
// mirrors ProcessReader.cpp platform gating).
bool Run(const TelemetryOptions& opt, TelemetryResult& out);

// ---------------------------------------------------------------------------
// Minimal kernel UAPI subset (values copied from uapi/linux/bpf.h /
// uapi/linux/perf_event.h; zero includes from <linux/*>)
// ---------------------------------------------------------------------------

// bpf() command ids (uapi/linux/bpf.h enum bpf_cmd)
enum BpfCmd : unsigned {
    kBPFCmdMapCreate       = 0,   // BPF_MAP_CREATE
    kBPFCmdMapLookupElem   = 1,   // BPF_MAP_LOOKUP_ELEM
    kBPFCmdMapUpdateElem   = 2,   // BPF_MAP_UPDATE_ELEM
    kBPFCmdProgLoad        = 5,   // BPF_PROG_LOAD
    kBPFCmdMapGetFdById    = 14   // BPF_MAP_GET_FD_BY_ID (optional, unused)
};

// map / program types (uapi/linux/bpf.h enum bpf_map_type / bpf_prog_type)
enum BpfMapType : unsigned  { kBpfMapTypeArray   = 1 };  // BPF_MAP_TYPE_ARRAY
enum BpfProgType : unsigned { kBpfProgTypeKprobe = 6 };  // BPF_PROG_TYPE_KPROBE

// helper function ids (uapi/linux/bpf.h __BPF_FUNC_MAPPER order)
enum BpfFuncId : unsigned {
    kBpfFuncMapLookupElem     = 1,   // BPF_FUNC_map_lookup_elem
    kBpfFuncMapUpdateElem     = 2,   // BPF_FUNC_map_update_elem
    kBpfFuncGetCurrentPidTgid = 14   // BPF_FUNC_get_current_pid_tgid (optional,
                                     // not needed for counting-only programs)
};

// BPF instruction classes (uapi/linux/filter.h)
inline constexpr u8 kBpfClassLd    = 0x00;  // BPF_LD
inline constexpr u8 kBpfClassLdx   = 0x01;  // BPF_LDX
inline constexpr u8 kBpfClassSt    = 0x02;  // BPF_ST
inline constexpr u8 kBpfClassStx   = 0x03;  // BPF_STX
inline constexpr u8 kBpfClassAlu   = 0x04;  // BPF_ALU
inline constexpr u8 kBpfClassJmp   = 0x05;  // BPF_JMP
inline constexpr u8 kBpfClassAlu64 = 0x07;  // BPF_ALU64

// size modifiers
inline constexpr u8 kBpfSizeW  = 0x00;      // BPF_W
inline constexpr u8 kBpfSizeDw = 0x18;      // BPF_DW

// mode modifiers
inline constexpr u8 kBpfModeImm  = 0x00;    // BPF_IMM
inline constexpr u8 kBpfModeMem  = 0x60;    // BPF_MEM
inline constexpr u8 kBpfModeXadd = 0xC0;    // BPF_XADD

// alu/jmp op codes
inline constexpr u8 kBpfCodeAdd  = 0x00;    // BPF_ADD
inline constexpr u8 kBpfCodeMov  = 0xB0;    // BPF_MOV
inline constexpr u8 kBpfCodeJeq  = 0x10;    // BPF_JEQ
inline constexpr u8 kBpfCodeJa   = 0x00;    // BPF_JA
inline constexpr u8 kBpfCodeExit = 0x90;    // BPF_EXIT (note: 0x90, not 0x33)
inline constexpr u8 kBpfCodeCall = 0x80;    // BPF_CALL

// source/destination modifier
inline constexpr u8 kBpfSrcK = 0x00;        // BPF_K
inline constexpr u8 kBpfSrcX = 0x08;        // BPF_X
inline constexpr u8 kBpfPseudoMapFd = 1;    // BPF_PSEUDO_MAP_FD (ld_imm64 src)

// composed opcode bytes (class | code | src) - compile-time proof of the
// opcode arithmetic against the UAPI encoding
inline constexpr u8 kOpAdd64Imm  = kBpfClassAlu64 | kBpfCodeAdd | kBpfSrcK;   // 0x07
inline constexpr u8 kOpAdd64Reg  = kBpfClassAlu64 | kBpfCodeAdd | kBpfSrcX;   // 0x0F
inline constexpr u8 kOpMov64Imm  = kBpfClassAlu64 | kBpfCodeMov | kBpfSrcK;   // 0xB7
inline constexpr u8 kOpMov64Reg  = kBpfClassAlu64 | kBpfCodeMov | kBpfSrcX;   // 0xBF
inline constexpr u8 kOpJeqImm    = kBpfClassJmp   | kBpfCodeJeq | kBpfSrcK;   // 0x15
inline constexpr u8 kOpJa        = kBpfClassJmp   | kBpfCodeJa  | kBpfSrcK;   // 0x05
inline constexpr u8 kOpExit      = kBpfClassJmp   | kBpfCodeExit| kBpfSrcK;   // 0x95
inline constexpr u8 kOpCall      = kBpfClassJmp   | kBpfCodeCall| kBpfSrcK;   // 0x85
inline constexpr u8 kOpStxMem64  = kBpfClassStx   | kBpfModeMem | kBpfSizeDw; // 0x7B
inline constexpr u8 kOpStImm32   = kBpfClassSt    | kBpfModeMem | kBpfSizeW;  // 0x62
inline constexpr u8 kOpLdxMem64  = kBpfClassLdx   | kBpfModeMem | kBpfSizeDw; // 0x79
inline constexpr u8 kOpLdImm64   = kBpfClassLd    | kBpfModeImm | kBpfSizeDw; // 0x18 (16B record)
inline constexpr u8 kOpXaddW     = kBpfClassStx   | kBpfModeXadd | kBpfSizeW; // 0xC3

static_assert(kOpAdd64Imm == 0x07 && kOpAdd64Reg == 0x0F &&
              kOpMov64Imm == 0xB7 && kOpMov64Reg == 0xBF &&
              kOpJeqImm   == 0x15 && kOpJa     == 0x05 &&
              kOpExit     == 0x95 && kOpCall   == 0x85 &&
              kOpStxMem64 == 0x7B && kOpStImm32 == 0x62 &&
              kOpLdxMem64 == 0x79 && kOpLdImm64 == 0x18 &&
              kOpXaddW    == 0xC3,
              "BPF opcode arithmetic must match uapi/linux/bpf.h encoding");

// eBPF instruction record (uapi/linux/bpf.h struct bpf_insn);
// dstReg = low nibble of regs, srcReg = high nibble
struct BpfInsn {
    u8  code;
    u8  regs;   // dst_reg:4 | src_reg:4
    i16 off;
    i32 imm;
};
static_assert(sizeof(BpfInsn) == 8, "bpf_insn must be 8 bytes (uapi)");

// bpf() syscall attribute union - only the fields we use, byte-compatible
// with uapi/linux/bpf.h union bpf_attr on LP64. Unused tail is always
// zeroed by the caller (kernel reads at most what the command needs).
union BpfAttr {
    // BPF_MAP_CREATE: __u32 map_type, key_size, value_size, max_entries, map_flags
    struct MapCreate {
        u32 map_type;
        u32 key_size;
        u32 value_size;
        u32 max_entries;
        u32 map_flags;
    } map_create;                       // 20 bytes
    // BPF_MAP_LOOKUP_ELEM / BPF_MAP_UPDATE_ELEM (same field layout):
    // __u32 map_fd; __aligned_u64 key; __aligned_u64 value|next_key; __aligned_u64 flags
    struct ElemOp {
        u32  map_fd;
        u32  _pad0;                     // natural 8-alignment (aligned_u64)
        void* key;
        void* value;
        u64  flags;
    } elem;                             // 32 bytes
    // BPF_PROG_LOAD: prog_type, insn_cnt, insns, license, log_level, log_size,
    //                log_buf, kern_version
    struct ProgLoad {
        u32 prog_type;
        u32 insn_cnt;
        void* insns;
        const char* license;
        u32 log_level;
        u32 log_size;
        void* log_buf;
        u32 kern_version;               // uname-derived LINUX_VERSION_CODE
    } prog_load;                        // 48 bytes (tail padded)
};
static_assert(sizeof(BpfAttr::MapCreate) == 20, "bpf map_create attr layout");
static_assert(sizeof(BpfAttr::ElemOp)   == 32, "bpf elem attr layout");
static_assert(sizeof(BpfAttr::ProgLoad) == 48, "bpf prog_load attr layout");

// perf_event_attr subset: first 64 bytes = PERF_ATTR_SIZE_VER0 (the minimum
// size the kernel accepts; field offsets must match uapi/linux/perf_event.h
// on LP64).
struct PerfEventAttrMin {
    u32 type;           // @0   PERF_TYPE_TRACEPOINT = 2
    u32 size;           // @4   = 64
    u32 config;         // @8   tracepoint event id
    u32 _pad0;          // @12  (sample_period is __aligned_u64)
    u64 sample_period;  // @16  0 = counting-only (no samples)
    u64 sample_type;    // @24  0
    u64 read_format;    // @32  0
    u64 flags;          // @40  bit0 = disabled (uapi bitfield `disabled : 1`)
    u32 wakeup_events;  // @48
    u32 bp_type;        // @52  (union overlap with bp_type in uapi)
    u64 bp_addr;        // @56  (union overlap with config1)
};
static_assert(sizeof(PerfEventAttrMin) == 64, "perf_event_attr VER0 size");

inline constexpr u32 kPerfTypeTracepoint = 2;      // PERF_TYPE_TRACEPOINT
inline constexpr u64 kPerfAttrDisabled   = 1ull;   // attr->disabled = 1 (bit0)

// perf ioctls (uapi/linux/perf_event.h). On x86-64 the asm-generic _IOC
// encoding applies: _IO(type,nr) = type<<8|nr, _IOW adds dir=1<<30 +
// size<<16. ENABLE/DISABLE are _IO -> plain 0x2400/0x2401; SET_BPF is
// _IOW('$', 8, __u32) -> 0x40042408 (direction+size bits included).
inline constexpr unsigned long PerfIoc(unsigned long dir, unsigned long type,
                                       unsigned long nr, unsigned long size) {
    return (dir << 30) | (size << 16) | (type << 8) | nr;
}
inline constexpr unsigned long kPerfIocNoneDir  = 0;    // _IOC_NONE
inline constexpr unsigned long kPerfIocWriteDir = 1;    // _IOC_WRITE
inline constexpr unsigned long kPerfMagic       = 0x24; // '$'

inline constexpr unsigned long kPerfEventIocEnable      = PerfIoc(kPerfIocNoneDir,  kPerfMagic, 0, 0); // 0x2400
inline constexpr unsigned long kPerfEventIocDisable     = PerfIoc(kPerfIocNoneDir,  kPerfMagic, 1, 0); // 0x2401
inline constexpr unsigned long kPerfEventIocRefresh     = PerfIoc(kPerfIocNoneDir,  kPerfMagic, 2, 0); // 0x2402
inline constexpr unsigned long kPerfEventIocReset       = PerfIoc(kPerfIocNoneDir,  kPerfMagic, 3, 0); // 0x2403
inline constexpr unsigned long kPerfEventIocPeriod      = PerfIoc(kPerfIocWriteDir, kPerfMagic, 4, 8); // 0x40042404
inline constexpr unsigned long kPerfEventIocSetOutput   = PerfIoc(kPerfIocNoneDir,  kPerfMagic, 5, 0); // 0x2405
inline constexpr unsigned long kPerfEventIocSetFilter   = PerfIoc(kPerfIocWriteDir, kPerfMagic, 6, 8); // 0x40082406
inline constexpr unsigned long kPerfEventIocSetBpf      = PerfIoc(kPerfIocWriteDir, kPerfMagic, 8, 4); // 0x40042408
inline constexpr unsigned long kPerfEventIocPauseOutput = PerfIoc(kPerfIocWriteDir, kPerfMagic, 9, 4); // 0x40042409

static_assert(kPerfEventIocEnable == 0x2400 && kPerfEventIocDisable == 0x2401,
              "perf _IO ioctls must equal 0x2400/0x2401");

// x86-64 syscall numbers (fallback when glibc does not export SYS_*).
// Other architectures use their own <sys/syscall.h> values via SYS_bpf.
#if !defined(SYS_bpf)
#if defined(__x86_64__)
#define SYS_bpf 321
#else
#error "SYS_bpf missing and no known fallback for this architecture"
#endif
#endif
#if !defined(SYS_perf_event_open)
#if defined(__x86_64__)
#define SYS_perf_event_open 298
#else
#error "SYS_perf_event_open missing and no known fallback for this architecture"
#endif
#endif

} // namespace telemetry
} // namespace dumper
