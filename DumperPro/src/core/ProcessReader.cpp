// DumperPro - ProcessReader.cpp
//
// Live-process memory reader built on the Win32 API:
//   - attach via OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | ...)
//   - Read()  = ReadProcessMemory loop with partial-copy handling
//   - Write() = WriteProcessMemory loop with VirtualProtectEx repair for
//               read-only/guarded pages (live hex patch support)
//   - process finding + module enumeration via Toolhelp snapshots
//
// If kernel-assisted mode was requested, CreateProcessReader first tries the
// kernel driver client (KernelReader.cpp, device contract in docs/KERNEL.md)
// and falls back to user-mode reads with a single warning when the driver is
// not available.
//
// This is one of only two translation units allowed to include Win32 headers
// (the other is KernelReader.cpp); FileReader.cpp stays fully portable.
// ============================================================================

#include "core/MemoryReader.h"
#include "utils/Logger.h"
#include "utils/StrUtil.h"

#if defined(_WIN32)

#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#if !defined(_WIN32_WINNT)
#define _WIN32_WINNT 0x0601 // QueryFullProcessImageNameW requires Vista+
#endif
#if !defined(WINVER)
#define WINVER 0x0601
#endif

#include <windows.h>
#include <tlhelp32.h>

namespace dumper {

// Implemented in KernelReader.cpp. The optional pid binds the kernel client to
// the already-resolved target process (0 = unspecified). Declared here under
// an extern declaration as agreed between the two reader backends.
extern std::unique_ptr<IMemoryReader> TryCreateKernelReader(u32 pid = 0);

namespace {

constexpr u64 kMinValidVa    = 0x10000;      // below this is never mapped user space
constexpr size_t kMaxRpmChunk = 0x40000000;  // clamp a single Read/WriteProcessMemory call

// wchar -> UTF-8 via WideCharToMultiByte (surrogates handled by the OS)
std::string WideToUtf8Win(const wchar_t* ws, int len = -1) {
    if (!ws || !len) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, ws, len, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out((size_t)need, '\0');
    const int got = WideCharToMultiByte(CP_UTF8, 0, ws, len, out.data(), need, nullptr, nullptr);
    if (got <= 0) return {};
    if (len < 0 && !out.empty() && out.back() == '\0') out.pop_back(); // len==-1 appends terminator
    return out;
}

// readable text for a Win32 error code (used in LastError messages)
std::string WinErrText(DWORD e) {
    std::string out;
    LPSTR buf = nullptr;
    const DWORD n = FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                       FORMAT_MESSAGE_IGNORE_INSERTS,
                                   nullptr, e, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                   (LPSTR)&buf, 0, nullptr);
    if (buf) {
        if (n) out.assign(buf, n);
        LocalFree((HLOCAL)buf);
    }
    while (!out.empty() &&
           (out.back() == '\r' || out.back() == '\n' || out.back() == ' ' || out.back() == '.'))
        out.pop_back();
    if (out.empty()) {
        char b[40];
        snprintf(b, sizeof(b), "win32 error %lu", (unsigned long)e);
        out = b;
    } else {
        out += " [err " + std::to_string((unsigned long)e) + "]";
    }
    return out;
}

struct ProcEntry {
    u32 pid = 0;
    std::string name;
};

// one snapshot of all running processes (pid + image name)
bool SnapshotProcesses(std::vector<ProcEntry>& out) {
    out.clear();
    const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) {
        CloseHandle(snap);
        return false;
    }
    do {
        if (!pe.th32ProcessID) continue; // "System Idle Process"
        ProcEntry e;
        e.pid  = (u32)pe.th32ProcessID;
        e.name = WideToUtf8Win(pe.szExeFile);
        out.push_back(std::move(e));
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return true;
}

std::string SnapshotProcessName(u32 pid) {
    std::vector<ProcEntry> procs;
    if (!SnapshotProcesses(procs)) return {};
    for (const ProcEntry& p : procs)
        if (p.pid == pid) return p.name;
    return {};
}

} // namespace

// ---------------------------------------------------------------------------
// ProcessReader
// ---------------------------------------------------------------------------
class ProcessReader final : public IMemoryReader {
public:
    // inert instance; used by the factory to carry an error message to the caller
    ProcessReader() = default;

    explicit ProcessReader(u32 pid, const std::string& nameHint = {}) {
        pid_ = pid;
        if (!pid_) {
            lastErr_ = "invalid pid 0";
            return;
        }
        // Prefer a handle that allows writes (live hex patching). Some targets
        // (protected processes / restricted tokens) reject write access while
        // still allowing read access, so fall back to a read-only handle.
        hProc_ = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                             PROCESS_QUERY_INFORMATION, FALSE, (DWORD)pid_);
        if (!hProc_) {
            hProc_ = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, (DWORD)pid_);
            if (hProc_)
                Log::Warn("opened %s without VM write access - live hex patch (--hex-live) unavailable",
                          nameHint.empty() ? "target" : nameHint.c_str());
        }
        if (!hProc_) {
            lastErr_ = "OpenProcess(pid " + std::to_string(pid_) + ") failed: " +
                       WinErrText(GetLastError()) +
                       "; the process may have exited, or access is denied "
                       "(run as Administrator, or use --kernel / --file)";
            return;
        }
        ok_ = true;
        EnumModules(); // best effort; Modules() retries once later if needed

        if (imageName_.empty())
            imageName_ = !nameHint.empty() ? nameHint : SnapshotProcessName(pid_);
        if (imageName_.empty()) imageName_ = "pid " + std::to_string(pid_);

        if (!mods_.empty()) {
            Log::Ok("attached to %s (pid %u, %zu modules, main base %s)",
                    imageName_.c_str(), pid_, mods_.size(), Hex(mainBase_).c_str());
        } else {
            Log::Warn("attached to %s (pid %u) but no modules are visible (protected target? try --kernel)",
                      imageName_.c_str(), pid_);
        }
    }

    ~ProcessReader() override {
        if (hProc_) CloseHandle(hProc_);
    }

    bool Read(u64 va, void* out, size_t size) override {
        if (!ok_ || !hProc_) {
            if (lastErr_.empty()) lastErr_ = "process not attached";
            return false;
        }
        if (size == 0) return true;
        if (!out) {
            lastErr_ = "null output buffer";
            return false;
        }
        if (va < kMinValidVa) {
            lastErr_ = "read at " + Hex(va) + " rejected (near-null address)";
            return false;
        }
        if (va > UINT64_MAX - (u64)size) {
            lastErr_ = "read at " + Hex(va) + " overflows the address range";
            return false;
        }

        u8* dst = (u8*)out;
        size_t done = 0;
        while (done < size) {
            const size_t chunk = std::min<size_t>(size - done, kMaxRpmChunk);
            SIZE_T got = 0;
            const BOOL okRpm = ReadProcessMemory(hProc_, (LPCVOID)(uintptr_t)(va + (u64)done),
                                                 dst + done, (SIZE_T)chunk, &got);
            if (got > (SIZE_T)chunk) got = (SIZE_T)chunk; // defensive clamp

            if (got == 0) {
                // hard failure (unmapped/protected page, dead process, ...)
                memset(dst + done, 0, size - done);
                lastErr_ = "ReadProcessMemory failed at " + Hex(va + (u64)done) + ": " +
                           WinErrText(okRpm ? 0 : GetLastError());
                return false;
            }
            // partial copies (ERROR_PARTIAL_COPY) keep what arrived and retry
            // at the new position; the next unmapped page then fails precisely
            done += (size_t)got;
        }
        return true;
    }

    std::vector<ModuleInfo> Modules() override {
        if (mods_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        return mods_;
    }

    bool Write(u64 va, const void* data, size_t size) override {
        if (!ok_ || !hProc_) {
            if (lastErr_.empty()) lastErr_ = "process not attached";
            return false;
        }
        if (size == 0) return true;
        if (!data) {
            lastErr_ = "null input buffer";
            return false;
        }
        if (va < kMinValidVa) {
            lastErr_ = "write at " + Hex(va) + " rejected (near-null address)";
            return false;
        }
        if (va > UINT64_MAX - (u64)size) {
            lastErr_ = "write at " + Hex(va) + " overflows the address range";
            return false;
        }

        const u8* src = (const u8*)data;
        size_t done = 0;
        while (done < size) {
            const size_t chunk = std::min<size_t>(size - done, kMaxRpmChunk);
            SIZE_T wrote = 0;
            const BOOL okWpm = WriteProcessMemory(hProc_, (LPVOID)(uintptr_t)(va + (u64)done),
                                                  src + done, (SIZE_T)chunk, &wrote);
            if (wrote > (SIZE_T)chunk) wrote = (SIZE_T)chunk; // defensive clamp

            if (wrote == 0) {
                // read-only / guarded page: repair protection once, then retry
                MEMORY_BASIC_INFORMATION mbi{};
                const LPVOID page = (LPVOID)(uintptr_t)(va + (u64)done);
                if (VirtualQueryEx(hProc_, page, &mbi, sizeof(mbi)) && (mbi.State & MEM_COMMIT)) {
                    DWORD want = PAGE_READWRITE;
                    switch (mbi.Protect) {
                        case PAGE_EXECUTE:         want = PAGE_EXECUTE_READWRITE; break;
                        case PAGE_EXECUTE_READ:    want = PAGE_EXECUTE_READWRITE; break;
                        case PAGE_EXECUTE_WRITECOPY: want = PAGE_EXECUTE_WRITECOPY; break;
                        case PAGE_WRITECOPY:       want = PAGE_WRITECOPY; break;
                        default:                   want = PAGE_READWRITE; break;
                    }
                    DWORD oldp = 0;
                    if (VirtualProtectEx(hProc_, page, chunk, want, &oldp)) {
                        const BOOL okRetry = WriteProcessMemory(hProc_, page, src + done,
                                                                (SIZE_T)chunk, &wrote);
                        DWORD restore = 0;
                        VirtualProtectEx(hProc_, page, chunk, oldp, &restore);
                        if (okRetry && wrote > 0) { done += (size_t)wrote; continue; }
                    }
                }
                lastErr_ = "WriteProcessMemory failed at " + Hex(va + (u64)done) + ": " +
                           WinErrText(okWpm ? 0 : GetLastError());
                return false;
            }
            // partial writes keep what arrived and retry at the new position
            done += (size_t)wrote;
        }
        return true;
    }

    u64 MainModuleBase() override {
        if (mods_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        return mainBase_;
    }

    std::string TargetName() override {
        if (imageName_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        if (!imageName_.empty()) return imageName_;
        return "pid " + std::to_string(pid_);
    }

    bool IsLiveProcess() const override { return true; }
    bool IsOK() const override { return ok_; }
    std::string LastError() const override { return lastErr_; }

    // factory helper for the inert instance (not part of IMemoryReader)
    void SetError(const std::string& m) { lastErr_ = m; }

private:
    struct ModEntry {
        ModuleInfo  info;
        std::string nameLower;
        std::string pathLower;
    };

    void EnumModules() {
        mods_.clear();
        mainBase_ = 0;
        enumAttempts_++;

        // process image path -> identifies the main module precisely
        wchar_t imgPath[1024] = {};
        DWORD pathLen = (DWORD)(sizeof(imgPath) / sizeof(imgPath[0]));
        bool havePath = false;
        if (QueryFullProcessImageNameW(hProc_, 0, imgPath, &pathLen) && pathLen) havePath = true;
        const std::string imgPathLower = havePath ? str::Lower(WideToUtf8Win(imgPath, (int)pathLen)) : "";

        const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (DWORD)pid_);
        if (snap == INVALID_HANDLE_VALUE) {
            Log::Warn("cannot enumerate modules of pid %u (%s)", pid_, WinErrText(GetLastError()).c_str());
            return;
        }

        std::vector<ModEntry> list;
        std::set<u64> seenBases;
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                const u64 base = (u64)(uintptr_t)me.modBaseAddr;
                const u32 msize = me.modBaseSize;
                if (!base || !msize) continue;
                if (!seenBases.insert(base).second) continue; // dedupe
                ModEntry e;
                e.info.name = WideToUtf8Win(me.szModule);
                e.info.base = base;
                e.info.size = msize;
                e.nameLower = str::Lower(e.info.name);
                e.pathLower = str::Lower(WideToUtf8Win(me.szExePath));
                list.push_back(std::move(e));
            } while (Module32NextW(snap, &me));
        } else {
            Log::Warn("Module32FirstW failed for pid %u (%s)", pid_, WinErrText(GetLastError()).c_str());
        }
        CloseHandle(snap);

        // main module: process-image-path match (== image base), else first *.exe, else first module
        size_t mainIdx = (size_t)-1;
        if (!imgPathLower.empty()) {
            for (size_t i = 0; i < list.size(); i++)
                if (list[i].pathLower == imgPathLower) { mainIdx = i; break; }
        }
        if (mainIdx == (size_t)-1) {
            for (size_t i = 0; i < list.size(); i++)
                if (str::EndsWith(list[i].nameLower, ".exe")) { mainIdx = i; break; }
        }
        if (mainIdx == (size_t)-1 && !list.empty()) mainIdx = 0;

        // Mods.front() must be the main module (main.cpp picks it), the rest by base desc
        if (mainIdx != (size_t)-1) {
            ModuleInfo main = list[mainIdx].info;
            list.erase(list.begin() + (std::ptrdiff_t)mainIdx);
            std::sort(list.begin(), list.end(),
                      [](const ModEntry& a, const ModEntry& b) { return a.info.base > b.info.base; });
            mods_.push_back(std::move(main));
            for (ModEntry& e : list) mods_.push_back(std::move(e.info));
        } else {
            std::sort(list.begin(), list.end(),
                      [](const ModEntry& a, const ModEntry& b) { return a.info.base > b.info.base; });
            for (ModEntry& e : list) mods_.push_back(std::move(e.info));
        }

        if (!mods_.empty()) {
            mainBase_ = mods_.front().base;
            if (imageName_.empty()) imageName_ = mods_.front().name;
        }

        if (Log::Verbose() && !mods_.empty()) {
            Log::Debug("%zu modules in %s:", mods_.size(), imageName_.c_str());
            const size_t cap = std::min<size_t>(mods_.size(), 64);
            for (size_t i = 0; i < cap; i++) {
                Log::Debug("  %-40s base=%s size=%s", mods_[i].name.c_str(), Hex(mods_[i].base).c_str(),
                           str::HumanSize(mods_[i].size).c_str());
            }
            if (mods_.size() > cap) Log::Debug("  ... (%zu more)", mods_.size() - cap);
        }
    }

    HANDLE hProc_ = nullptr;
    u32    pid_   = 0;
    bool   ok_    = false;
    int    enumAttempts_ = 0;
    u64    mainBase_     = 0;
    std::string imageName_;
    std::string lastErr_;
    std::vector<ModuleInfo> mods_;
};

// ---------------------------------------------------------------------------
// CreateProcessReader - factory declared in MemoryReader.h
// ---------------------------------------------------------------------------
std::unique_ptr<IMemoryReader> CreateProcessReader(const std::string& procName, u32 pid, bool kernelAssisted) {
    std::vector<ProcEntry> procs;
    const bool haveProcs = SnapshotProcesses(procs);

    // factories return a live (IsOK()==false) reader so LastError() stays reportable
    auto carryError = [](const std::string& msg) -> std::unique_ptr<IMemoryReader> {
        auto r = std::make_unique<ProcessReader>();
        r->SetError(msg);
        return r;
    };

    auto buildNotFound = [&](const std::string& what) -> std::string {
        if (!haveProcs) return "cannot enumerate running processes (toolhelp snapshot failed)";
        std::string msg = "no process matching '" + what + "' found; running processes (first 15):";
        const u32 self = (u32)GetCurrentProcessId();
        size_t shown = 0;
        for (const ProcEntry& p : procs) {
            if (p.pid == 0 || p.pid == self) continue;
            if (shown == 15) {
                msg += "\n  ... (use --pid <n> to attach to a specific process)";
                break;
            }
            msg += "\n  pid " + std::to_string(p.pid) + "  " + p.name;
            shown++;
        }
        if (!shown) msg += "\n  (no visible processes; run as Administrator)";
        return msg;
    };

    u32 targetPid = 0;
    std::string targetName;

    if (pid > 0) {
        // explicit pid wins; resolve its image name from the process snapshot
        targetPid = pid;
        if (haveProcs) {
            for (const ProcEntry& p : procs)
                if (p.pid == pid) { targetName = p.name; break; }
            if (targetName.empty())
                Log::Debug("pid %u not present in the process snapshot (may have just exited)", pid);
        }
    } else if (!procName.empty()) {
        if (!haveProcs) return carryError(buildNotFound(procName));

        // case-insensitive match: image name equals the argument OR ends with it
        const std::string want = str::Lower(procName);
        std::vector<const ProcEntry*> matches;
        for (const ProcEntry& p : procs) {
            const std::string n = str::Lower(p.name);
            if (n == want || str::EndsWith(n, want)) matches.push_back(&p);
        }
        if (matches.empty()) return carryError(buildNotFound(procName));

        targetPid  = matches.front()->pid;
        targetName = matches.front()->name;
        if (matches.size() > 1) {
            std::string others;
            for (size_t i = 1; i < matches.size(); i++) {
                others += (i > 1 ? ", " : "");
                others += matches[i]->name + " (pid " + std::to_string(matches[i]->pid) + ")";
            }
            Log::Info("multiple processes match '%s', using %s (pid %u); also: %s",
                      procName.c_str(), targetName.c_str(), targetPid, others.c_str());
        }
    } else {
        return carryError("no target specified: use --process <name> or --pid <n>");
    }

    // kernel-assisted reads take priority; the kernel client binds to the
    // resolved pid, so the target must be known before trying the driver
    if (kernelAssisted) {
        if (std::unique_ptr<IMemoryReader> k = TryCreateKernelReader(targetPid)) return k;
        Log::Warn("kernel driver not available, falling back to user-mode reads");
    }

    return std::make_unique<ProcessReader>(targetPid, targetName);
}

// ---------------------------------------------------------------------------
// ListLiveProcesses - canli proses listesi (--list-processes / serve /api/processes)
// ---------------------------------------------------------------------------
namespace {

struct ListWork {
    ProcessListEntry e;
    u64 mainBase = 0;   // ana modul VA (deep tarama icin)
    u32 mainSize = 0;   // ana modul boyutu
};

// ipucu kurallari: modul adlari + imaj adi -> motor ipucusu (lower-case girdi)
void ApplyHintRules(ProcessListEntry& e, const std::vector<std::string>& modLower) {
    bool hasGameAssembly = false, hasUnityPlayer = false, hasMono = false,
         hasUeEditor = false, hasUeDll = false;
    for (const std::string& m : modLower) {
        if (m == "gameassembly.dll")                 hasGameAssembly = true;
        else if (m == "unityplayer.dll")             hasUnityPlayer = true;
        else if (m.rfind("mono-2.0-bdwgc.dll", 0) == 0 || m == "mono.dll") hasMono = true;
        else if (m.rfind("ue4editor", 0) == 0 || m.rfind("ue5editor", 0) == 0 ||
                 m == "unrealeditor.exe")            hasUeEditor = true;
        else if (m == "ue4editor.exe" || m == "ue5editor.exe") hasUeEditor = true;
        else if (m == "ue4.dll" || m == "ue5.dll")   hasUeDll = true;
    }
    const std::string exeLower = str::Lower(e.name);
    auto ueNamePattern = [&](std::string& detail) {
        // Foo-Win64-Shipping.exe / Foo-WinGDK-Shipping.exe / Foo-Client.exe ...
        static const char* kSufs[] = { "-shipping.exe", "-win64-shipping.exe", "-wingdk-shipping.exe",
                                       "-win32-shipping.exe", "-client.exe", "-game.exe", "-test.exe" };
        for (const char* suf : kSufs) {
            if (str::EndsWith(exeLower, suf)) {
                detail = std::string("image name *") + suf;
                return true;
            }
        }
        return false;
    };

    if (hasGameAssembly) {
        e.hint = "Unity IL2CPP";
        e.hintDetail = "module GameAssembly.dll";
    } else if (hasUnityPlayer && hasMono) {
        e.hint = "Unity Mono";
        e.hintDetail = "module unityplayer.dll + mono";
    } else if (hasUnityPlayer) {
        e.hint = "Unity";
        e.hintDetail = "module unityplayer.dll (Mono/IL2CPP belirsiz)";
    } else if (hasUeEditor) {
        e.hint = "UE Editor";
        e.hintDetail = "module UE4Editor/UE5Editor";
    } else if (hasUeDll) {
        e.hint = "UE";
        e.hintDetail = "module UE4.dll/UE5.dll";
    } else {
        std::string detail;
        if (ueNamePattern(detail)) {
            e.hint = "UE Game?";
            e.hintDetail = detail;
        }
    }
}

// kademeli ana modul taramasi: "++UE4/5+Release-x.y.z" dizesini bellekte dogrular.
// 1 MB'lik parcalar halinde (toplam 32 MB'e kadar) okur, bulununca durur.
bool DeepDetectUeVersion(HANDLE hProc, u64 mainBase, u32 mainSize,
                         ProcessListEntry& e) {
    constexpr u64 kChunk   = 1ull << 20;
    constexpr u64 kMaxRead = 32ull << 20;
    const char* needles[2] = { "++UE4+Release-", "++UE5+Release-" };
    constexpr size_t kNeedleLen = 14; // iki ipte de ayni uzunluk

    const u64 total = std::min<u64>(mainSize, kMaxRead);
    std::vector<u8> buf;
    buf.reserve((size_t)total);
    size_t scanned = 0; // bu offsetten onceki kisim zaten tarandi

    for (u64 done = 0; done < total; done += kChunk) {
        const u64 take = std::min<u64>(kChunk, total - done);
        const size_t before = buf.size();
        buf.resize(before + (size_t)take);
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, (LPCVOID)(uintptr_t)(mainBase + done),
                               buf.data() + before, (SIZE_T)take, &got) || got == 0) {
            buf.resize(before); // okunamayan parca: atla
            continue;
        }
        buf.resize(before + (size_t)got);

        for (const char* nd : needles) {
            const size_t from = scanned > (kNeedleLen - 1) ? scanned - (kNeedleLen - 1) : 0;
            size_t pos = std::string_view((const char*)buf.data() + from, buf.size() - from).find(nd);
            if (pos != std::string_view::npos) {
                const size_t abs = from + pos + kNeedleLen;
                // surum dizeleri: 5.1.1 / 4.27.2-0-...
                std::string ver;
                for (size_t i = abs; i < buf.size() && ver.size() < 16; i++) {
                    const char c = (char)buf[i];
                    if ((c >= '0' && c <= '9') || c == '.') ver.push_back(c);
                    else break;
                }
                if (!ver.empty()) {
                    // "5.1.1" -> "5.1" (ana surum.ipucu)
                    const size_t dot2 = ver.find('.', ver.find('.') + 1);
                    e.hint = "UE " + (dot2 == std::string::npos ? ver : ver.substr(0, dot2));
                    e.hintDetail = std::string("string ++") + (nd[4] == '5' ? "UE5" : "UE4") + "+Release-" + ver;
                    return true;
                }
            }
        }
        scanned = buf.size();
    }
    return false;
}

} // namespace

std::vector<ProcessListEntry> ListLiveProcesses(bool deepScan, size_t maxDeep) {
    std::vector<ProcessListEntry> out;
    std::vector<ProcEntry> procs;
    if (!SnapshotProcesses(procs)) return out;

    const u32 self = (u32)GetCurrentProcessId();
    std::vector<ListWork> work;
    work.reserve(procs.size());

    for (const ProcEntry& p : procs) {
        if (!p.pid || p.pid == self) continue;
        ListWork w;
        w.e.pid = p.pid;
        w.e.name = p.name;
        work.push_back(std::move(w));
    }

    // modul sayisi + ham adlar (ipucu kurallarina girdi)
    for (ListWork& w : work) {
        std::vector<std::string> modLower;
        const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (DWORD)w.e.pid);
        if (snap == INVALID_HANDLE_VALUE) continue;
        bool haveMain = false;
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (!me.modBaseAddr || !me.modBaseSize) continue;
                w.e.moduleCount++;
                const std::string lower = str::Lower(WideToUtf8Win(me.szModule));
                modLower.push_back(lower);
                if (!haveMain && str::EndsWith(lower, ".exe")) {
                    haveMain = true;
                    w.mainBase = (u64)(uintptr_t)me.modBaseAddr;
                    w.mainSize = me.modBaseSize;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
        ApplyHintRules(w.e, modLower);
    }

    // attach edilebilme + opsiyonel deep tarama
    size_t deepDone = 0;
    for (ListWork& w : work) {
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, (DWORD)w.e.pid);
        if (h) {
            w.e.attachable = true;
            if (deepScan && deepDone < maxDeep &&
                w.mainBase && w.mainSize >= 4u * 1024 * 1024 &&
                w.e.hint != "Unity IL2CPP" && w.e.hint != "Unity Mono" &&
                (w.e.hint.empty() || w.e.hint == "UE Game?" || w.e.hint == "Unity" || w.e.hint == "UE")) {
                w.e.deep = true;
                deepDone++;
                DeepDetectUeVersion(h, w.mainBase, w.mainSize, w.e);
            }
            CloseHandle(h);
        }
    }

    out.reserve(work.size());
    for (ListWork& w : work) out.push_back(std::move(w.e));
    return out;
}

} // namespace dumper

#elif defined(__linux__)

// ============================================================================
// Linux proses okuma backend'i (#elif __linux__ dali)
//
// Ne yapar:
//   - ProcLinuxReader : /proc/<pid>/mem uzerinden pread/pwrite ile okuma/yazma
//     (kismi okumalar donguyle tamamlanir; unmapped aralikta false + LastError
//     doner). Moduller /proc/<pid>/maps satirlarindan ("start-end perms offset
//     dev inode path") path dolu VE en az bir 'x' araligi olan yollara gore
//     gruplanir; base = tum araliklarin min-baslangici (r--p ELF headers
//     segmenti dahil; A-2 0.6.8), size = max(son) - min(bas) (cap 512,
//     base'e gore sirali). Ana modul = readlink /proc/<pid>/exe yolunun
//     tabani (yoksa ilk x izinli aralik).
//   - A-1 (0.6.8) ReadScatter : process_vm_readv iovec toplu okuma (syscall
//     basina kScatterIoCap=1024 aralik; ModuleImage snapshot 64x1MB batch ile
//     cagri sayisini dusurur). Delikli batch'te durulan nokta sonrasi kalan
//     araliklar sayfa (4 KiB) granulariteyle tekil toparlanir; alt-delikler
//     sifir doldurulur ve yalnizca TAM okunan araliklar sayilir.
//   - CreateProcessReader : pid verildiyse dogrudan o pid; procName verildiyse
//     /proc/[0-9]* taramasinda cmdline icerigiyle (NUL ayracli, case-insensitive
//     substring) eslestirir. Basarisizlikta nullptr YERINE IsOK()==false +
//     LastError dolu bir reader doner (Windows daliyla ayni sozlesme; main.cpp
//     "if (!reader || !reader->IsOK())" ile karsilar).
//   - ListLiveProcesses : /proc/[0-9]* numerik sirali taramasi; kernel
//     thread'leri atlanir (cmdline bos VEYA maps okunamiyor); moduleCount +
//     Unity/UE ipuclari + opsiyonel deep UE surum taramasi (exe dosyasinin ilk
//     8 MiB'si uzerinde UniFormat::UeVersionStrings).
//
// Yetki gereksinimleri (kisa):
//   - /proc/<pid>/mem acilimi o prosese "attach" izni ister: ayni kullanici
//     veya root gerekir (baska kullanici prosesi okunamaz). process_vm_readv
//     ayni ptrace_scope kurallarina tabidir (ayni sozlesme).
//   - yama ptrace_scope (/proc/sys/kernel/yama/ptrace_scope) devreye girer:
//     0 = ayni kullanici yeterli; 1 = yalnizca alt prosesler (fork edilen
//     hedef OK, bagimsiz proses EACCES); 2+ = yalnizca root (CAP_SYS_PTRACE).
//   - Write icin fd O_RDWR acilmalidir; reddedilirse O_RDONLY'ye duser ve
//     Write() "read-only" hatasi dondurur (okuma yine de calisir).
//   - kernelAssisted (--kernel) Linux'ta anlamsizdir: /proc/<pid>/mem zaten
//     cekirdek uzerinden okur; yalnizca Log::Warn verilir.
// ============================================================================

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>          // A-1 (0.6.8): process_vm_readv (iovec scatter/gather)
#include <cerrno>
#include <iterator>

#include "file/UniFormat.h"   // deep taramada UniFormat::UeVersionStrings

namespace dumper {

namespace {

constexpr u64    kMinValidVa  = 0x10000;     // mmap_min_addr alti asla mapli degil
constexpr size_t kMaxIoChunk  = 0x40000000;  // tek pread/pwrite cagrisi icin sinir
constexpr size_t kMaxModules  = 512;         // modul listesi cap'i
constexpr size_t kMaxProcText = 8u << 20;    // /proc metin dosyalari icin okuma cap'i
constexpr size_t kScatterIoCap = 1024;       // A-1: syscall basina iov kepeni (IOV_MAX)

// errno -> okunabilir mesaj ("Permission denied [errno 13]")
std::string ErrnoText(int e) {
    char buf[256] = {};
    std::string msg;
#if defined(__GLIBC__)
    const char* r = ::strerror_r(e, buf, sizeof(buf)); // GNU versiyonu char* doner
    msg = r ? r : buf;
#else
    if (::strerror_r(e, buf, sizeof(buf)) == 0) msg = buf;
#endif
    while (!msg.empty() && (msg.back() == '\n' || msg.back() == ' ')) msg.pop_back();
    if (msg.empty()) msg = "unknown error";
    return msg + " [errno " + std::to_string(e) + "]";
}

// "a/b/c" -> "c" (ayrac yoksa girdiyi aynen dondurur)
std::string BaseNameOf(const std::string& p) {
    const size_t slash = p.find_last_of('/');
    if (slash == std::string::npos) return p;
    const std::string b = p.substr(slash + 1);
    return b.empty() ? p : b;
}

inline std::string ProcDirPath(u32 pid)  { return "/proc/" + std::to_string(pid); }
inline std::string ProcFilePath(u32 pid, const char* leaf) {
    return ProcDirPath(pid) + "/" + leaf;
}

// /proc metin dosyalarini (cmdline / comm / maps) tek geciste okur
bool ReadProcText(const std::string& path, std::string& out, size_t maxBytes = kMaxProcText) {
    out.clear();
    std::ifstream f(path, std::ios::binary);
    if (!f.good()) return false;
    std::string buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (buf.size() > maxBytes) buf.resize(maxBytes);
    out = std::move(buf);
    return true;
}

// /proc altindaki sayisal pid'leri numerik sirali toplar (/proc/[0-9]*)
std::vector<u32> ScanPids() {
    std::vector<u32> pids;
    DIR* d = ::opendir("/proc");
    if (!d) return pids;
    while (struct dirent* de = ::readdir(d)) {
        const char* n = de->d_name;
        if (!n[0]) continue;
        bool digits = true;
        for (const char* c = n; *c; c++) {
            if (*c < '0' || *c > '9') { digits = false; break; }
        }
        if (!digits) continue;
        const u32 v = (u32)std::strtoul(n, nullptr, 10);
        if (v) pids.push_back(v);
    }
    ::closedir(d);
    std::sort(pids.begin(), pids.end());
    return pids;
}

// readlink /proc/<pid>/exe (dosya silinmis ise " (deleted)" ekli doner)
std::string ReadExeLink(u32 pid) {
    char buf[4096];
    const ssize_t n = ::readlink(ProcFilePath(pid, "exe").c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    return std::string(buf, (size_t)n);
}

// comm ilk satiri (kernel en fazla 15 karakter tutar)
std::string ReadComm(u32 pid) {
    std::string body;
    if (!ReadProcText(ProcFilePath(pid, "comm"), body)) return {};
    return body.substr(0, body.find('\n'));
}

// cmdline'in ilk arg'ini dondurur (arg0; NUL ayracli arg listesi)
std::string FirstCmdlineArg(const std::string& cmdline) {
    const size_t nul = cmdline.find('\0');
    return str::Trim((nul == std::string::npos) ? cmdline : cmdline.substr(0, nul));
}

// proses gorunen adi: comm; bos ise cmdline arg0 basename
std::string ProcessDisplayName(u32 pid) {
    std::string name = str::Trim(ReadComm(pid));
    if (name.empty()) {
        std::string cl;
        if (ReadProcText(ProcFilePath(pid, "cmdline"), cl)) name = BaseNameOf(FirstCmdlineArg(cl));
    }
    return name;
}

struct MapRange {
    u64 start = 0;
    u64 end   = 0;
    bool exec = false;
    std::string path; // bos olabilir (anonim sayfa); "[vdso]" gibi pseudo-path'ler dolu sayilir
};

// "7f8a2c000000-7f8a2c021000 r-xp 00000000 08:01 123456 /usr/lib/x.so"
bool ParseMapsLine(const std::string& line, MapRange& out) {
    // bicim: start-end perms offset dev inode [path]
    const size_t dash = line.find('-');
    if (dash == std::string::npos || dash == 0) return false;
    const size_t sp1 = line.find(' ', dash);
    if (sp1 == std::string::npos) return false;
    const u64 start = std::strtoull(line.substr(0, dash).c_str(), nullptr, 16);
    const u64 end   = std::strtoull(line.substr(dash + 1, sp1 - dash - 1).c_str(), nullptr, 16);
    if (!start || end <= start) return false;

    // perms: "rwxp" -> index 2 'x' ise calisir (executable) aralik
    size_t p = sp1 + 1;
    while (p < line.size() && line[p] == ' ') p++;
    const size_t sp2 = line.find(' ', p);
    if (sp2 == std::string::npos || sp2 - p < 3) return false;
    const bool exec = (line[p + 2] == 'x');

    // offset/dev/inode: 3 token atla; kalan (basta bosluklardan sonra) path
    // (path bosluk icerabilir; sondan degil bastan ayristiririz)
    size_t pos = sp2 + 1;
    for (int i = 0; i < 3 && pos < line.size(); i++) {
        while (pos < line.size() && line[pos] == ' ') pos++;
        while (pos < line.size() && line[pos] != ' ') pos++;
    }
    while (pos < line.size() && line[pos] == ' ') pos++;

    out.start = start;
    out.end   = end;
    out.exec  = exec;
    out.path  = (pos < line.size()) ? str::Trim(line.substr(pos)) : "";
    return true;
}

bool ReadMaps(u32 pid, std::vector<MapRange>& out) {
    out.clear();
    std::string body;
    if (!ReadProcText(ProcFilePath(pid, "maps"), body)) return false;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t nl = body.find('\n', pos);
        if (nl == std::string::npos) nl = body.size();
        const std::string line = str::Trim(body.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty()) continue;
        MapRange m;
        if (ParseMapsLine(line, m)) out.push_back(std::move(m));
    }
    return !out.empty();
}

// cmdline iceriginde (NUL ayracli arg listesi) case-insensitive substring arar;
// kendi prosesimiz eslemeden haric tutulur
u32 FindPidByCmdline(const std::string& procName) {
    const std::string want = str::Lower(procName);
    const u32 self = (u32)::getpid();
    for (const u32 p : ScanPids()) {
        if (p == self) continue;
        std::string cl;
        if (!ReadProcText(ProcFilePath(p, "cmdline"), cl) || cl.empty()) continue;
        if (str::Lower(cl).find(want) != std::string::npos) return p;
    }
    return 0;
}

// eslesme bulunamazsa tanilama yardimci metni (Windows daliyla ayni tarz)
std::string BuildNotFoundText(const std::string& what) {
    std::string msg = "no process matching '" + what + "' found; running processes (first 15):";
    const u32 self = (u32)::getpid();
    size_t shown = 0;
    for (const u32 p : ScanPids()) {
        if (p == self) continue;
        const std::string name = ProcessDisplayName(p);
        if (name.empty()) continue;
        if (shown == 15) {
            msg += "\n  ... (use --pid <n> to attach to a specific process)";
            break;
        }
        msg += "\n  pid " + std::to_string(p) + "  " + name;
        shown++;
    }
    if (!shown) msg += "\n  (no visible processes; same-user or root permission may be required)";
    return msg;
}

// ---------------------------------------------------------------------------
// ProcLinuxReader - /proc tabanli IMemoryReader uygulamasi
// ---------------------------------------------------------------------------
class ProcLinuxReader final : public IMemoryReader {
public:
    // fabrika hatasi tasiyici: IsOK()==false + LastError ile donen inert ornek
    ProcLinuxReader() = default;

    explicit ProcLinuxReader(u32 pid) {
        pid_ = pid;
        if (!pid_) {
            lastErr_ = "invalid pid 0";
            return;
        }

        // proses hala yasiyor mu (/proc/<pid> dizini var mi)
        struct stat st{};
        if (::stat(ProcDirPath(pid_).c_str(), &st) != 0) {
            lastErr_ = ProcDirPath(pid_) + " not found: the process has already exited";
            return;
        }

        // once O_RDWR (Write / canli hex yamasi icin), reddedilirse O_RDONLY
        const std::string memPath = ProcFilePath(pid_, "mem");
        fd_ = ::open(memPath.c_str(), O_RDWR);
        rw_ = (fd_ >= 0);
        if (fd_ < 0) {
            fd_ = ::open(memPath.c_str(), O_RDONLY);
            if (fd_ >= 0)
                Log::Warn("/proc/%u/mem opened read-only - live hex patch (--hex-live) unavailable", pid_);
        }
        if (fd_ < 0) {
            const int e = errno;
            lastErr_ = "open(" + memPath + ") failed: " + ErrnoText(e) +
                       "; the process may have exited, or access is denied "
                       "(same-user or root required; yama ptrace_scope may block "
                       "cross-session attach; use --file)";
            return;
        }
        ok_ = true;
        EnumModules(); // en iyi caba; Modules() gerektiginde bir kez daha dener

        if (targetName_.empty()) targetName_ = ResolveTargetName();
        if (targetName_.empty()) targetName_ = "pid:" + std::to_string(pid_);

        if (!mods_.empty()) {
            Log::Ok("attached to %s (pid %u, %zu modules, main base %s)",
                    targetName_.c_str(), pid_, mods_.size(), Hex(mainBase_).c_str());
        } else {
            Log::Warn("attached to %s (pid %u) but no executable mappings are visible",
                      targetName_.c_str(), pid_);
        }
    }

    ~ProcLinuxReader() override {
        if (fd_ >= 0) ::close(fd_);
    }

    bool Read(u64 va, void* out, size_t size) override {
        if (!ok_ || fd_ < 0) {
            if (lastErr_.empty()) lastErr_ = "process not attached";
            return false;
        }
        if (size == 0) return true;
        if (!out) {
            lastErr_ = "null output buffer";
            return false;
        }
        if (va < kMinValidVa) {
            lastErr_ = "read at " + Hex(va) + " rejected (near-null address)";
            return false;
        }
        if (va > UINT64_MAX - (u64)size) {
            lastErr_ = "read at " + Hex(va) + " overflows the address range";
            return false;
        }

        u8* dst = (u8*)out;
        size_t done = 0;
        while (done < size) {
            const size_t chunk = std::min<size_t>(size - done, kMaxIoChunk);
            const ssize_t got = ::pread(fd_, dst + done, chunk, (off_t)(va + (u64)done));
            if (got < 0) {
                if (errno == EINTR) continue; // sinyal kesmesi: yeniden dene
                memset(dst + done, 0, size - done);
                lastErr_ = "pread failed at " + Hex(va + (u64)done) + ": " + ErrnoText(errno) +
                           " (unmapped or protected range)";
                return false;
            }
            if (got == 0) {
                memset(dst + done, 0, size - done);
                lastErr_ = "pread returned 0 at " + Hex(va + (u64)done) + " (unmapped range)";
                return false;
            }
            // kismi okuma: gelen kadar ilerle, kalan icin yeniden dene
            done += (size_t)got;
        }
        return true;
    }

    bool Write(u64 va, const void* data, size_t size) override {
        if (!ok_ || fd_ < 0) {
            if (lastErr_.empty()) lastErr_ = "process not attached";
            return false;
        }
        if (size == 0) return true;
        if (!rw_) {
            lastErr_ = "write rejected: /proc/<pid>/mem was opened read-only (O_RDWR denied)";
            return false;
        }
        if (!data) {
            lastErr_ = "null input buffer";
            return false;
        }
        if (va < kMinValidVa) {
            lastErr_ = "write at " + Hex(va) + " rejected (near-null address)";
            return false;
        }
        if (va > UINT64_MAX - (u64)size) {
            lastErr_ = "write at " + Hex(va) + " overflows the address range";
            return false;
        }

        const u8* src = (const u8*)data;
        size_t done = 0;
        while (done < size) {
            const size_t chunk = std::min<size_t>(size - done, kMaxIoChunk);
            const ssize_t put = ::pwrite(fd_, src + done, chunk, (off_t)(va + (u64)done));
            if (put < 0) {
                if (errno == EINTR) continue;
                lastErr_ = "pwrite failed at " + Hex(va + (u64)done) + ": " + ErrnoText(errno);
                return false;
            }
            if (put == 0) {
                lastErr_ = "pwrite wrote 0 bytes at " + Hex(va + (u64)done);
                return false;
            }
            // kismi yazma: yazilan kadar ilerle, kalan icin yeniden dene
            done += (size_t)put;
        }
        return true;
    }

    // --- A-1 (0.6.8): process_vm_readv scatter okuma ------------------------
    // SupportsScatter: attach basariliysa toplu yol acik (kernel 3.2+ std).
    bool SupportsScatter() const override { return ok_; }

    // Tek process_vm_readv cagrisinda kScatterIoCap adede kadar aralik; tam
    // okunmayan araliklar sayfa granulariteyle tekil toparlanir (alt-delikler
    // sifir doldurulur, yalnizca tam okunanlar sayilir).
    size_t ReadScatter(ScatterRange* ranges, size_t count) override {
        if (!ok_ || fd_ < 0) {
            if (lastErr_.empty()) lastErr_ = "process not attached";
            return 0;
        }
        if (!ranges || count == 0) return 0;

        // ENOSYS/EINVAL durumunda (eski kernel) varsayilan sira dongusune dus
        if (!scatterOk_) {
            size_t d = 0;
            for (size_t i = 0; i < count; i++) {
                if (ranges[i].len == 0) { d++; continue; }
                if (Read(ranges[i].va, ranges[i].dst, ranges[i].len)) d++;
            }
            return d;
        }

        std::vector<iovec> liov, riov;
        liov.reserve(std::min(count, kScatterIoCap));
        riov.reserve(std::min(count, kScatterIoCap));

        size_t done   = 0;   // tamamlanan aralik sayisi
        size_t next   = 0;   // islenecek ilk aralik
        bool   warned = false;

        // sayfa granulariteyle toparlama: mapped sayfalar okunur, alt-delik
        // sayfalar sifir doldurulur; tum baytlar okunduysa true
        auto PagedRecover = [&](const ScatterRange& rg) -> bool {
            constexpr size_t kPage = 4096;
            u8*    dst  = (u8*)rg.dst;
            u64    va   = rg.va;
            size_t left = rg.len;
            bool   all  = true;
            while (left) {
                const size_t take = (size_t)std::min<u64>(kPage - (va & (kPage - 1)), left);
                iovec l{ dst, take }, r{ (void*)(uintptr_t)va, take };
                ssize_t g = ::process_vm_readv(pid_, &l, 1, &r, 1, 0);
                if (g <= 0) {
                    memset(dst, 0, take);              // sub-hole: sifir doldur
                    all = false;
                } else if ((size_t)g < take) {
                    memset(dst + g, 0, take - (size_t)g);
                    all = false;
                }
                dst  += take;
                va   += take;
                left -= take;
            }
            if (!all && !warned) {
                Log::Warn("scatter recover: aralik %s icinde sayfa delikleri sifir dolduruldu",
                          Hex(rg.va).c_str());
                warned = true;
            }
            return all;
        };

        while (next < count) {
            if (ranges[next].len == 0) { done++; next++; continue; } // bos aralik = tam

            // batch kur: kScatterIoCap araliga kadar (sifir-uzunluk araliklari atlanir)
            size_t n = 0;
            liov.clear(); riov.clear();
            while (next + n < count && n < kScatterIoCap && ranges[next + n].len) {
                liov.push_back({ ranges[next + n].dst, ranges[next + n].len });
                riov.push_back({ (void*)(uintptr_t)ranges[next + n].va, ranges[next + n].len });
                n++;
            }

            ssize_t got;
            for (;;) {
                got = ::process_vm_readv(pid_, liov.data(), (unsigned long)n,
                                         riov.data(), (unsigned long)n, 0);
                if (got >= 0) break;
                if (errno == EINTR) continue;            // sinyal kesmesi: yeniden dene
                if (errno == ENOSYS || errno == EINVAL) { // eski kernel / cap eslesmesi
                    scatterOk_ = false;
                    Log::Warn("process_vm_readv kullanilamaz (%s); sira okumaya dusuldu",
                              ErrnoText(errno).c_str());
                    for (size_t i = 0; i < count; i++) {
                        if (ranges[i].len == 0) { done++; continue; }
                        if (Read(ranges[i].va, ranges[i].dst, ranges[i].len)) done++;
                    }
                    return done;
                }
                got = 0; // EFAULT/EPERM/ESRCH: batch baslangicinda ilerleme yok
                break;
            }

            // got bayt tamamlandi (local iov'lar remote ile ayni sira/uzunlukta):
            // basindan gezip tamamlanan araliklari isaretle, durulan araliktan
            // itibaren sayfa-granular tekil toparlama yap (delikten sonraki
            // araliklar yeniden okunabilir olabilir; tekil deneme bunu yakalar)
            u64 acc = 0;
            size_t i = 0;
            for (; i < n; i++) {
                if (acc + ranges[next + i].len <= (u64)got) {
                    acc += ranges[next + i].len;         // tam okundu
                    done++;
                } else break;                            // kismi/dokunulmamis: burada dur
            }
            for (; i < n; i++) {
                if (PagedRecover(ranges[next + i])) done++;
            }
            next += n;
        }
        return done;
    }

    std::vector<ModuleInfo> Modules() override {
        if (mods_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        return mods_;
    }

    u64 MainModuleBase() override {
        if (mods_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        return mainBase_;
    }

    std::string TargetName() override {
        if (targetName_.empty() && ok_ && enumAttempts_ < 2) EnumModules();
        if (!targetName_.empty()) return targetName_;
        return "pid:" + std::to_string(pid_);
    }

    bool IsLiveProcess() const override { return true; }

    // fd acik VE /proc/<pid> hala mevcut (ucuz stat kontrolu yeterli; kill
    // sinyali / zombie kontrolu bilerek yapilmaz)
    bool IsOK() const override {
        if (fd_ < 0) return false;
        struct stat st{};
        return ::stat(ProcDirPath(pid_).c_str(), &st) == 0;
    }

    std::string LastError() const override { return lastErr_; }

    // fabrika yardimcisi (IMemoryReader parcasi degil)
    void SetError(const std::string& m) { lastErr_ = m; }

private:
    void EnumModules() {
        mods_.clear();
        mainBase_ = 0;
        enumAttempts_++;

        exePath_ = ReadExeLink(pid_); // ana modulu tanimlamak icin

        std::vector<MapRange> maps;
        if (!ReadMaps(pid_, maps)) {
            Log::Warn("cannot read /proc/%u/maps (process may have exited)", pid_);
            return;
        }

        // A-2 (0.6.8): modul tabani artik tum izinli araliklarin en dusugu.
        // Yalnizca 'x' izinli araliklarla gruplarken taban .text segmentine
        // kayiyordu; ELF basligi ise r--p (headers) segmentinde yasar ve
        // snapshot ELF magic ile baslamayip PE/ELF ayristirmasini bozuyordu.
        // Gurultuyu engellemek icin: yolun EN AZ BIR 'x' araligi varsa modul
        // sayilir (salt-veri dosya eslemeleri - locale-archive gibi - atlanir).
        struct Acc { u64 minStart = 0; u64 maxEnd = 0; };
        std::map<std::string, Acc> byPath;
        std::set<std::string> execPaths;
        u64 firstExecStart = 0; // ana modul fallback'i: ilk x izinli aralik
        for (const MapRange& m : maps) {
            if (!m.exec) continue;
            if (!firstExecStart) firstExecStart = m.start;
            if (!m.path.empty()) execPaths.insert(m.path);
        }
        for (const MapRange& m : maps) {
            if (m.path.empty()) continue;
            if (!execPaths.count(m.path)) continue; // kodu olmayan esleme modul degil
            Acc& a = byPath[m.path];
            if (!a.minStart || m.start < a.minStart) a.minStart = m.start;
            if (m.end > a.maxEnd) a.maxEnd = m.end;
        }

        for (const auto& kv : byPath) {
            if (mods_.size() >= kMaxModules) {
                Log::Warn("/proc/%u: module cap (%zu) reached, remaining mappings skipped",
                          pid_, kMaxModules);
                break;
            }
            ModuleInfo mi;
            mi.name = BaseNameOf(kv.first);
            mi.base = kv.second.minStart;
            const u64 span = kv.second.maxEnd - kv.second.minStart;
            mi.size = (span > 0xFFFFFFFFull) ? 0xFFFFFFFFull : (u32)span; // u32 tasmasina kelep
            mods_.push_back(std::move(mi));
        }

        // base'e gore artan sira; PIE/non-PIE exe en dusuk tabanli oldugundan
        // front() pratikte ana moduldir (main.cpp / HttpServer Mods.front() secer)
        std::sort(mods_.begin(), mods_.end(),
                  [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });

        // ana modul tabani: exe yoluna ait ilk x izinli araligin baslangici;
        // yoksa ilk x izinli aralik; hicbiri yoksa 0
        if (!exePath_.empty()) {
            const auto it = byPath.find(exePath_);
            if (it != byPath.end()) mainBase_ = it->second.minStart;
        }
        if (!mainBase_) mainBase_ = firstExecStart;

        if (targetName_.empty()) targetName_ = ResolveTargetName();
    }

    std::string ResolveTargetName() const {
        // 1) exe basename (readlink /proc/<pid>/exe)
        if (!exePath_.empty()) {
            const std::string b = BaseNameOf(exePath_);
            if (!b.empty()) return b;
        }
        // 2) cmdline arg0 basename
        std::string cl;
        if (ReadProcText(ProcFilePath(pid_, "cmdline"), cl)) {
            const std::string arg0 = FirstCmdlineArg(cl);
            if (!arg0.empty()) return BaseNameOf(arg0);
        }
        return {}; // cagiran taraf "pid:<n>"e dusuyor
    }

    int         fd_ = -1;
    u32         pid_ = 0;
    bool        ok_ = false;
    bool        rw_ = false;          // fd O_RDWR acildi mi (Write destegi)
    bool        scatterOk_ = true;    // A-1: process_vm_readv kullanilabilir (ENOSYS'te false)
    int         enumAttempts_ = 0;
    u64         mainBase_ = 0;
    std::string exePath_;
    std::string targetName_;
    std::string lastErr_;
    std::vector<ModuleInfo> mods_;
};

} // namespace

// ---------------------------------------------------------------------------
// CreateProcessReader - fabrika (MemoryReader.h'de deklare)
// ---------------------------------------------------------------------------
std::unique_ptr<IMemoryReader> CreateProcessReader(const std::string& procName, u32 pid, bool kernelAssisted) {
    // --kernel Linux'ta yok sayilir: /proc/<pid>/mem zaten cekirdek uzerinden okur
    if (kernelAssisted)
        Log::Warn("--kernel Linux'ta yok sayildi (okuma /proc/<pid>/mem uzerinden)");

    u32 targetPid = pid;
    if (!targetPid) {
        if (procName.empty()) {
            auto r = std::make_unique<ProcLinuxReader>();
            r->SetError("no target specified: use --process <name> or --pid <n>");
            Log::Err("%s", r->LastError().c_str());
            return r;
        }
        // /proc/[0-9]* taramasi: cmdline iceriginde case-insensitive substring
        targetPid = FindPidByCmdline(procName);
        if (!targetPid) {
            auto r = std::make_unique<ProcLinuxReader>();
            r->SetError(BuildNotFoundText(procName));
            Log::Err("%s", r->LastError().c_str());
            return r;
        }
    }

    auto reader = std::make_unique<ProcLinuxReader>(targetPid);
    if (!reader->IsOK())
        Log::Err("%s", reader->LastError().c_str());
    return reader;
}

// ---------------------------------------------------------------------------
// ListLiveProcesses - canli proses listesi (--list-processes / serve /api/processes)
// ---------------------------------------------------------------------------

// deep tarama: exe dosyasinin ILK 8 MiB'sini okuyup UE surum dizelerini arar
// (procfs "/proc/<pid>/exe" sihirli symlink'i silinmis exe'yi de acar)
void DeepDetectUeVersionFromExe(u32 pid, ProcessListEntry& e) {
    constexpr size_t kMaxRead = 8u << 20;
    std::ifstream f(ProcFilePath(pid, "exe"), std::ios::binary);
    if (!f.good()) return;
    std::vector<char> buf(kMaxRead);
    f.read(buf.data(), (std::streamsize)buf.size());
    const size_t got = (size_t)f.gcount();
    if (!got) return;
    const std::vector<UeVersionHit> hits = UniFormat::UeVersionStrings((const u8*)buf.data(), got, 16);
    // surum numarasi olmayan ham eslesmeleri atla ("++UE4+Release-" gibi surumsuz
    // dize sabitleri binary icinde de bulunabilir); surumlu ilk hit'i al
    for (const UeVersionHit& h : hits) {
        if (h.version.empty()) continue;
        // "5.1.1" -> "5.1" (Windows deep taramasiyla ayni ipucu bicimi)
        const size_t dot2 = h.version.find('.', h.version.find('.') + 1);
        e.hint = "UE " + (dot2 == std::string::npos ? h.version : h.version.substr(0, dot2));
        e.hintDetail = "string " + h.raw + " (exe taramasi)";
        return;
    }
}

std::vector<ProcessListEntry> ListLiveProcesses(bool deepScan, size_t maxDeep) {
    std::vector<ProcessListEntry> out;

    size_t deepDone = 0;
    for (const u32 pid : ScanPids()) {
        // kernel thread'leri atla: cmdline bos VEYA /proc/<pid>/maps okunamiyor
        std::string cl;
        if (!ReadProcText(ProcFilePath(pid, "cmdline"), cl) || cl.empty()) continue;
        std::vector<MapRange> maps;
        if (!ReadMaps(pid, maps) || maps.empty()) continue;

        ProcessListEntry e;
        e.pid = pid;
        e.name = ProcessDisplayName(pid);
        if (e.name.empty()) continue; // adi okunmayan proses listeye girmez
        // NOT: kendi prosesimiz (getpid()) bilerek listede kalir; Windows dali
        // kendini atlar ama Linux harness'i kendi kaydini dogrular.

        // attach edilebilme: /proc/<pid>/mem O_RDONLY acilimi
        const int mfd = ::open(ProcFilePath(pid, "mem").c_str(), O_RDONLY);
        if (mfd >= 0) {
            e.attachable = true;
            ::close(mfd);
        }

        // modul sayisi: ayrik x izinli path sayisi (cap 64'e kadar say, sonra dur)
        // + GameAssembly taramasi (Unity IL2CPP ipucu)
        std::set<std::string> seen;
        bool hasGameAssembly = false;
        for (const MapRange& m : maps) {
            if (!m.exec || m.path.empty()) continue;
            if (seen.insert(m.path).second && e.moduleCount < 64)
                e.moduleCount++;
            if (!hasGameAssembly && str::Contains(str::Lower(m.path), "gameassembly"))
                hasGameAssembly = true;
        }

        // ipucu kurallari (Linux tabanli): GameAssembly* -> UnrealEditor -> -Shipping
        const std::string exeLower = str::Lower(BaseNameOf(ReadExeLink(pid)));
        if (hasGameAssembly) {
            e.hint = "Unity IL2CPP";
            e.hintDetail = "module GameAssembly*";
        } else if (exeLower.find("unrealeditor") != std::string::npos) {
            e.hint = "UE Editor";
            e.hintDetail = "image name UnrealEditor*";
        } else if (exeLower.find("-shipping") != std::string::npos) {
            e.hint = "UE";
            e.hintDetail = "image name *-Shipping*";
        }

        // deep tarama: attach edilebilen proseslerde exe icerigi UE surumu arar
        // (Unity hedefleri yeniden taranmaz; maxDeep cap'i CPU/IO frenidir)
        if (deepScan && deepDone < maxDeep && e.attachable &&
            (e.hint.empty() || e.hint == "UE")) {
            e.deep = true;
            deepDone++;
            DeepDetectUeVersionFromExe(pid, e);
        }

        out.push_back(std::move(e));
    }

    // ScanPids zaten numerik sirali doner; sozlesme geregi yine de pid'e gore sirala
    std::sort(out.begin(), out.end(),
              [](const ProcessListEntry& a, const ProcessListEntry& b) { return a.pid < b.pid; });
    return out;
}

} // namespace dumper

#else // !defined(_WIN32) && !defined(__linux__)

// Linux has its own process reader backend above (#elif __linux__). The Win32
// reader backends remain Windows-only (see CMakeLists.txt); the remaining
// non-Windows hosts (macOS/BSD) keep the inert stubs below.
namespace dumper {

std::unique_ptr<IMemoryReader> CreateProcessReader(const std::string& procName, u32 pid, bool kernelAssisted) {
    (void)procName;
    (void)pid;
    (void)kernelAssisted;
    Log::Err("process mode requires a Windows or Linux build (no process reader backend on this host)");
    return nullptr;
}

std::vector<ProcessListEntry> ListLiveProcesses(bool deepScan, size_t maxDeep) {
    (void)deepScan;
    (void)maxDeep;
    return {};
}

} // namespace dumper

#endif // _WIN32
