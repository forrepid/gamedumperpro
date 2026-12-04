// ============================================================================
// DumperPro - tests/proclinux_harness.cpp
//
// Linux proses okuma backend'i (ProcLinuxReader / /proc/<pid>/mem) dogrulama
// kosucusu (task 3: Windows-disi sistem API arastirmasinin ilk kod adimi).
// CMake HEDEFINE DEGILDIR; yalnizca manuel derlenir ve calistirilir:
//
//   g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Isrc -o
//       build/proclinux_harness tests/proclinux_harness.cpp
//       src/core/ProcessReader.cpp src/core/MemoryReader.cpp src/core/PEFile.cpp
//       src/file/UniFormat.cpp src/file/MachO.cpp src/file/PakLister.cpp
//       src/utils/Logger.cpp src/utils/Progress.cpp
//
//   ./build/proclinux_harness
//   (argumansiz; tum dogrulamalar gecerse cikis kodu 0, hata varsa 1)
//
// TU notu: UniFormat.cpp -> SniffMagic icin MachO.cpp + PakLister.cpp
// gerektirir (capraz bagimlilik). FileReader.cpp / DataType.cpp link icin
// gerekli degil (en kucuk calisan TU seti; DataType.cpp uzerinde ayrica
// onceden var olan -Wformat-truncation uyarisi var).
//
// Akis (kendi basina fork() tabanli oz-test):
//   1) fork() ile cocuk proses: mmap(NULL, 4096, RW, MAP_PRIVATE|ANON) uzerine
//      32 bayt sihirli dizi ("DUMPERPRO-PROCLINUX-TEST" + 4x0x41 sayac alani +
//      4xNUL sonlandirma), +32'ye u64 cookie (0xDEADBEEFCAFEBABE), +40'a NUL
//      bitisli C string yazar; "pid mmapAddr" satirini pipe ile parent'a
//      gonderir ve ~10 sn uyur (parent sonunda SIGKILL atar).
//   2) parent: CreateProcessReader("", childPid, false) ile /proc/<pid>/mem
//      backend'ine baglanir; ham okuma / tipli okuma / ReadCString / Modules /
//      MainModuleBase / TargetName / Write(+geri alma) / unmapped-hata
//      kontrollerini kosar.
//   3) ListLiveProcesses(false, 0) bos degil + kendi prosesi (getpid())
//      listede ve attachable.
//
// NOT: ayni kullanici altinda calisir; yama ptrace_scope=1 olsa bile cocuk
// alt proses oldugu icin /proc/<pid>/mem acilimi serbesttir (root sandbox'ta
// O_RDWR + Write() beklenir; O_RDWR reddedilirse Write testi "orthogonal
// durum" olarak PASS sayilir ve not dusulur).
// ============================================================================

#include "../src/core/MemoryReader.h"
#include "../src/utils/Logger.h"
#include "../src/utils/StrUtil.h"

#include <sys/mman.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace dumper;

namespace {

int gChecks = 0;
int gFails  = 0;

void CheckTrue(const char* what, bool ok, const std::string& detail = "") {
    gChecks++;
    std::printf("[%s] %s%s%s\n", ok ? "PASS" : "FAIL", what,
                ok ? "" : " | ", ok ? "" : detail.c_str());
    if (!ok) gFails++;
}

void CheckStr(const char* what, const std::string& got, const std::string& want) {
    gChecks++;
    const bool ok = (got == want);
    std::printf("[%s] %-46s got='%s' want='%s'\n", ok ? "PASS" : "FAIL", what,
                got.c_str(), want.c_str());
    if (!ok) gFails++;
}

// fixture: 32 bayt = "DUMPERPRO-PROCLINUX-TEST" (24 karakter) + 4x0x41 (sayac
// alani) + 4x0x00 (sonlandirma; ReadCString burada durur)
std::vector<u8> MakeMagic() {
    static const char kStr[] = "DUMPERPRO-PROCLINUX-TEST"; // 24 karakter (NUL haric)
    std::vector<u8> m(32, 0);
    for (int i = 0; i < 24; i++) m[(size_t)i] = (u8)kStr[i];
    for (int i = 24; i < 28; i++) m[(size_t)i] = 0x41;
    return m; // son 4 bayt 0 kalir
}

std::string BaseNameOf(const std::string& p) {
    const size_t s = p.find_last_of('/');
    return (s == std::string::npos) ? p : p.substr(s + 1);
}

} // namespace

int main(int argc, char** argv) {
    // harnes'in kendi binary adi (cocuk comm/exe ayni binary'yi isaret eder)
    const std::string selfBase = (argc > 0 && argv[0]) ? BaseNameOf(argv[0]) : "proclinux_harness";

    const std::vector<u8> magic = MakeMagic();
    constexpr u64 kCookie = 0xDEADBEEFCAFEBABEull;

    // ---- cocuk proses: fikstur sayfasi hazirla, adresi pipe ile bildir ----
    int pipeFd[2];
    if (::pipe(pipeFd) != 0) {
        std::fprintf(stderr, "pipe olusturulamadi\n");
        return 1;
    }

    const pid_t childPid = ::fork();
    if (childPid < 0) {
        std::fprintf(stderr, "fork basarisiz\n");
        return 1;
    }
    if (childPid == 0) {
        // ---------------- cocuk ----------------
        ::close(pipeFd[0]);
        void* page = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) ::_exit(97);

        ::memcpy(page, magic.data(), magic.size());
        ::memcpy((u8*)page + 32, &kCookie, sizeof(kCookie));
        const char cstr[] = "merhaba-dumperpro";
        ::memcpy((u8*)page + 40, cstr, sizeof(cstr)); // NUL dahil

        char line[128];
        const int n = std::snprintf(line, sizeof(line), "%d %llx\n",
                                    (int)::getpid(), (unsigned long long)(uintptr_t)page);
        const ssize_t w = ::write(pipeFd[1], line, (size_t)n);
        (void)w;
        ::close(pipeFd[1]);

        // parent SIGKILL ile toplayacak; en fazla ~10 sn bekle (guvenlik siniri)
        for (int i = 0; i < 100; i++) ::usleep(100 * 1000);
        ::_exit(0);
    }

    // ---------------- parent ----------------
    ::close(pipeFd[1]);

    // temizlik: cocuk yasiyorsa SIGKILL + waitpid (zaten cikmissa ESRCH, onemsiz)
    auto cleanupChild = [&]() {
        ::kill(childPid, SIGKILL);
        int st = 0;
        ::waitpid(childPid, &st, 0);
    };

    char buf[128] = {};
    const ssize_t got = ::read(pipeFd[0], buf, sizeof(buf) - 1);
    ::close(pipeFd[0]);
    if (got <= 0) {
        std::fprintf(stderr, "cocuk pipe bildirimi okunamadi (got=%zd)\n", got);
        cleanupChild();
        return 1;
    }
    unsigned reportedPid = 0;
    unsigned long long addr = 0;
    if (std::sscanf(buf, "%u %llx", &reportedPid, &addr) != 2 || !addr) {
        std::fprintf(stderr, "pipe satiri cozulemedi: '%s'\n", buf);
        cleanupChild();
        return 1;
    }
    const u64 mmapAddr = (u64)addr;

    Log::Info("cocuk fikstur hazir: pid %u, mmap %s", reportedPid, Hex(mmapAddr).c_str());
    CheckTrue("pipe pid == fork pid", reportedPid == (unsigned)childPid,
              "reported=" + std::to_string(reportedPid));

    // ---- 1) reader baglanisi ----
    std::unique_ptr<IMemoryReader> reader = CreateProcessReader("", (u32)childPid, false);
    CheckTrue("CreateProcessReader(pid) reader dondu", reader != nullptr);
    if (!reader) {
        cleanupChild();
        std::printf("\nPROCLINUX HARNESS: %d/%d PASS\n", gChecks - gFails, gChecks);
        return 1;
    }
    CheckTrue("IsOK()", reader->IsOK(), reader->LastError());
    CheckTrue("LastError baslangicta bos", reader->LastError().empty(), reader->LastError());
    if (!reader->IsOK()) {
        cleanupChild();
        std::printf("\nPROCLINUX HARNESS: %d/%d PASS\n", gChecks - gFails, gChecks);
        return 1;
    }

    // ---- 2) ham okuma: 32 bayt sihirli dizi birebir ----
    u8 gotBuf[32] = {};
    const bool okRead = reader->Read(mmapAddr, gotBuf, sizeof(gotBuf));
    CheckTrue("Read(mmapAddr, 32) true", okRead, reader->LastError());
    if (okRead) {
        const bool eq = std::memcmp(gotBuf, magic.data(), magic.size()) == 0;
        CheckTrue("sihirli dizi birebir", eq,
                  eq ? "" : "okunan 24 bayt: " + std::string((const char*)gotBuf, 24));
    }

    // ---- 3) tipli okuma: cookie ----
    u64 cookie = 0;
    const bool okCookie = reader->ReadU64(mmapAddr + 32, cookie);
    CheckTrue("ReadU64(+32) == 0xDEADBEEFCAFEBABE", okCookie && cookie == kCookie,
              okCookie ? ("okunan: " + Hex(cookie)) : reader->LastError());

    // ---- 4) C string okuma (fixture NUL ile bitiyor) ----
    CheckStr("ReadCString(mmapAddr)", reader->ReadCString(mmapAddr), "DUMPERPRO-PROCLINUX-TESTAAAA");
    CheckStr("ReadCString(+40)", reader->ReadCString(mmapAddr + 40), "merhaba-dumperpro");

    // ---- 5) moduller + ana modul ----
    const std::vector<ModuleInfo> mods = reader->Modules();
    CheckTrue("Modules() bos degil", !mods.empty(), "count=0");
    const u64 mainBase = reader->MainModuleBase();
    CheckTrue("MainModuleBase() != 0", mainBase != 0);
    bool mainInMods = false;
    for (const ModuleInfo& m : mods) {
        if (m.base == mainBase) { mainInMods = true; break; }
    }
    CheckTrue("MainModuleBase Modules() icinde", mainInMods);

    // ---- 6) hedef adi: cocugun exe'si harnes binary'sidir ----
    const std::string tn = reader->TargetName();
    CheckTrue("TargetName harnes adini iceriyor", tn.find(selfBase) != std::string::npos, tn);

    // ---- 7) yazma (O_RDWR beklenir) + orijinal baytin geri alinmasi ----
    const bool wrote = reader->Write(mmapAddr, "Z", 1);
    if (wrote) {
        u8 back = 0;
        const bool okBack = reader->Read(mmapAddr, &back, 1);
        CheckTrue("Write('Z') sonra okunan bayt", okBack && back == 'Z',
                  okBack ? "okunan bayt != 'Z'" : reader->LastError());
        const u8 orig = magic[0]; // 'D'
        const bool okRestore = reader->Write(mmapAddr, &orig, 1);
        u8 back2 = 0;
        reader->Read(mmapAddr, &back2, 1);
        CheckTrue("orijinal bayt geri yazildi", okRestore && back2 == orig,
                  "geri yazim sonrasi bayt != 'D'");
    } else {
        // orthogonal durum: O_RDWR reddedildi (fd O_RDONLY) -> Write yok ama
        // LastError dolu olmali. Root sandbox'ta RW beklenir; O_RDONLY'ye
        // dusmesi ortogonal durumdur ve PASS sayilir (yukarida NOT basili).
        std::printf("[NOT ] Write desteklenmedi (O_RDWR reddi) - orthogonal durum, kabul: %s\n",
                    reader->LastError().c_str());
        CheckTrue("Write(false) + LastError dolu", !reader->LastError().empty());
    }

    // ---- 8) unmapped aralik: false + hata mesaji ----
    u8 sink[8] = {};
    const u64 probe = 0x0000100000000000ull; // kucuk bir prosesde asla mapli degil
    CheckTrue("unmapped okuma false", !reader->Read(probe, sink, sizeof(sink)),
              "okuma beklenmedik sekilde basarili");

    // ---- 9) ListLiveProcesses: kendi prosesimizi bul ----
    const std::vector<ProcessListEntry> list = ListLiveProcesses(false, 0);
    CheckTrue("ListLiveProcesses bos degil", !list.empty(), "count=0");
    const ProcessListEntry* self = nullptr;
    for (const ProcessListEntry& e : list) {
        if (e.pid == (u32)::getpid()) { self = &e; break; }
    }
    CheckTrue("kendi pid listede", self != nullptr);
    if (self) {
        CheckTrue("kendi proses attachable", self->attachable);
        CheckTrue("kendi moduleCount > 0", self->moduleCount > 0, "moduleCount=0");
        // comm 15 karaktere kesilir; prefix eslesmesi de kabul
        const bool nameMatch = !self->name.empty() &&
            (selfBase.rfind(self->name, 0) == 0 || self->name.find(selfBase) != std::string::npos);
        CheckTrue("kendi adi harnes adi", nameMatch, "name='" + self->name + "'");
    }

    // ---- temizlik + ozet ----
    cleanupChild();
    std::printf("\nPROCLINUX HARNESS: %d/%d PASS\n", gChecks - gFails, gChecks);
    return gFails ? 1 : 0;
}
