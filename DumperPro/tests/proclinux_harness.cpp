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
#include "../src/file/UniFormat.h"
#include "../src/utils/Logger.h"
#include "../src/utils/StrUtil.h"

#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/syscall.h> // B-2: SYS_pidfd_open yetenek testi
#include <poll.h>        // B-2: pidfd POLLHUP davranisi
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

    // ---- 9) A-1 ReadScatter: coklu aralik tek cagri ----
    {
        CheckTrue("SupportsScatter() true", reader->SupportsScatter());

        u8 m1[8] = {}, m2[8] = {}, ck[8] = {}, st[8] = {};
        std::vector<IMemoryReader::ScatterRange> sc = {
            { mmapAddr + 0,  m1, 8 },
            { mmapAddr + 32, ck, 8 },
            { mmapAddr + 40, st, 8 },
            { mmapAddr + 24, m2, 8 }, // sayac alani (0x41 dizi)
        };
        const size_t okN = reader->ReadScatter(sc.data(), sc.size());
        CheckTrue("ReadScatter 4/4 aralik", okN == 4, "okunan=" + std::to_string(okN));
        bool magicOk = ::memcmp(m1, magic.data(), 8) == 0;
        u64 cookieV = 0; ::memcpy(&cookieV, ck, 8);
        CheckTrue("scatter aralik-0 sihirli", magicOk);
        CheckTrue("scatter cookie degeri", cookieV == kCookie);
        CheckStr("scatter cstring", std::string((const char*)st, st[8 - 1] ? 8 : 8)
                 .substr(0, 8), "merhaba-");

        // sifir-uzunluk araligi "tam" sayilir
        IMemoryReader::ScatterRange withZero[] = {
            { mmapAddr + 0, m1, 8 },
            { mmapAddr + 4, nullptr, 0 },
            { mmapAddr + 32, ck, 8 },
        };
        const size_t okZ = reader->ReadScatter(withZero, 3);
        CheckTrue("ReadScatter sifir-uzunluk = 3/3", okZ == 3, "okunan=" + std::to_string(okZ));
    }

    // ---- 9b) A-1 ReadScatter delikli batch: tam okunmayanlar sayilmaz ----
    {
        const u64 holeVa = 0x0000100000000000ull; // kucuk prosesde asla mapli degil
        u8 a[8] = {}, b[8] = {}, c[8] = {};
        IMemoryReader::ScatterRange sc[] = {
            { mmapAddr + 0,  a, 8 },
            { holeVa,        b, 8 },
            { mmapAddr + 32, c, 8 },
        };
        const size_t okN = reader->ReadScatter(sc, 3);
        CheckTrue("delikli scatter 2/3 aralik", okN == 2, "okunan=" + std::to_string(okN));
        CheckTrue("delikli scatter aralik-0 saglam", ::memcmp(a, magic.data(), 8) == 0);
        u64 cookieV = 0; ::memcpy(&cookieV, c, 8);
        CheckTrue("delikli scatter aralik-2 saglam", cookieV == kCookie);
    }

    // ---- 9c) sentetik mapped-ELF: ParseElfMapped + ParseElfDynSymMapped ----
    {
        // ELF64 LE DYN: ehdr + 2 phdr (PT_LOAD, PT_DYNAMIC) + data bloklari
        // layout: ehdr@0, phdrs@64, dynamic@0x100, hash@0x140, symtab@0x160,
        //         strtab@0x1C0, kod@0x200 (sembol va'leri image-relative)
        std::vector<u8> elf(0x280, 0);
        const u64 DYN_OFF = 0x100, HASH_OFF = 0x140, SYM_OFF = 0x160,
                  STR_OFF = 0x1C0, STR_SIZE = 0x40;

        // ehdr (64 bayt)
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2;    // 64-bit
        elf[5] = 1;    // LE
        auto W16 = [&](size_t off, u16 v) { elf[off] = v & 0xFF; elf[off+1] = (v >> 8) & 0xFF; };
        auto W32 = [&](size_t off, u32 v) { for (int i = 0; i < 4; i++) elf[off+i] = (v >> (8*i)) & 0xFF; };
        auto W64 = [&](size_t off, u64 v) { for (int i = 0; i < 8; i++) elf[off+i] = (v >> (8*i)) & 0xFF; };
        W16(16, 3);        // e_type = ET_DYN
        W16(18, 0x3E);     // e_machine = x86-64
        W64(24, 0x200);    // e_entry
        W64(0x20, 64);     // e_phoff
        W16(0x36, 56);     // e_phentsize
        W16(0x38, 2);      // e_phnum
        // phdr[0] PT_LOAD: va=0 off=0 filesz=0x280 memsz=0x280 R+X
        W32(64 + 0, 1); W32(64 + 4, 5);
        W64(64 + 8, 0); W64(64 + 16, 0); W64(64 + 24, 0x280); W64(64 + 32, 0x280);
        // phdr[1] PT_DYNAMIC: va=0x100 off=0x100 filesz=96 memsz=96 R+W
        W32(64 + 56 + 0, 2); W32(64 + 56 + 4, 6);
        W64(64 + 56 + 8, DYN_OFF); W64(64 + 56 + 16, DYN_OFF);
        W64(64 + 56 + 24, 96); W64(64 + 56 + 32, 96);
        // dynamic dizisi (DT_*)
        struct Dyn { u64 tag, val; };
        const Dyn dyns[] = {
            { 4, HASH_OFF },          // DT_HASH
            { 5, STR_OFF },           // DT_STRTAB
            { 6, SYM_OFF },           // DT_SYMTAB
            { 10, STR_SIZE },         // DT_STRSZ
            { 11, 24 },               // DT_SYMENT
            { 0, 0 },                 // DT_NULL
        };
        for (size_t i = 0; i < sizeof(dyns)/sizeof(Dyn); i++) {
            W64(DYN_OFF + i*16, dyns[i].tag);
            W64(DYN_OFF + i*16 + 8, dyns[i].val);
        }
        // DT_HASH: nbucket=1, nchain=3, bucket[0]=1, chains={0,2,1}
        W32(HASH_OFF + 0, 1); W32(HASH_OFF + 4, 3);
        W32(HASH_OFF + 8, 1);
        W32(HASH_OFF + 12, 0); W32(HASH_OFF + 16, 2); W32(HASH_OFF + 20, 1);
        // symtab: [0] null, [1] FUNC GLOBAL va=0x200 name=1 "dumper_probe",
        //         [2] OBJECT GLOBAL va=0x220 name=14 "dumper_data"
        auto Sym = [&](size_t off, u32 name, u8 info, u64 val) {
            W32(off + 0, name); elf[off + 4] = info; elf[off + 5] = 0;
            W16(off + 6, 1); W64(off + 8, val); W64(off + 16, 16);
        };
        Sym(SYM_OFF + 0,  0, 0, 0);
        Sym(SYM_OFF + 24, 1, 0x12, 0x200); // bind=1 GLOBAL type=2 FUNC
        Sym(SYM_OFF + 48, 14, 0x11, 0x220); // bind=1 GLOBAL type=1 OBJECT
        // strtab: "\0dumper_probe\0dumper_data\0"
        const char* names = "\0dumper_probe\0dumper_data\0"; // 1 + 13 + 12 + 1
        ::memcpy(elf.data() + STR_OFF, names, 27);

        UniFormat::ElfMappedInfo mi;
        const bool ok = UniFormat::ParseElfMapped(elf.data(), elf.size(), mi, 0);
        CheckTrue("sentetik mapped-ELF parse", ok && mi.valid);
        CheckTrue("sentetik ELF tip DYN", mi.type == "DYN", mi.type);
        CheckTrue("sentetik ELF 64-bit x86-64", mi.bits == 64 && mi.machine == "x86-64");
        CheckTrue("sentetik PT_DYNAMIC var", mi.hasDynamic && mi.dynamicCount >= 5);
        CheckTrue("sentetik DT_HASH tespit", mi.hasDtHash);
        CheckTrue("sentetik symtab offset", mi.symTabOff == SYM_OFF,
                  "got=" + Hex(mi.symTabOff) + " want=" + Hex(SYM_OFF));
        CheckTrue("sentetik strtab offset", mi.strTabOff == STR_OFF);

        std::vector<ElfDynSym> syms;
        u32 total = 0;
        UniFormat::ParseElfDynSymMapped(elf.data(), elf.size(), mi, syms, 16, &total);
        CheckTrue("sentetik dynsym toplam=3", total == 3, "total=" + std::to_string(total));
        CheckTrue("sentetik dynsym cikti>=2", syms.size() >= 2, "syms=" + std::to_string(syms.size()));
        bool probeOk = false, dataOk = false;
        for (const ElfDynSym& s : syms) {
            if (s.name == "dumper_probe") probeOk = (s.type == "FUNC" && s.bind == "GLOBAL" && s.value == 0x200);
            if (s.name == "dumper_data")  dataOk  = (s.type == "OBJECT" && s.value == 0x220);
        }
        CheckTrue("sentetik dumper_probe FUNC/GLOBAL@0x200", probeOk);
        CheckTrue("sentetik dumper_data OBJECT@0x220", dataOk);
    }

    // ---- 9d) A-2 ModuleImage::LoadFromReader -> ELF snapshot (cocuk exe) ----
    {
        const std::vector<ModuleInfo> mods = reader->Modules();
        const ModuleInfo* exeMod = nullptr;
        for (const ModuleInfo& m : mods) {
            if (m.name == selfBase) { exeMod = &m; break; }
        }
        CheckTrue("cocuk exe modulu bulundu", exeMod != nullptr, "mods=" + std::to_string(mods.size()));
        if (exeMod) {
            ModuleImage img;
            const bool ok = img.LoadFromReader(*reader, *exeMod);
            CheckTrue("ModuleImage LoadFromReader (ELF)", ok, img.pe ? "" : "pe yok (ELF bekleniyor)");
            CheckTrue("IsElfImage() true", ok && img.IsElfImage());
            CheckTrue("ELF snapshot PE parse atlandi", ok && img.pe == nullptr);

            // mapped-ELF facts snapshot uzerinde (uniform layout; DYN pie)
            UniFormat::ElfMappedInfo mi;
            UniFormat::ParseElfMapped(img.Data.data(), img.Data.size(), mi, 0);
            CheckTrue("snapshot mapped-ELF gecerli", mi.valid && mi.phdrCount >= 1,
                      "phdr=" + std::to_string(mi.phdrCount));
            bool dynType = (mi.type == "DYN" || mi.type == "EXEC");
            CheckTrue("snapshot ELF tip DYN/EXEC", dynType, mi.type);

            // snapshot'i diske yaz + boyut dogrulama (Il2CppDumper kaynak akisi)
            ::mkdir("tests", 0755);
            ::mkdir("tests/tmp", 0755);
            const std::string snapPath = "tests/tmp/elf_snapshot_test.so";
            FILE* f = std::fopen(snapPath.c_str(), "wb");
            bool wrote = false;
            if (f) {
                wrote = std::fwrite(img.Data.data(), 1, img.Data.size(), f) == img.Data.size();
                std::fclose(f);
            }
            CheckTrue("snapshot diske yazildi", wrote && img.Data.size() > 0,
                      snapPath + " size=" + std::to_string(img.Data.size()));
        }
    }

    // ---- 10) ListLiveProcesses: kendi prosesimizi bul ----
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

    // ---- 11) B-2 (0.7.6) pidfd: kernel yetenegi + isim-cozumleme + olü-proses ----
    {
#if defined(SYS_pidfd_open)
        // kernel yetenegi: pidfd_open(child) acilmali (kernel 5.3+)
        const int probeFd = (int)::syscall(SYS_pidfd_open, (unsigned long long)childPid, 0ull);
        const int probeErr = errno;
        CheckTrue("pidfd_open(child) destekli (kernel 5.3+)", probeFd >= 0,
                  probeFd < 0 ? ("errno=" + std::to_string(probeErr)) : "");
        if (probeFd >= 0) {
            // POLLHUP beklemeden canli: poll events=0 -> r=0 (olay yok)
            struct pollfd p{};
            p.fd = probeFd;
            p.events = 0;
            const int r = ::poll(&p, 1, 0);
            CheckTrue("pidfd poll: yasiyan proses olay uretmez", r == 0 && !(p.revents & POLLHUP),
                      "r=" + std::to_string(r) + " revents=" + std::to_string(p.revents));
            ::close(probeFd);
        }
#else
        std::printf("[NOT ] SYS_pidfd_open sabitleri yok (eski toolchain) - pidfd yetenek testi atlandi\n");
#endif

        // isim-cozumleme yolu (scan -> pin -> re-verify): FindPidByCmdline kendi
        // prosesini atlar ama fork edilen COCUK ayni cmdline'i tasir -> cozumleme
        // cocuga gider. Okuma probu fork-kopya sabit (cocugun bellek kopyasi
        // ayni degeri tasir; parent-increment sayac KULLANILMAZ).
        static const u64 kSelfProbeCookie = 0x5A5A5A5AA5A5A5A5ull;
        std::unique_ptr<IMemoryReader> byName = CreateProcessReader(selfBase, 0, false);
        CheckTrue("CreateProcessReader(name) reader dondu", byName != nullptr);
        if (byName) {
            CheckTrue("isim-cozumleme IsOK()", byName->IsOK(), byName->LastError());
            const std::string tn = byName->TargetName();
            CheckTrue("isim-cozumleme hedef adini iceriyor", tn.find(selfBase) != std::string::npos, tn);
            // pinli oturumda okuma da calismali (fork-kopya cookie)
            u64 probeVal = 0;
            CheckTrue("isim-cozumleme ReadU64(fork-kopya cookie)",
                      byName->ReadU64((u64)(uintptr_t)&kSelfProbeCookie, probeVal) &&
                      probeVal == kSelfProbeCookie, byName->LastError());
        }

        // olu proses: pidfd_open ESRCH (veya eski kernelde stat fail) ->
        // inert reader + aciklayan LastError (PID-reuse guvenli hata yolu)
        cleanupChild();
        std::unique_ptr<IMemoryReader> dead = CreateProcessReader("", (u32)childPid, false);
        CheckTrue("olu proses: inert reader dondu (sozlesme)", dead != nullptr);
        if (dead) {
            CheckTrue("olu proses IsOK() false", !dead->IsOK());
            CheckTrue("olu proses LastError dolu", !dead->LastError().empty(), dead->LastError());
        }
        // isim-cozumleme okunan reader'lar kapatildi; cocuk toplandi ->
        // PID-reuse penceresi kapaliydi (pidfd pin + tam dogrulama)
    }

    // ---- temizlik + ozet ----
    cleanupChild();
    std::printf("\nPROCLINUX HARNESS: %d/%d PASS\n", gChecks - gFails, gChecks);
    return gFails ? 1 : 0;
}
