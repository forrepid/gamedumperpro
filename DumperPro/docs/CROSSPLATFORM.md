# CROSSPLATFORM.md — Windows-dışı sistem API araştırması

> **0.6.6 araştırması** — kullanıcı isteği: *"windows dışında diğer sistem apilerinide
> araştır incele doğrula ve projemize ekleyebilir miyiz bak."*
>
> Yöntem: **araştır → bul → incele → doğrula → ekle.** Bu belge araştırma/inceleme/
> doğrulama sonucunu ve projeye ekleme kararlarını tutar. İlk kod adımı
> (`/proc/<pid>/mem` Linux okuma katmanı) bu dönemde eklendi ve sandbox'ta
> doğrulandı (bkz. 5.1).

---

## 1. Özet: projeye eklenebilir mi?

**EVET — üç katman halinde:**

| Katman | Ne | Durum (0.6.6) |
|---|---|---|
| **L1 — Offline dosya/bellek analizi** | PE/ELF/DEX/Mach-O/APK/pak statik çözümleme | Zaten taşınabilir; Linux'ta derlenip çalışıyor |
| **L2 — Canlı okuma (IMemoryReader)** | `/proc/<pid>/mem` (Linux) + GDB RSP (her yer) + `mach_vm_read` (macOS, B-1 0.7.6) | **Linux reader EKLENDİ** (0.6.6) + **pidfd pin** (0.7.6), RSP 0.6.1'de, **macOS MachReader EKLENDİ** (0.7.6 — kullanıcı doğrulaması beklenir) |
| **L3 — Privilege'lı okuma** | ptrace SEIZE, kprobes/eBPF, Mach task ports, kernel modülü | Araştırıldı; karar: RSP (b) ve eBPF (c) sonraki dönemler |

Ortak soyutlama zaten var: `IMemoryReader`
(`src/core/MemoryReader.h:14-55` — Read/Write/Modules/MainModuleBase/TargetName/
IsOK/LastError). Yeni platform backend'i = bu arayüzü gerçekleyen bir sınıf +
`CreateProcessReader`/`TryCreateXxxReader` fabrikasına bağlama. Windows dışı
fabrika stub'u (`ProcessReader.cpp` `#else` dalı) 0.6.6'da `#elif
defined(__linux__)` ile gerçek Linux okuyucuyla değiştirildi.

---

## 2. Linux (geliştirme ve hedef makine)

### 2.1 Bellek okuma API'leri (araştırma sonuçları)

| API | Yöntem | Yetki | Not |
|---|---|---|---|
| **`/proc/<pid>/mem` + pread** | dosya tabanlı tüm VA uzayı okuma | aynı kullanıcı **veya** root; `/proc/sys/kernel/yama/ptrace_scope` kısıtı | **EKLENDİ (0.6.6)**: `ProcLinuxReader` — pread/pwrite, `/proc/<pid>/maps` modül listesi, `/proc/<pid>/exe` ana modül. Okuma+Yazma (O_RDWR açılırsa) |
| **`process_vm_readv`/`process_vm_writev`** (man 2) | syscall, iovec scatter/gather | aynı kural (ptrace_scope) | scatter-gather avantajı; 0.6.6'da pread yeterli — batch okuma önerisi olarak kaydedildi |
| **`ptrace(PTRACE_ATTACH/SEIZE)`** | hedefi durdur, `PTRACE_PEEKDATA` | same-user/root; SEIZE kesinti yapmadan izler | İSTEĞE BAĞLI: tek başına okuma için gereksiz (proc/mem yeterli); **freeze-and-snapshot** senaryosu için sonraki dönem adayı |
| **`pidfd_open` + `pidfd_getfd`** (5.6+) | pid ömrü güvenli tutamaçlar | kısıt yok | pid yeniden kullanımı (PID reuse) yarışını önler — **EKLENDİ (0.7.6)**: `pidfd_open` pin (SYS=434; kernel 5.3+) fabrikada "çöz→pin→re-verify" + `poll(POLLHUP)` tabanlı IsOK (bkz. CAPABILITIES 1.40; `pidfd_getfd` gerekmez — mem fd bizde, pin yeterli) |
| **`/proc/<pid>/maps`** | modül/aralık envanteri | okunabilir | **EKLENDİ (0.6.6)** — ModuleInfo gerçekleme |
| **kprobes / eBPF (bpf(kprobe_read))** | kernel tarafında okuma | root + CAP_BPF | anti-cheat bypass değil, **salt-okunur telemetri** — **EKLENDİ (0.7.7)**: `telemetry` modülü (0.1.0, `--kprobe`) — tracefs kprobe_events + elle-assemble eBPF sayaç programı (libbpf yok; minimal UAPI alt kümesi + static_assert; attach: perf tracepoint id + PERF_EVENT_IOC_SET_BPF; bkz. TELEMETRY.md + CAPABILITIES 1.42). Ayrıcalıklı yol kullanıcı makinesinde doğrulanacak |
| **`/dev/mem`, `/dev/kmem`** | fiziksel bellek | root, `CONFIG_STRICT_DEVMEM` kapalıysa | modern çekirdekte kapalı — **kabul edildi: kullanma** |
| **userfaultfd** | sayfa hatası yakalama | root/unprivileged_checkbox | dumper için gereksiz karmaşıklık — reddedildi |

### 2.2 Doğrulama (sandbox'ta yapıldı)

- `tests/proclinux_harness.cpp` (fork-tabanlı öz-test): **21/21 PASS** —
  Read/ReadU64/ReadCString/Write/Modules/MainModuleBase/TargetName/
  ListLiveProcesses + unmapped okuma zarif hatası.
- `DumperPro --list-processes` Linux'ta artık gerçek çıktı veriyor (prose adı,
  modül sayısı, attach edilebilirlik, UE/Unity ipuçları).
- Sınırlar (kabul edildi): başka kullanıcının prosesi okunamaz; ptrace_scope=1
  yalnızca alt proseslere izin verir; ana modül ELF olduğundan UE dump hattı
  (PE bekler) Linux exe'sinde durur — ELF dump hattı öneri havuzunda (B-2).

---

## 3. Android (projenin birincil hedef platformlarından)

Android = Linux çekirdeği ama **SELinux** ve zygote modeli eklenir:

| Yol | Açıklama | Değerlendirme |
|---|---|---|
| **GDB RSP / gdbstub** (`--rsp`, 0.6.1'de EKLENDİ) | `emulator -qemu -gdb tcp::5554` veya qemu `-gdb tcp::1234`; `adb forward tcp:5555 tcp:5555` ile cihaz/emülatör köprüsü | **MEVCUT — önerilen birincil yol.** SELinux engellemez (gdbstub host tarafında), kök gerekmez |
| **`/proc/<pid>/mem`** (app kendi / debuggable) | `run-as <pkg>` ile app user'ına düşerek kendi prosesini okuma | debuggable APK'da çalışır; release+SELinux `denied` — kısıtlı kullanım |
| **ptrace attach (frida-server benzeri)** | cihazda root'lu frida-server/gdbserver çalıştırıp RSP/ptrace | root'lu emülatörde geçerli; gerçek cihazda Magisk gerekir — araç kapsamı dışı, RSP'nin ötesine geçmiyoruz |
| **libmemunreachable / AMS dump** | sistem bileşeni heap raporu | salt-okunur rapor; dump aracına dönüşmez — reddedildi |
| **QEMU user-mode** (`qemu-x86_64 -gdb tcp::1234`) | ELF'i emülatörde koşturup RSP ile okuma | çalışır (0.6.1 RSP hattı birebir) — dokümante edildi |

**Karar:** Android için mevcut RSP katmanı + yeni Linux reader (emülatörü
barındıran host'ta `/proc/<pid>/mem`) kombinasyonu yeterli. Ek kod: RSP hedef
dokümantasyonu güncellendi (README "--rsp" örneği zaten var).

---

## 4. macOS / iOS

| API | Platform | Yetki | Değerlendirme |
|---|---|---|---|
| **`task_for_pid` + `mach_vm_read`/`mach_vm_read_overwrite`** | macOS | root **ve** `com.apple.security.cs.debugger` entitlement (SIP on) | **EKLENDİ (0.7.6, B-1)**: `MachReader` (`#elif __APPLE__` dalı) — task_for_pid + mach_vm_read_overwrite okuma, sayfa tabanlı mach_vm_protect(VM_PROT_COPY)+mach_vm_write yama, PROC_PIDREGIONPATHINFO modül yürüyüşü; yetkisiz çalıştırmada açıklayan LastError (KERN_FAILURE). **Kullanıcı macOS makinesinde doğrulama beklenir** — sandbox Linux'tur, bu dalı derlemez |
| **`vm_read_overwrite` (self)** | macOS/iOS | kendi prosesi | offline self-scan — düşük değer |
| **IOKit / kext** | macOS | root + imzalı kext | sürücü yolu Windows KERNEL.md'nin macOS karşılığı; imzalama yükü yüksek — öneri havuzu |
| **iOS (JB)** | iOS | jb gerekli: `task_for_pid` + mach ports | kapsam dışı (legal + dağıtım); yalnızca RSP/gdbserver üzerinden dokümante |

**Karar (güncel — 0.7.6):** macOS okuma katmanı **kodlandı** (`MachReader`,
ProcessReader.cpp `#elif __APPLE__` dalı; bkz. CAPABILITIES 1.40). Yaygın
kullanım hâlâ imzalama/entitlement gerektirir: ad-hoc imza +
`com.apple.security.cs.debugger` entitlement'ı ile `sudo` altında
çeşitlendirilebilir; kullanıcının macOS makinesinde doğrulanacak.
`MachO.h` offline analiz zaten var ve hiçbirini etkilemez.

---

## 5. Projeye ekleme kararı ve gerçekleme (0.6.6)

### 5.1 Eklendi: `ProcLinuxReader` (Linux, `/proc/<pid>/mem`)

- Dosya: `src/core/ProcessReader.cpp` `#elif defined(__linux__)` dalı
  (Windows dalı tek satır oynamadı; macOS/ diğer `#else` stub'u korundu).
- Gerçeklenen arayüz: `Read` (pread döngüsü, kısmi okuma tamamlama),
  `Write` (O_RDWR fd; açılamazsa okuma-kipi devam + hatada false),
  `Modules` (maps → exec aralıkları path bazında birleşik ModuleInfo),
  `MainModuleBase` (readlink `/proc/<pid>/exe` eşleşen ilk x aralığı),
  `TargetName` (exe/cmdline basename), `IsOK`/`LastError`.
- `CreateProcessReader` Linux dalı: pid veya cmdline substring taraması
  (`/proc/[0-9]*`); kernel thread'ler dışlanır.
- `ListLiveProcesses` Linux dalı: comm/cmdline adı, attachable (mem fd açılır),
  modül sayısı, ipuçları (GameAssembly → Unity IL2CPP, -Shipping → UE);
  `--deep`: exe dosyasının ilk 8 MiB'sında `UniFormat::UeVersionStrings`.
- Test: `tests/proclinux_harness.cpp` (fork + pipe deseni) **21/21 PASS**.

### 5.2 Eklendi (bağlantılı): GDB RSP okuma katmanının platform dökümü

RSP istemcisi (`RspReader`, 0.6.1) zaten POSIX/Winsock2 çift yollu — Linux
sandbox'ta `--rsp` ile QEMU/emülatör hattı birebir çalışır (rsp fixture 32/32).

### 5.3 Sonraki dönem önerileri (öncelik sıralı)

1. ~~**B-1 `process_vm_readv` batch okuma**~~ — **TAMAMLANDI 0.6.8**
   (bkz. CAPABILITIES 1.32-A1: `IMemoryReader::ReadScatter` + ProcLinux
   1024-iovec batch + 64x1MB snapshot batch'i + delikte sayfa-granular
   toparlama).
2. ~~**B-2 ELF dump hattı**~~ — **TAMAMLANDI 0.6.8** (bkz. CAPABILITIES
   1.32-A2: `IsElfImage` + `RunElfDumpMode` — `<name>_mapped.so` snapshot +
   `elf_report.txt` + `result.json`; `UniFormat::ParseElfMapped`/
   `ParseElfDynSymMapped` (phdr + PT_DYNAMIC + DT_HASH/GNU_HASH); bias
   otomasyonu EXEC/PIE-glibc/.so-bionic).
3. ~~**B-3 macOS `mach_vm_read` reader'ı**~~ — **TAMAMLANDI 0.7.6**
   (bkz. CAPABILITIES 1.40: `MachReader` — task_for_pid +
   mach_vm_read_overwrite + PROC_PIDREGIONPATHINFO; entitlement gerçekliği
   LastError'a gömülü; kullanıcı macOS makinesinde doğrulama beklenir).
4. ~~**B-4 pidfd tabanlı reader sağlamlığı**~~ — **TAMAMLANDI 0.7.6**
   (bkz. CAPABILITIES 1.40: pidfd_open pin + çöz→pin→re-verify fabrika +
   poll(POLLHUP) IsOK; proclinux harness 57/57).

### 5.4 Eklendi (0.7.7): kprobe/eBPF salt-okunur telemetri modülü

L3 katmanının (privilege'lı izleme) ilk parçası `telemetry` modülü olarak
gerçekleşti (0.6.6 kararının "eBPF (c) sonraki dönemler" maddesi):

- `IMemoryReader`'a girmez — bağımsız modül + `--kprobe` CLI modu; yalnız
  **sayaç** telemetri (argüman/bellek okuma yok, verifier-safe, salt-okunur).
- İki sıfır-bağımlılık backend: tracefs `kprobe_events` + `trace_pipe` okuyucu
  thread; raw `bpf()` syscall (SYS=321 x86-64) ile elle-assemble
  `BPF_PROG_TYPE_KPROBE` sayaç programı + `perf_event_open(TRACEPOINT)` +
  `PERF_EVENT_IOC_SET_BPF` attach'i (libbpf'siz resmi yol).
- Auto bozulma zinciri: eBPF → tracefs → birleşik açıklamalı hata; Windows/
  macOS derlemelerinde aynı API `"telemetry requires Linux"` döner.
- Detay: `docs/TELEMETRY.md` (araştırma + tasarım + yetki matrisi),
  `CAPABILITIES.md` 1.42, öneri havuzu B-3.

---

## 6. Kaynaklar

- man 2: `process_vm_readv(2)`, `pidfd_open(2)`, `ptrace(2)`
- man 5: `proc(5)` (`/proc/<pid>/mem`, `maps`, `cmdline`, `comm`)
- Linux kernel: `Documentation/security/Yama.rst` (ptrace_scope)
- AOSP: `debuggerd`/`libmemunreachable` kaynak ağacı; SELinux `neverallow ptrace`
- Apple: `Mach VM API` (mach_vm_read), Technical Q&A QA1561 (task_for_pid)
- GDB: Remote Serial Protocol (gdb.docx remote.texi) — 0.6.1'de gerçeklendi
