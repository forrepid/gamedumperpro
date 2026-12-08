# TELEMETRY.md — Kprobe/eBPF salt-okunur telemetri (B-3, 0.7.7)

> Suggestion-pool item **B-3**: "eBPF/kprobes salt-okunur telemetri (kernel 5.x+
> araç gerektirir)" — `CAPABILITIES.md` §2.4-B; `CROSSPLATFORM.md` §2.1 satırı
> "kprobes / eBPF (bpf(kprobe_read)) ... anti-cheat bypass değil, salt-okunur
> telemetri". Modül: `telemetry` 0.1.0 (`src/telemetry/Telemetry.h/.cpp`),
> CLI: `--kprobe`. Sıfır dış bağımlılık: **C++20 std + POSIX yalnız**;
> `linux/bpf.h`, `linux/perf_event.h`, `libbpf` **asla** include/link edilmez —
> gereken minimal UAPI alt kümesi `Telemetry.h` içinde
> `static_assert` boyut/opkod kontrolleriyle tanımlıdır.
>
> Kod terimleri İngilizce, açıklamalar Türkçedir.

---

## 1. Amaç

Bir oyun/analiz hedefinin **kernel tarafındaki çağrı sıklığını** (örn. syscall
girişleri, driver callback'leri) araç çalışırken **saymak**: hangi sembol ne
kadar sık çağrılıyor, pencere başına kaç olay, kaç olay düşürülmüş (drop
tahmini). Kullanım alanı: davranış profilleme (anti-cheat/packer ipucu
toplama, driver aktivite gözlemi) — **argüman okuma yok, bellek okuma yok,
yazma yok**.

Kapsam kararı: bu, bir "dumper okuma katmanı" değil, **telemetri** modülüdür;
`IMemoryReader` arayüzüne girmez (CROSSPLATFORM L3 katmanı — privilege'lı
izleme). O yüzden bağımsız modül + bağımsız CLI modu olarak gerçeklendi.

## 2. Araştırma: iki sıfır-bağımlılık yol

### 2.1 tracefs kprobe_events + trace_pipe (ftrace)

- Kernel 4.x+ 'ta her zaman var; **tracefs yazılabilir** olmalı (root, ya da
  `/sys/kernel/tracing` mount'u writable).
- Olay yaratma: `echo 'p:dp_telm_1 <symbol>' > /sys/kernel/tracing/kprobe_events`
  (`symbol` `+0xNN` ofseti taşıyabilir; satır birebir geçilir). Event adı
  deseni `dp_telm_<n>` — çakışma ihtimali düşük, `-:dp_telm_1` satırıyla
  kalıcı temizleme (cleanup) yapılır.
- Aktifleme: `events/kprobes/<name>/enable` = 1.
- Okuma: `trace_pipe` (`O_NONBLOCK` + `poll` 100 ms dilimler, reader thread);
  satırlar `ParseTraceLines` ile toplanır (event adı + `common_pid=`/klasik
  `comm-pid [cpu]` başlığından pid).
- Artı: tamamen dosya-tabanlı, syscall derinliği yok. Eksi: root gerekir,
  trace_pipe trafik verimi sınırlıdır (yüksek frekansta satır düşer).

### 2.2 raw eBPF: bpf() syscall + elle-assemble sayaç programı

- `bpf()` syscall (x86-64 `SYS_bpf=321`; kernel 4.x+). Kernel 5.8+ 'ta
  `CAP_BPF`/`CAP_SYS_ADMIN`; `kernel.unprivileged_bpf_disabled=1` ise
  unprivileged çağrılar `EPERM`.
- **Harita**: `BPF_MAP_CREATE` → `BPF_MAP_TYPE_ARRAY` (key 4 B, value 8 B,
  entries 1) — tek u64 sayaç.
- **Program**: elle-assemble edilmiş `BPF_PROG_TYPE_KPROBE` **sayaç**
  programı (~22 insn slot'u; `ld_imm64` 16-B kayıt):

  ```
   0  st  *(u32*)(r10-4) = 0            ; key = 0 (stack)
   1  ld_imm64 r6 = map_fd              ; src=BPF_PSEUDO_MAP_FD (2 slot)
   3  mov64 r1, r6                      ; lookup: arg1 = map fd
   4  mov64 r2, r10 / 5  add64 imm r2, -4
   6  call map_lookup_elem              ; r0 = value ptr | NULL
   7  jeq imm r0, 0 -> +3               ; miss -> 11
   8  mov64 imm r2, 1
   9  xadd *(u32*)(r0+0) += r2          ; hit: atomik sayaç++
  10  ja -> +9                          ; -> 20
  11  st *(u32*)(r10-8)=0 / 12 st *(u32*)(r10-12)=1   ; value(u64 LE) = 1
  13  mov64 r1, r6 / 14 mov64 r2, r10 / 15 add64 imm r2, -4
  16  mov64 r3, r10 / 17 add64 imm r3, -12 / 18 mov64 imm r4, 0
  19  call map_update_elem              ; miss: sayacı 1 ile kur
  20  mov64 imm r0, 0 / 21 exit
  ```

  Opkod aritmetiği `static_assert` ile derleme-zamanında kanıtlanır:
  `mov64 imm 0xB7`, `mov64 reg 0xBF`, `add64 imm 0x07`, `add64 reg 0x0F`,
  `jeq imm 0x15`, `ja 0x05`, `exit 0x95`, `call 0x85`, `stx mem64 0x7B`,
  `st imm32 0x62`, `xadd w 0xC3` (`BPF_STX|BPF_W|BPF_XADD`), `ldx mem64
  0x79`, `ld_imm64 0x18` (16-B kayıt). Atlama ofsetleri bir sonraki
  talimata göredir (`pc+1+off`): `jeq +3` → 11, `ja +9` → 20.
  `BPF_EXIT` UAPI değeri **0x90**'tır (`BPF_JMP|0x90|BPF_K = 0x95`).
- **Yükleme**: `BPF_PROG_LOAD` (prog_type=KPROBE, insn_cnt, license
  **"GPL"** — program yalnızca map helper'ları kullanır, GPL-uyumlu;
  `kern_version` `uname().release`'ten `LINUX_VERSION_CODE` türetilir —
  bcc/libbpf konvansiyonu). Hata durumunda `log_level=1` + 8 KB `log_buf`
  ile ikinci deneme → verifier satırı hata metnine eklenir (debuggability).
- **Attach (libbpf'siz resmi yol)**: kprobe event yine tracefs'ten
  yaratılır (event id için); `events/kprobes/<name>/id` okunur →
  `perf_event_open(PERF_TYPE_TRACEPOINT=2, config=id, disabled=1,
  size=64)` **CPU başına bir event** (`pid=-1, cpu=N`, CPU listesi
  `/sys/devices/system/cpu/online`) → `ioctl(PERF_EVENT_IOC_SET_BPF,
  prog_fd)` → `ioctl(PERF_EVENT_IOC_ENABLE)` → pencere uykusu →
  `DISABLE` → her fd için `read()` (u64 toplam) → `BPF_MAP_LOOKUP_ELEM`
  ile BPF sayacı → `droppedEstimate = total - counted`.
- **perf ioctl değerleri (x86-64 asm-generic `_IOC` kodlaması)**:
  `ENABLE=0x2400`, `DISABLE=0x2401`, `REFRESH=0x2402`, `RESET=0x2403`,
  `PERIOD=0x40042404` (`_IOW('$',4,__u64)`), `SET_OUTPUT=0x2405`,
  `SET_FILTER=0x40082406`, **`SET_BPF=0x40042408`** (`_IOW('$',8,__u32)`
  — yön+boyut bitleri **dahil**; ham `_IO('$',8)=0x2408` çekirdek
  switch'inde eşleşmez), `PAUSE_OUTPUT=0x40042409`.
  `perf_event_attr` alt kümesi ilk 64 bayt (`PERF_ATTR_SIZE_VER0`):
  `type@0, size@4, config@8, sample_period@16, bitfield(disabled=bit0)@40,
  wakeup_events@48`.

### 2.3 attr/buffer uyumu

`bpf()` attr olarak tamamen sıfırlanmış 128 baytlık buffer'ın başına 48
baytlık typed alt kümesi kopyalanır ve boyut 128 geçilir — çekirdeğin
`bpf_check_uarg_tail_zero` kurallarına (taşan baytlar sıfır olmalı)
birebir uyar ve kernel'in beklediği ek alanlar (örn. `btf_fd`) sıfır
okunur. `perf_event_open` için `attr.size=64` yeterlidir (VER0 minimumu).

## 3. Güvenlik / kapsam

- Program **yalnızca SAYAÇ** tutar: ctx dereference yok, argüman/bellek
  okuma yok → **verifier-safe** (her koşulda kabul edilecek minimal
  program); salt-okunur; hedef proses üzerinde **hiçbir yazma yapılmaz**.
- **Anti-cheat bypass değildir**: kprobe telemetri yalnızca "hangi sembol
  kaç kez çağrıldı" bilgisi verir; CAP_BPF/tracefs için root gerekmesi
  bilinçli bir sınırdır. Yasal not `CAPABILITIES.md` §3 ile aynıdır
  (yalnızca sahip olunan/yetkili yazılım, offline/tek-oyunculu kapsamı).
- Event adı deseni `dp_telm_<n>`; çakışan/kalıcı event için yaratma
  öncesi `-:<name>` best-effort temizliği, bitişte zorunlu temizleme
  (silinemezse uyarı + manuel komut önerilir).

## 4. Yetki matrisi + bozulma zinciri

| Ortam | eBPF yolu | tracefs yolu |
|---|---|---|
| root (kernel 5.x+) | çalışır | çalışır |
| CAP_BPF (5.8+) + tracefs writable | çalışır | çalışır |
| unprivileged, `unprivileged_bpf_disabled=0` | map create OK ama KPROBE prog load **EPERM** | hayır |
| `perf_event_paranoid >= 2` | per-CPU event **EACCES** | - |
| konteyner sandbox (tipik) | bpf() kapalı/EPERM | tracefs yok/RO |

**Auto bozulma zinciri** (`--kprobe-mode auto`, varsayılan):
`bpf() capability probe` (mini map create) → **eBPF** dene → başarısızsa
**tracefs** → ikisi de yoksa **birleşik açıklamalı hata** (CAP_BPF, tracefs
root, container sandbox olasılığı yazılı). `bpf`/`tracefs` modları ile zincir
atlanır. `/proc/kallsyms` doğrulaması **best-effort**'tur: okunamıyorsa veya
sembol görünmüyorsa (kptr_restrict) uyarı verilir, yine denemede kalınır.

## 5. CLI + JSON şeması + sınırlar

```
DumperPro.exe --kprobe __x64_sys_openat --kprobe-ms 3000
DumperPro.exe --kprobe do_sys_open+0x10 --kprobe __x64_sys_read --kprobe-json tel.json
  --kprobe <spec>       tekrarlanabilir; spec = sembol veya sembol+0xNN
  --kprobe-mode <m>     auto (varsayılan) | bpf | tracefs
  --kprobe-ms <n>       pencere, 1..60000 (varsayılan 2000)
  --kprobe-json <file>  --kprobe ile: makine-okur JSON raporu da yazar
```

JSON alanları (stab): `title, ok, error, backend, duration_ms,
bpf_available, tracefs_writable, probes[{name, symbol, hits, per_sec,
attached}], total_events, dropped_estimate, warnings[]`.
`backend`: `"eBPF(kprobe)"` | `"tracefs-kprobe"` | `"unsupported"`.

Sınırlar (dürüst not):
- x86-64 ilk hedef (`SYS_bpf=321` fallback'i yalnız `__x86_64__` için;
  diğer mimarilerde glibc `SYS_bpf` sağlar).
- Konteynerlerde `bpf()` ve tracefs genellikle kapalıdır.
- **Canlı doğrulama bu sandbox'ta yapılamadı** (uid != root, tracefs yok):
  B-1 macOS örneğindeki gibi ayrıcalıklı yolu **kullanıcı makinesinde**
  doğrulama beklenir. Sandbox'ta doğrulanan: temiz-çalışma sözleşmesi
  (yetkisizde ~1 sn içinde aciklayici hata, asla askida kalmaz), harness
  59/59, tam derleme temiz.
- `droppedEstimate` yalnız eBPF yolunda anlamlıdır (perf toplamı - BPF
  sayacı); tracefs yolunda yüksek frekansta trace_pipe satır kaybı rapor
  dışıdır (sayaç daha zaten "okunabilen" satırların toplamıdır).

## 6. Kaynaklar

- man 2: `bpf(2)` (cmd/attr tabloları, `unprivileged_bpf_disabled`),
  `perf_event_open(2)` (PERF_TYPE_TRACEPOINT, paranoid, ioctl listesi)
- Linux kernel docs: `Documentation/trace/kprobetrace.rst` (kprobe_events
  sözdizimi `p:name symbol+off`), `Documentation/trace/kprobes.rst`
- `Documentation/bpf/libbpf` + `tools/lib/bpf` (attach modeli: tracepoint
  id + perf_event + BPF_PROG_RUN); `uapi/linux/bpf.h`, `uapi/linux/
  perf_event.h`, `uapi/linux/filter.h` (opkod/attr değerlerinin kaynağı)
- Kernel kaynak: `kernel/trace/trace_kprobe.c` (event id + trace_pipe),
  `kernel/events/core.c` (`PERF_EVENT_IOC_SET_BPF` akışı)
