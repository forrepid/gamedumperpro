// ============================================================================
// DumperPro - GDB Remote Serial Protocol (RSP) reader backend (ELF canli)
//
// docs/RESEARCH.md bolum 2'nin onerilen yolu (yol (a)): Android emulatore /
// QEMU'ya gdbstub uzerinden baglanip guest bellek okuyan/yazan IMemoryReader.
//
// Baglanti hedefleri (ayni protokol, farkli saglayicilar):
//   - Android Emulator : emulator -qemu -gdb tcp::5554  (gdb portu 5555)
//   - QEMU             : qemu-system-aarch64 ... -gdb tcp::1234
//   - gdbserver        : gdbserver :1234 ./libtest.so  (host dogrulamasi)
//
//   DumperPro --rsp 127.0.0.1:1234 ...
//
// Kok/adb izni GEREKMEZ (ptrace yerine gdbstub); okuma/yazma hedef
// durdurulmusken en guvenilirdir. Calisirken okuma denemeleri stub'a gore
// E hatasi veya timeout donebilir - sessiz yanlis veri DONMEZ.
//
// Protokol katmani (GDB RSP, GDB manual "Remote Protocol" bolumu):
//   paket        : $<payload>#<2-hex-checksum>  (checksum = payload byte toplami & 0xFF)
//   ack          : varsayilan +/-, QStartNoAckMode pazarligi sonrasi kapali
//   RLE          : *<c> = onceki karakteri (c - 29) kez daha tekrarla (gdbserver
//                  sikistirmasi; total = +1, yalniz c <= 126 ve repeat >= 3)
//   escape       : }<c> = c ^ 0x20 (GDB "Binary Data" - $ # * } karakterleri;
//                  or. # -> } 0x03, } -> } ])
//   bellek okuma : m<addr-hex>,<len-hex>  -> hex baytlar | E<NN> | bos (desteklenmez)
//   bellek yazma : M<addr-hex>,<len-hex>:<hex-data> -> OK | E<NN>
//   moduller     : qXfer:libraries-svr4:read (XML) -> <library name=...><segment address=.../>
//   ana modul    : qOffsets (Text=...) -> ana yuklenebilirin yuk bias'i
//   yetisler     : qSupported (PacketSize, qXfer:..., QStartNoAckMode)
//
// Buyuk okumalar PacketSize'a gore parcalanir (paket basina cap = min(PacketSize/2,
// 2048) bayt). Boyut bilgisi qXfer'da gelmediginden modul ELF program header'lari
// guest bellekten okunup p_memsz ile hesaplanir (ELF32+ELF64, little-endian) -
// ModuleImage::LoadFromReader hattinin dogal calismasi icin.
//
// Tasinabilirlik: POSIX soketler + Winsock2 (#ifdef _WIN32); HttpServer.cpp
// ile ayni abonelik. Linux host'ta gdbserver ile e2e dogrulanir (tests/
// rsp_fixture.py + tests/rsp_harness.cpp: sentez RSP sunucusu).
// ============================================================================

#pragma once
#include "../framework.h"
#include "core/MemoryReader.h"

namespace dumper {

// "host:port" hedefi icin RSP baglantisi acar (or. "127.0.0.1:5555").
// nullptr donusi (asla throw etmez): host/port cozumleme hatasi, TCP baglanti
// hatasi veya ilk el sikisma (qSupported) basarisizligi. Sebep Log ile
// raporlanir. IsOK()=true olan okuyucu IMemoryReader hattina hazirdir.
std::unique_ptr<IMemoryReader> TryCreateRspReader(const std::string& hostPort);

} // namespace dumper
