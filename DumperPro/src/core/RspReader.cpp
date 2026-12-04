// ============================================================================
// DumperPro - RspReader.cpp
//
// GDB Remote Serial Protocol istemcisi (docs/RESEARCH.md bolum 2, yol (a)):
// ELF canli destek - Android emulatore / QEMU gdbstub'ina TCP uzerinden
// baglanip guest bellek okur/yazar. Kok izni gerektirmez; gdbstub erisimi
// emulatore ozeldir (qemu -gdb / emulator -qemu -gdb tcp::5554).
//
// Soket katmani HttpServer.cpp ile ayni abonelikte (Winsock2 | POSIX) ve
// diger reader backend'leri gibi yalnizca bu TU soket hatalarini yonetir.
//
// Dogrulama: tests/rsp_fixture.py (sentez RSP sunucusu, stdlib-only) +
// tests/rsp_harness.cpp (IMemoryReader sozlesmesi + RLE/escape + ELF boyut
// sondasi + write/readback + hata yollari).
// ============================================================================

#include "core/RspReader.h"
#include "utils/Logger.h"
#include "utils/StrUtil.h"

#include <cctype>

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketT = SOCKET;
static bool CloseSocket(SocketT s) { closesocket(s); return true; }
static int  SocketErr()            { return WSAGetLastError(); }
#else
#include <sys/socket.h>
#include <sys/types.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
using SocketT = int;
static bool CloseSocket(SocketT s) { ::close(s); return true; }
static int  SocketErr()            { return errno; }
#endif

namespace dumper {

namespace {

constexpr int      kRspTimeoutMs  = 5000; // recv/send soket zamani asimi
constexpr size_t   kMaxChunkBytes = 2048; // m/M paketi basina bayt tavanı
constexpr size_t   kMaxRespSize   = 1 << 20; // qXfer XML birikim tavanı (1 MB)
constexpr size_t   kMaxPhdrs      = 128;     // ELF program header sondasi cap'i
constexpr u64      kMaxModuleSize = 512ull << 20; // ELF boyut sondasi tavanı (512 MB)

std::string HexByte(u8 b) {
    static const char* kDigits = "0123456789abcdef";
    char buf[2] = { kDigits[b >> 4], kDigits[b & 0xF] };
    return std::string(buf, 2);
}

u8 HexVal(char c) {
    if (c >= '0' && c <= '9') return (u8)(c - '0');
    if (c >= 'a' && c <= 'f') return (u8)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (u8)(c - 'A' + 10);
    return 0xFF; // gecersiz
}

bool ParseU64Hex(const char* s, u64& out) {
    if (!s || !*s) return false;
    u64 v = 0;
    for (; *s; ++s) {
        const u8 d = HexVal(*s);
        if (d == 0xFF) return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

// little-endian alan okuma (guest endian varsayimi: LE - Android ARM64/x86)
u64 LeAt(const u8* p, size_t n) {
    u64 v = 0;
    for (size_t i = 0; i < n; ++i) v |= (u64)p[i] << (8 * i);
    return v;
}

// ---------------------------------------------------------------------------
// ELF goruntuleme boyutu sondasi: base'deki ELF header + program header'lari
// guest bellekten okunur; PT_LOAD girdilerinden p_memsz sonu hesaplanir.
// firstLoadPvaddr yuk bias duzeltmesi icin cikarilir (PIE/pv0=0'da etkisiz).
// Donus 0 = sondama basarisiz (ELF degil / okuma yok / cap tasmasi).
// ---------------------------------------------------------------------------
u64 ElfImageSizeViaReader(IMemoryReader& r, u64 base) {
    u8 hdr[64];
    if (!r.Read(base, hdr, sizeof(hdr))) return 0;
    if (hdr[0] != 0x7F || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') return 0;
    const bool is64 = (hdr[4] == 2);
    const bool isLE = (hdr[5] == 1);
    if (!isLE) return 0; // Android guest'ler LE; BE sessizce "bilinmiyor"

    u64 phoff = 0;
    u32 phentsize = 0, phnum = 0;
    if (is64) {
        phoff     = LeAt(hdr + 0x20, 8);
        phentsize = (u32)LeAt(hdr + 0x36, 2);
        phnum     = (u32)LeAt(hdr + 0x38, 2);
    } else {
        phoff     = LeAt(hdr + 0x1C, 4);
        phentsize = (u32)LeAt(hdr + 0x2A, 2);
        phnum     = (u32)LeAt(hdr + 0x2C, 2);
    }
    if (phnum == 0 || phnum > kMaxPhdrs || phentsize < (is64 ? 56u : 32u) || phentsize > 512)
        return 0;
    if (phoff > (1ull << 32)) return 0; // header tabanligi akla yakin degil

    std::vector<u8> ph((size_t)phentsize);
    u64 firstLoadPv = 0, endMax = 0;
    bool haveFirst = false;
    for (u32 i = 0; i < phnum; ++i) {
        if (!r.Read(base + phoff + i * phentsize, ph.data(), ph.size())) return 0;
        const u64 pType = is64 ? LeAt(ph.data() + 0x00, 4) : LeAt(ph.data() + 0x00, 4);
        if (pType != 1) continue; // PT_LOAD
        const u64 pVaddr = is64 ? LeAt(ph.data() + 0x10, 8) : LeAt(ph.data() + 0x08, 4);
        const u64 pMemsz = is64 ? LeAt(ph.data() + 0x28, 8) : LeAt(ph.data() + 0x14, 4);
        if (!haveFirst) { firstLoadPv = pVaddr; haveFirst = true; }
        const u64 end = pVaddr + pMemsz; // yuk bias'a gore ofset ucu
        if (end > endMax) endMax = end;
    }
    if (!haveFirst || endMax <= firstLoadPv) return 0;
    const u64 size = endMax - firstLoadPv;
    if (size > kMaxModuleSize) return 0;
    return size;
}

// ---------------------------------------------------------------------------
// RSP XML (qXfer:libraries-svr4) icinden <library name="X"><segment address="0xY"/>
// ciftlerini cikarir. Escape/RLE cozumu paket katmaninda yapilmis olur; burada
// ham XML parse edilir. X'in taban adi kullanilir (modul eslestirme aliskanligi).
// ---------------------------------------------------------------------------
struct LibEntry { std::string name; u64 addr = 0; };

std::vector<LibEntry> ParseLibraryListXml(const std::string& xml) {
    std::vector<LibEntry> out;
    size_t pos = 0;
    while ((pos = xml.find("<library", pos)) != std::string::npos) {
        const size_t tagEnd = xml.find('>', pos);
        if (tagEnd == std::string::npos) break;
        // name="..." (tag icinde)
        std::string name;
        {
            const size_t nKey = xml.find("name=\"", pos);
            if (nKey != std::string::npos && nKey < tagEnd) {
                const size_t vStart = nKey + 6;
                const size_t vEnd = xml.find('"', vStart);
                if (vEnd != std::string::npos && vEnd < tagEnd)
                    name = xml.substr(vStart, vEnd - vStart);
            }
        }
        u64 addr = 0;
        bool haveAddr = false;
        {
            // segment </library> icinde olmali (kacirim dikeyi: bir sonraki library'e tasmayi engelle)
            const size_t seg = xml.find("address=\"", tagEnd);
            const size_t nextLib = xml.find("<library", tagEnd);
            const size_t segEnd = xml.find("</library>", tagEnd);
            const size_t libLimit = nextLib == std::string::npos ? xml.size() : nextLib;
            const size_t limit = std::min(libLimit,
                                          segEnd == std::string::npos ? xml.size() : segEnd);
            if (seg != std::string::npos && seg < limit) {
                const size_t vStart = seg + 9;
                const size_t vEnd = xml.find('"', vStart);
                if (vEnd != std::string::npos && vEnd <= limit) {
                    std::string hex = xml.substr(vStart, vEnd - vStart);
                    // "0x" / "x" oneklerini soy
                    if (hex.size() > 1 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
                        hex = hex.substr(2);
                    else if (!hex.empty() && (hex[0] == 'x' || hex[0] == 'X'))
                        hex = hex.substr(1);
                    if (ParseU64Hex(hex.c_str(), addr)) haveAddr = true;
                }
            }
        }
        if (haveAddr) {
            std::string base = name;
            const size_t slash = base.find_last_of("/\\");
            if (slash != std::string::npos) base = base.substr(slash + 1);
            out.push_back({ base, addr });
        }
        pos = tagEnd;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Soket yardimcilari (HttpServer.cpp aboneligi)
// ---------------------------------------------------------------------------
bool SetTimeouts(SocketT s, std::string& err) {
#if defined(_WIN32)
    DWORD to = kRspTimeoutMs;
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to)) != 0 ||
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&to, sizeof(to)) != 0) {
        err = "setsockopt(SO_*TIMEO) basarisiz: " + std::to_string(SocketErr());
        return false;
    }
#else
    struct timeval tv{};
    tv.tv_sec  = kRspTimeoutMs / 1000;
    tv.tv_usec = (kRspTimeoutMs % 1000) * 1000;
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        err = "setsockopt(SO_*TIMEO) basarisiz: " + std::to_string(SocketErr());
        return false;
    }
#endif
    return true;
}

bool TcpConnect(const std::string& host, const std::string& port, SocketT& out, std::string& err) {
#if defined(_WIN32)
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        err = "WSAStartup basarisiz";
        return false;
    }
#endif
    struct addrinfo hints{};
    hints.ai_family   = AF_UNSPEC;      // IPv4/IPv6
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    struct addrinfo* res = nullptr;
    const int rc = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        err = "getaddrinfo(" + host + ":" + port + ") basarisiz";
        return false;
    }
    bool ok = false;
    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
        SocketT s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == (SocketT)-1) continue;
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) {
            if (SetTimeouts(s, err)) { out = s; ok = true; }
            else CloseSocket(s);
            break;
        }
        CloseSocket(s);
    }
    freeaddrinfo(res);
    if (!ok && err.empty()) err = "TCP baglantisi kurulamadi: " + host + ":" + port +
                                  " (hata " + std::to_string(SocketErr()) + ")";
    return ok;
}

bool SendAll(SocketT s, const char* data, size_t len) {
    size_t done = 0;
    while (done < len) {
        const int n = (int)send(s, data + done, (int)(len - done), 0);
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

} // namespace

// ===========================================================================
// RspReader
// ===========================================================================
class RspReader final : public IMemoryReader {
public:
    RspReader(const std::string& host, const std::string& port, SocketT s)
        : host_(host), port_(port), sock_(s) {}

    ~RspReader() override {
        if (sock_ != (SocketT)-1) {
            if (ok_) { // nazik ayrisma: hedefe calismaya devam et de
                std::string resp;
                (void)Exchange("D", resp);
            }
            CloseSocket(sock_);
            sock_ = (SocketT)-1;
        }
    }

    // ---- IMemoryReader ----
    bool Read(u64 va, void* out, size_t size) override {
        if (!ok_) { lastError_ = "RSP oturumu kapali"; return false; }
        if (!out && size) { lastError_ = "Read: gecersiz tampon"; return false; }
        auto* dst = (u8*)out;
        size_t done = 0;
        while (done < size) {
            const size_t take = std::min<size_t>(size - done, chunkBytes_);
            std::string resp;
            if (!Exchange("m" + ToHex(va + done) + "," + ToHex(take), resp)) return false;
            if (resp.empty()) {
                lastError_ = "RSP: m paketi desteklenmiyor (bos yanit)";
                return false;
            }
            if (resp[0] == 'E') {
                lastError_ = "RSP E-hatasi (" + resp + ") okuma @0x" + ToHex(va + done) +
                             " len " + std::to_string(take) +
                             " (adres eslezik/hata sayfasi olabilir)";
                return false;
            }
            // hex -> bayt
            if (resp.size() != take * 2) {
                // bazi stub'lar daha kisa donebilir (kesik okuma) - katı sozlesme:
                // istenen kadar gelmezse hatadir, kismi veri DONMEZ.
                lastError_ = "RSP: beklenen " + std::to_string(take * 2) + " hex karakteri, gelen " +
                             std::to_string(resp.size()) + " (@0x" + ToHex(va + done) + ")";
                return false;
            }
            for (size_t i = 0; i < take; ++i) {
                const u8 hi = HexVal(resp[i * 2]), lo = HexVal(resp[i * 2 + 1]);
                if (hi == 0xFF || lo == 0xFF) {
                    lastError_ = "RSP: gecersiz hex yanit (@0x" + ToHex(va + done) + ")";
                    return false;
                }
                dst[done + i] = (u8)((hi << 4) | lo);
            }
            done += take;
        }
        return true;
    }

    bool Write(u64 va, const void* data, size_t size) override {
        if (!ok_) { lastError_ = "RSP oturumu kapali"; return false; }
        if (!data && size) { lastError_ = "Write: gecersiz tampon"; return false; }
        const u8* src = (const u8*)data;
        size_t done = 0;
        while (done < size) {
            const size_t take = std::min<size_t>(size - done, writeChunkBytes_);
            std::string hex;
            hex.reserve(take * 2);
            for (size_t i = 0; i < take; ++i) hex += HexByte(src[done + i]);
            std::string resp;
            if (!Exchange("M" + ToHex(va + done) + "," + ToHex(take) + ":" + hex, resp)) return false;
            if (resp != "OK") {
                lastError_ = "RSP yazma hatasi (" + (resp.empty() ? "bos yanit" : resp) +
                             ") @0x" + ToHex(va + done) +
                             " (gdbstub salt-okunur olabilir - qemu -gdb yazma destegi surume gore degisir)";
                return false;
            }
            done += take;
        }
        return true; // 0 bayt yazma: dongu calismaz, bos islem basarili
    }

    std::vector<ModuleInfo> Modules() override { return modules_; }

    u64 MainModuleBase() override { return mainBase_; }

    std::string TargetName() override { return "rsp://" + host_ + ":" + port_; }

    bool IsLiveProcess() const override { return true; }

    bool IsOK() const override { return ok_; }

    std::string LastError() const override { return lastError_; }

private:
    static std::string ToHex(u64 v) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%llx", (unsigned long long)v);
        return buf;
    }

    // ---- paket katmani ----------------------------------------------------
    static u8 Checksum(const std::string& payload) {
        u8 c = 0;
        for (const char ch : payload) c = (u8)(c + (u8)ch);
        return c;
    }

    bool SendPacket(const std::string& payload, std::string& err) {
        std::string pkt;
        pkt.reserve(payload.size() + 5);
        pkt += '$';
        pkt += payload;
        pkt += '#';
        const u8 cs = Checksum(payload);
        pkt += HexByte(cs);
        if (!SendAll(sock_, pkt.data(), pkt.size())) {
            err = "gonderme hatasi (hata " + std::to_string(SocketErr()) + ")";
            return false;
        }
        return true;
    }

    bool ReadByte(u8& b) {
        char c = 0;
        const int n = (int)recv(sock_, &c, 1, 0);
        if (n != 1) return false;
        b = (u8)c;
        return true;
    }

    // '$' ... '#' csum2 akisini okur; kontrol karakteri (0x03 kesme vb.) atlama.
    bool RecvPacket(std::string& payload, std::string& err) {
        payload.clear();
        u8 b = 0;
        // baslangic '$' beklenir; araya giren ack/kesme baytlari atlanir
        for (int guard = 0; guard < 4096; ++guard) {
            if (!ReadByte(b)) {
                err = "oku hatasi/timeout (hata " + std::to_string(SocketErr()) +
                      ") - hedef calisiyor olabilir (once durdurun)";
                return false;
            }
            if (b == '$') break;
        }
        u8 csHi = 0, csLo = 0;
        bool inCsum = false;
        int csumLeft = 2;
        for (;;) {
            if (!ReadByte(b)) {
                err = "oku hatasi/timeout paket ortasinda (hata " + std::to_string(SocketErr()) + ")";
                return false;
            }
            if (!inCsum) {
                if (b == '#') { inCsum = true; continue; }
                payload.push_back((char)b);
            } else {
                if (csumLeft == 2) csHi = b;
                else               csLo = b;
                if (--csumLeft == 0) break;
            }
        }
        // checksum dogrula
        const u8 want = (u8)((HexVal((char)csHi) << 4) | HexVal((char)csLo));
        const u8 got = Checksum(payload);
        if (want != got) {
            err = "checksum uyusmazligi (gelen " + HexByte(want) + " hesap " + HexByte(got) + ")";
            return false;
        }
        if (!noAck_) { // ack (+) gonder
            char ack = '+';
            (void)SendAll(sock_, &ack, 1);
        }
        payload = DecodePacketData(payload);
        return true;
    }

    // RLE (*<c>) + escape (}<c> = c ^ 0x20) cozumu - GDB RSP "Binary Data"
    // aboneligi (remote_escape_output): escape karakteri 0x7D '}' olup sonraki
    // byte 0x20 ile XOR edilir (# -> } 0x03, $ -> } 0x04, * -> } 0x0A,
    // } -> } ]). RLE: *<c> = onceki karakteri (c - 29) kez daha tekrarla.
    static std::string DecodePacketData(const std::string& in) {
        std::string out;
        out.reserve(in.size());
        for (size_t i = 0; i < in.size(); ++i) {
            const char c = in[i];
            if (c == '}' && i + 1 < in.size()) { // escape: sonraki byte 0x20 XOR
                out.push_back((char)((u8)in[++i] ^ 0x20));
                continue;
            }
            if (c == '*' && i + 1 < in.size() && !out.empty()) {
                const int rep = (u8)in[++i] - 29;
                if (rep >= 3 && (u8)in[i] <= 126) {
                    out.append((size_t)rep, out.back());
                    continue;
                }
                // gecersiz RLE: literal '*'<c> olarak koru (tutucu davranis)
                out.push_back('*');
                out.push_back(in[i]);
                continue;
            }
            out.push_back(c);
        }
        return out;
    }

    // Tek komut -> yanit; '-' (nak) durumunda yeniden dener. Transport hatasi
    // oku_ = false yapar (akisi artik guvenilmez); RSP "E" hatasi yapmaz.
    bool Exchange(const std::string& cmd, std::string& out) {
        std::lock_guard<std::mutex> lk(mu_);
        out.clear();
        for (int attempt = 0; attempt < 3; ++attempt) {
            std::string err;
            if (!SendPacket(cmd, err)) {
                ok_ = false;
                lastError_ = err;
                return false;
            }
            if (!noAck_) {
                u8 ack = 0;
                if (!ReadByte(ack)) {
                    ok_ = false;
                    lastError_ = "ack okunamadi (hata " + std::to_string(SocketErr()) +
                                 ") - hedef calisiyor/uzak olabilir";
                    return false;
                }
                if (ack == '+') { /* hazir */ }
                else if (ack == '-') continue;  // yeniden gonder
                // diger karakterler: RecvPacket zaten atlar
            }
            if (RecvPacket(out, err)) return true;
            ok_ = false;
            lastError_ = err;
            return false;
        }
        ok_ = false;
        lastError_ = "nak (-) ust uste 3 kez - paket sozlesmesi uyusmuyor";
        return false;
    }

    // qSupported pazarligi + QStartNoAckMode + PacketSize
    bool Handshake() {
        std::string resp;
        if (!Exchange(
                "qSupported:multiprocess+;qXfer:libraries-svr4:read+;QStartNoAckMode+",
                resp)) {
            return false;
        }
        // PacketSize=<hex> (0x'siz; spec'e gore hex)
        {
            const size_t p = resp.find("PacketSize=");
            if (p != std::string::npos) {
                size_t e = p + 11;
                while (e < resp.size() && std::isxdigit((unsigned char)resp[e])) ++e;
                u64 ps = 0;
                if (ParseU64Hex(resp.substr(p + 11, e - (p + 11)).c_str(), ps) && ps >= 16)
                    chunkBytes_ = (size_t)std::min<u64>(ps / 2 - 8, kMaxChunkBytes);
            }
        }
        writeChunkBytes_ = std::max<size_t>(chunkBytes_ / 2, 256);
        chunkBytes_ = std::max<size_t>(chunkBytes_, 64);

        const bool noAckCap = resp.find("QStartNoAckMode+") != std::string::npos;
        if (noAckCap) {
            std::string r2;
            if (Exchange("QStartNoAckMode", r2) && r2 == "OK") noAck_ = true;
        }
        libXferCap_ = resp.find("qXfer:libraries-svr4:read+") != std::string::npos;
        return true;
    }

    // qOffsets -> ana yuklenebilir yuk bias'i ("Text=hex;Data=...;Bss=...")
    u64 QueryOffsets() {
        std::string resp;
        if (!Exchange("qOffsets", resp) || resp.empty()) return 0;
        const size_t t = resp.find("Text=");
        if (t == std::string::npos) return 0;
        size_t s = t + 5;
        if (s < resp.size() && resp[s] == '0' && s + 1 < resp.size() &&
            (resp[s + 1] == 'x' || resp[s + 1] == 'X')) s += 2;
        size_t e = s;
        while (e < resp.size() && std::isxdigit((unsigned char)resp[e])) ++e;
        u64 v = 0;
        if (!ParseU64Hex(resp.substr(s, e - s).c_str(), v)) return 0;
        return v;
    }

    // qXfer:libraries-svr4:read - ofset ilerleterek tum XML'i toplar
    bool QueryLibraries(std::string& xml) {
        if (!libXferCap_) return false;
        u64 off = 0;
        for (int guard = 0; guard < 1024; ++guard) {
            std::string resp;
            if (!Exchange("qXfer:libraries-svr4:read::" + ToHex(off) + "," +
                              ToHex(chunkBytes_ ? chunkBytes_ : 512),
                          resp)) {
                return false;
            }
            if (resp.empty()) return false;
            const char kind = resp[0];
            if (kind != 'l' && kind != 'm') return false; // E/bilinmeyen
            xml.append(resp, 1, std::string::npos);
            if (xml.size() > kMaxRespSize) return false;
            if (kind == 'l') return true; // son parca
            off += (u64)(resp.size() - 1); // gelen DATA bayt sayisi kadar ilerle
        }
        return false;
    }

public:
    // ---- init akisi --------------------------------------------------------
    bool Init() {
        if (!Handshake()) return false;
        mainBase_ = QueryOffsets();

        std::string xml;
        if (QueryLibraries(xml)) {
            for (const LibEntry& le : ParseLibraryListXml(xml)) {
                if (le.name.empty() || !le.addr) continue;
                ModuleInfo mi;
                mi.name = le.name;
                mi.base = le.addr;
                mi.size = (u32)std::min<u64>(ElfImageSizeViaReader(*this, le.addr), 0xFFFFFFFFull);
                modules_.push_back(mi);
            }
        }
        // ana modul: qOffsets (library-list-svr4 yalnizca paylasilan kutuphaneleri
        // listeler - ana yuklenebilir gdbserver'da listede YOK, qOffsets ile gelir).
        // XML ayni base'i zaten bildiriyorsa (bazı stub'lar listeler) ekleme yapma.
        if (mainBase_) {
            bool dup = false;
            for (const ModuleInfo& m : modules_) {
                if (m.base == mainBase_) { dup = true; break; }
            }
            if (!dup) {
                ModuleInfo mi;
                mi.name = "main";
                mi.base = mainBase_;
                mi.size = (u32)std::min<u64>(ElfImageSizeViaReader(*this, mainBase_), 0xFFFFFFFFull);
                modules_.insert(modules_.begin(), mi);
            }
        }
        return true;
    }

    std::string host_, port_;
    SocketT sock_ = (SocketT)-1;
    bool ok_ = true;
    bool noAck_ = false;
    bool libXferCap_ = false;
    size_t chunkBytes_ = 1024;      // m paketi bayt cap'i (PacketSize'a gore)
    size_t writeChunkBytes_ = 512;  // M paketi bayt cap'i (hex yükü x2)
    u64 mainBase_ = 0;
    std::vector<ModuleInfo> modules_;
    std::string lastError_ = "ok";
    std::mutex mu_;                 // Exchange serilestirme (serve hattinda guvenlik)
};

// ===========================================================================
// Fabrika
// ===========================================================================
std::unique_ptr<IMemoryReader> TryCreateRspReader(const std::string& hostPort) {
    // "host:port" cozumleme (IPv6 parantezli: [::1]:1234)
    std::string host, port;
    if (!hostPort.empty() && hostPort.front() == '[') {
        const size_t close = hostPort.find(']');
        if (close == std::string::npos || close + 2 > hostPort.size() ||
            hostPort[close + 1] != ':') {
            Log::Err("RSP hedef bicimi gecersiz: '%s' (ornek: 127.0.0.1:5555 veya [::1]:5555)",
                     hostPort.c_str());
            return nullptr;
        }
        host = hostPort.substr(1, close - 1);
        port = hostPort.substr(close + 2);
    } else {
        const size_t colon = hostPort.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= hostPort.size()) {
            Log::Err("RSP hedef bicimi gecersiz: '%s' (ornek: 127.0.0.1:5555)",
                     hostPort.c_str());
            return nullptr;
        }
        host = hostPort.substr(0, colon);
        port = hostPort.substr(colon + 1);
    }
    if (port.empty() || port.find_first_not_of("0123456789") != std::string::npos ||
        std::atoi(port.c_str()) <= 0 || std::atoi(port.c_str()) > 65535) {
        Log::Err("RSP port gecersiz: '%s'", port.c_str());
        return nullptr;
    }

    SocketT s = (SocketT)-1;
    std::string err;
    if (!TcpConnect(host, port, s, err)) {
        Log::Err("RSP baglantisi kurulamadi: %s:%s (%s) - emulatore -qemu -gdb tcp::5554 "
                 "(veya gdbserver :1234) ile gdbstub acildigindan emin olun",
                 host.c_str(), port.c_str(), err.c_str());
        return nullptr;
    }

    auto reader = std::make_unique<RspReader>(host, port, s);
    if (!reader->Init()) {
        Log::Err("RSP el sikismasi basarisiz: %s (%s)", reader->TargetName().c_str(),
                 reader->LastError().c_str());
        return nullptr;
    }
    return reader;
}

} // namespace dumper
