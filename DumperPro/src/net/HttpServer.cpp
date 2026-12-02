// ============================================================================
// DumperPro - HttpServer.cpp
//
// Portable minimal HTTP server for the --serve upload mode.
// Windows: WinSock2 (ws2_32) | Linux/macOS: POSIX sockets (no extra deps).
//
// Routes:
//   GET  /        -> embedded drag&drop upload page (Turkish)
//   GET  /health  -> "ok"
//   POST /upload  -> multipart/form-data (field "file") ya da raw octet-stream
//                    -> StaticAnalyzer -> HTML rapor + TXT/JSON kaydi
//
// Hex Duzenleyici (roadmap 2.1) - TEK aktif oturum (dosya | canli[Windows]):
//   POST /api/hex/open   {"path":"..."} | {"pid":N,"module":"...","write":bool}
//   GET  /api/hex/view   ?addr=0x1000&rows=16  -> JSON hex+ascii satirlari
//   GET  /api/hex/search ?q=text:...&limit=50  -> ParseQuery semantigi
//   POST /api/hex/patch  {"addr":"0x..","bytes":"90 E9 CC","apply":bool}
//   POST /api/hex/save   {"path":"..."} yamali kopya (yalnizca dosya modu)
//   POST /api/hex/close  oturumu kapat
//   Canli mod yalnizca Windows derlemelerinde calisir; digerlerinde 400.
//
// Eszamanlilik (roadmap 2.1): baglanti basina ayri thread; analiz ayni anda
// en fazla 4 istemci icin kosar, fazlasi kisaca siraya girer (bounded pool).
// ONEMLI NOT: sunucu yalnizca 127.0.0.1'e baglanir (harici erisim yok).
// ============================================================================

#include "net/HttpServer.h"
#include "file/StaticAnalyzer.h"
#include "il2cpp/Il2CppDummyDll.h"
#include "core/MemoryReader.h"   // ListLiveProcesses + CreateProcessReader (canli)
#include "hex/HexTool.h"         // hex oturumu (roadmap 2.1 Hex Duzenleyici)
#include "utils/StrUtil.h"

#include <cstring>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>            // GetModuleFileNameW + CreateProcessA (self-spawn dump)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using SocketT = SOCKET;
constexpr SocketT kInvalidSocket = INVALID_SOCKET;
static bool CloseSocket(SocketT s) { closesocket(s); return true; }
static std::string SocketErr() {
    char buf[64];
    snprintf(buf, sizeof(buf), "WSA error %d", WSAGetLastError());
    return buf;
}
static void SocketInit() {
    static bool done = false;
    if (!done) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        done = true;
    }
}
#else
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <signal.h>
using SocketT = int;
constexpr SocketT kInvalidSocket = -1;
static bool CloseSocket(SocketT s) { ::close(s); return true; }
static std::string SocketErr() { return strerror(errno); }
static void SocketInit() { signal(SIGPIPE, SIG_IGN); }
#endif

namespace dumper {

namespace {

constexpr size_t kMaxUpload = 512ull * 1024 * 1024; // 512 MiB
constexpr size_t kMaxHeader = 64 * 1024;

std::string HumanSize(u64 b) {
    char buf[64];
    if (b < 1024) snprintf(buf, sizeof(buf), "%llu B", (unsigned long long)b);
    else if (b < 1024ull * 1024) snprintf(buf, sizeof(buf), "%.1f KB", (double)b / 1024);
    else if (b < 1024ull * 1024 * 1024) snprintf(buf, sizeof(buf), "%.1f MB", (double)b / (1024 * 1024));
    else snprintf(buf, sizeof(buf), "%.2f GB", (double)b / (1024 * 1024 * 1024));
    return buf;
}

void HtmlEscape(const std::string& in, std::string& out) {
    for (char c : in) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
}

std::string SanitizeFilePartName(std::string s) {
    // path traversal guard: keep base name only
    const size_t bs = s.find_last_of("/\\");
    if (bs != std::string::npos) s = s.substr(bs + 1);
    std::string out;
    for (char c : s) out += (isalnum((u8)c) || c == '.' || c == '_' || c == '-') ? c : '_';
    if (out.empty()) out = "dosya.bin";
    return out.substr(0, 120);
}

bool SendAll(SocketT s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        const int n = (int)send(s, data + sent, (int)std::min<size_t>(len - sent, 1 << 20), 0);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Canli hedefler (0.5.2): JSON yardimcilari + self-spawn dump
// ---------------------------------------------------------------------------

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if ((u8)c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04X", (unsigned)(u8)c);
                    out += b;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

// minimal JSON govde alanlarini cikarar (tek seviye; govde kendi urettigimiz
// sayfa JS'inden geliyor, tum JSON parser gerekmez)
long ExtractJsonNumber(const std::string& body, const char* key) {
    const std::string pat = "\"" + std::string(key) + "\"";
    const size_t k = body.find(pat);
    if (k == std::string::npos) return 0;
    const size_t colon = body.find(':', k + pat.size());
    if (colon == std::string::npos) return 0;
    return strtol(body.c_str() + colon + 1, nullptr, 10);
}

bool ExtractJsonBool(const std::string& body, const char* key) {
    const std::string pat = "\"" + std::string(key) + "\"";
    const size_t k = body.find(pat);
    if (k == std::string::npos) return false;
    const size_t colon = body.find(':', k + pat.size());
    if (colon == std::string::npos) return false;
    const std::string rest = str::Lower(str::Trim(body.substr(colon + 1, 8)));
    return rest.rfind("true", 0) == 0;
}

std::string ExtractJsonString(const std::string& body, const char* key) {
    const std::string pat = "\"" + std::string(key) + "\"";
    const size_t k = body.find(pat);
    if (k == std::string::npos) return {};
    // pat" zaten kapanis tirnagini icerir; ilk tirnak degerin acilisi
    const size_t q1 = body.find('"', k + pat.size());
    if (q1 == std::string::npos) return {};
    // escape'li degeri tara
    std::string out;
    for (size_t i = q1 + 1; i < body.size(); i++) {
        char c = body[i];
        if (c == '\\' && i + 1 < body.size()) {
            const char n = body[i + 1];
            switch (n) {
                case '"':  out += '"';  break;
                case '\\': out += '\\'; break;
                case '/':  out += '/';  break;
                case 'n':  out += '\n'; break;
                case 't':  out += '\t'; break;
                case 'r':  out += '\r'; break;
                default:   out += '\\'; out += n; break;
            }
            i++;
            continue;
        }
        if (c == '"') break;
        out += c;
    }
    return out;
}

#ifdef _WIN32
// kendi kendini yeniden baslatan dump: komut satirini yurut, stdout/stderr'i
// yakala, timeout'u asarsa oldur. Windows-only (canli proses erisimi Win32 API).
bool SpawnSelfCapture(const std::string& cmdLine, std::string& outLog, DWORD timeoutMs, DWORD& exitCode) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0); // okuma ucu cocuga kalmasin

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};

    // CreateProcessA komut satirini DEGISTIREBILIR - mutable kopya sart
    std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back('\0');

    const BOOL ok = CreateProcessA(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return false;
    }

    constexpr size_t kLogCap = 256 * 1024;
    DWORD elapsed = 0;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail) {
            char buf[4096];
            DWORD n = 0;
            if (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n) {
                if (outLog.size() < kLogCap) outLog.append(buf, (size_t)std::min<DWORD>(n, 4096));
                continue;
            }
        }
        if (WaitForSingleObject(pi.hProcess, 200) == WAIT_OBJECT_0) break;
        elapsed += 200;
        if (elapsed >= timeoutMs) {
            TerminateProcess(pi.hProcess, (UINT)1);
            outLog += "\n[timeout] dump 10 dakikayi asti - process olduruldu";
            break;
        }
    }
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    return true;
}
#endif

void SendResponse(SocketT s, const std::string& status, const std::string& contentType,
                  const std::string& body) {
    char head[512];
    snprintf(head, sizeof(head),
             "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
             "Connection: close\r\nCache-Control: no-store\r\n\r\n",
             status.c_str(), contentType.c_str(), body.size());
    SendAll(s, head, strlen(head));
    SendAll(s, body.data(), body.size());
}

void SendHtml(SocketT s, const std::string& body) {
    SendResponse(s, "200 OK", "text/html; charset=utf-8", body);
}

// ---------------------------------------------------------------------------
// Hex Duzenleyici (roadmap 2.1) yardimcilari
// ---------------------------------------------------------------------------
constexpr u64   kHexMaxFile   = 256ull * 1024 * 1024; // dosya oturumu boyut limiti
constexpr size_t kHexMaxPatch = 4096;                  // tek yama bayt siniri
constexpr size_t kHexMaxRows  = 64;                    // /api/hex/view satir limiti
constexpr size_t kHexMaxHits  = 200;                   // /api/hex/search istek limiti
constexpr size_t kHexScanCap  = 4096;                  // analiz tarama capi (HexTool varsayilani)

const char* kHexNoSession = "hex oturumu acik degil; once /api/hex/open";

// tum hex hatalari icin ortak bicim: {"ok":false,"error":"<Turkce mesaj>"}
void SendJsonError(SocketT s, const std::string& status, const std::string& msg) {
    SendResponse(s, status, "application/json; charset=utf-8",
                 "{\"ok\":false,\"error\":\"" + JsonEscape(msg) + "\"}");
}

int HexNibbleLocal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// sorgu dizesindeki %XX kacislari acar; '+' da bosa cevrilir (standart form
// kodlamasi - curl --data-urlencode uyumlulugu). Sayfa JS'imiz encodeURIComponent
// kullanir: '+' karakteri %2B olarak gelir, burada dokunulmaz.
std::string UrlDecode(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '+' ) { out += ' '; continue; }
        if (in[i] == '%' && i + 2 < in.size() && isxdigit((u8)in[i + 1]) && isxdigit((u8)in[i + 2])) {
            out += (char)((HexNibbleLocal(in[i + 1]) << 4) | HexNibbleLocal(in[i + 2]));
            i += 2;
        } else {
            out += in[i];
        }
    }
    return out;
}

// "addr=0x1000&rows=16" bicimindeki sorgudan parametre okur
std::string QueryParam(const std::string& query, const char* key) {
    for (const std::string& part : str::Split(query, '&')) {
        const size_t eq = part.find('=');
        const std::string k = (eq == std::string::npos) ? part : part.substr(0, eq);
        if (k == key) return UrlDecode(eq == std::string::npos ? "" : part.substr(eq + 1));
    }
    return "";
}

// siki yama bayt ayristirici: "90 E9 CC" | "90E9CC" | "90,E9,CC" -> baytlar.
// HexTool::ParseQuery'nin aksine YALNIZCA hex ciftleri kabul eder (text:/joker
// onekleri yamada anlamsizdir ve joker bayt yazilamaz).
bool ParseHexPairs(const std::string& in, std::vector<u8>& out, std::string& err) {
    out.clear();
    std::string t;
    for (char c : in) if (c != ' ' && c != '\t' && c != ',') t += c;
    if (t.empty()) { err = "bos yama"; return false; }
    if (t.size() % 2 != 0) { err = "tek haneli son bayt (hex ciftleri gerekli)"; return false; }
    for (size_t i = 0; i + 1 < t.size(); i += 2) {
        const int hi = HexNibbleLocal(t[i]);
        const int lo = HexNibbleLocal(t[i + 1]);
        if (hi < 0 || lo < 0) {
            err = std::string("gecersiz hex byte: ") + t[i] + t[i + 1];
            return false;
        }
        out.push_back((u8)((hi << 4) | lo));
    }
    if (out.size() > kHexMaxPatch) {
        err = "yama cok buyuk (tek yama en fazla " + std::to_string(kHexMaxPatch) + " bayt)";
        return false;
    }
    return true;
}

// HexTool::RenderHex satirini JSON alanlarina ayristirir (render yeniden
// kullanilir, yeniden uygulanmaz). Satir bicimi:
//   "0000012340  44 55 ...  |ascii|"
bool ParseHexDumpLine(const std::string& line, std::string& va, std::string& hex,
                      std::string& ascii) {
    if (line.size() < 15) return false;
    va = "0x" + line.substr(0, 12);
    const size_t p1 = line.find('|', 14);
    if (p1 == std::string::npos) return false;
    const size_t p2 = line.rfind('|');
    if (p2 <= p1) return false;
    hex.clear();
    size_t i = 14;
    while (i < p1) {
        while (i < p1 && line[i] == ' ') i++;
        size_t j = i;
        while (j < p1 && line[j] != ' ') j++;
        if (j > i) {
            if (!hex.empty()) hex += ' ';
            hex += line.substr(i, j - i);
        }
        i = j;
    }
    if (hex.empty()) return false;
    ascii = line.substr(p1 + 1, p2 - p1 - 1);
    return true;
}

// arama isabetleri icin tek satirlik ascii onizleme (RenderHex 1 satir)
std::string HexHitPreview(const HexTool& hx, u64 offset) {
    const std::string dump = hx.RenderHex(offset, 1);
    const size_t nl = dump.find('\n');
    std::string va, hex, ascii;
    if (ParseHexDumpLine(dump.substr(0, nl), va, hex, ascii)) return ascii;
    return "";
}

const char* kUploadPage = R"HTML(<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DumperPro - Dosya Analizi</title>
<style>
:root{color-scheme:dark}
body{margin:0;font-family:ui-monospace,Consolas,monospace;background:#0a0f0d;color:#d4d4d8;min-height:100vh;display:flex;flex-direction:column}
header{border-bottom:1px solid #1f2937;padding:18px 24px;background:#0d1512}
h1{margin:0;font-size:20px;color:#34d399}
h1 span{color:#a7f3d0}
p.sub{margin:6px 0 0;color:#6b7280;font-size:13px}
main{flex:1;max-width:960px;width:100%;margin:0 auto;padding:24px 16px;box-sizing:border-box}
#drop{border:2px dashed #1f4037;border-radius:14px;padding:44px 20px;text-align:center;background:#0d1512;cursor:pointer;transition:border-color .2s}
#drop.hot{border-color:#34d399;background:#0f2018}
#drop b{color:#34d399;font-size:15px}
#drop small{display:block;margin-top:8px;color:#6b7280}
input[type=file]{display:none}
#bar{height:6px;background:#1f2937;border-radius:99px;margin:18px 0;overflow:hidden;display:none}
#bar>div{height:100%;width:0;background:#34d399;transition:width .2s}
#st{font-size:13px;color:#9ca3af;margin-bottom:10px;min-height:18px}
pre{background:#0a0f0d;border:1px solid #1f2937;border-radius:10px;padding:16px;font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word;color:#a7f3d0;display:none;max-height:70vh;overflow:auto}
section#live{margin-top:30px;border-top:1px solid #1f2937;padding-top:20px}
section#live h2{font-size:15px;color:#34d399;margin:0 0 4px}
p.livesub{margin:0 0 12px;color:#6b7280;font-size:12px}
.liverow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
button{background:#0f2018;border:1px solid #1f4037;color:#34d399;font-family:inherit;font-size:12px;padding:7px 14px;border-radius:8px;cursor:pointer}
button:hover{background:#14342a}
button:disabled{opacity:.5;cursor:wait}
#pinfo{font-size:11px;color:#6b7280}
#pwrap{max-height:340px;overflow:auto;border:1px solid #1f2937;border-radius:10px;background:#0d1512}
table{width:100%;border-collapse:collapse;font-size:12px}
th{color:#6b7280;text-align:left;padding:6px 10px;border-bottom:1px solid #1f2937;font-weight:500;position:sticky;top:0;background:#0d1512}
td{padding:5px 10px;border-bottom:1px solid #141c19;color:#d4d4d8;white-space:nowrap}
tr.hint td{color:#a7f3d0}
td button.dump{padding:3px 12px;font-size:11px}
#pst{font-size:12px;color:#9ca3af;margin:10px 0;min-height:16px}
section#hexs{margin-top:30px;border-top:1px solid #1f2937;padding-top:20px}
section#hexs h2{font-size:15px;color:#34d399;margin:0 0 4px}
#hexsub{margin:0 0 12px;color:#6b7280;font-size:12px}
.hexrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
input[type=text]{background:#0d1512;border:1px solid #1f4037;color:#d4d4d8;font-family:inherit;font-size:12px;padding:7px 10px;border-radius:8px}
#hxwrap{max-height:340px;overflow:auto;border:1px solid #1f2937;border-radius:10px;background:#0d1512}
#hextab td{padding:4px 10px;font-size:12px;white-space:pre}
#hextab td.va{color:#6b7280}
#hextab td.hx{color:#a7f3d0}
#hextab td.as{color:#d4d4d8}
#hextab tr.hit{cursor:pointer}
#hextab tr.hit:hover{background:#14342a}
#hxst{font-size:12px;color:#9ca3af;margin:10px 0;min-height:16px}
#hxinfo{font-size:11px;color:#6b7280}
#hxpatchwarn{font-size:11px;color:#fbbf24}
label.chk{font-size:12px;color:#9ca3af;display:flex;gap:5px;align-items:center;cursor:pointer}
footer{border-top:1px solid #1f2937;padding:12px 24px;color:#4b5563;font-size:11px;text-align:center}
</style>
</head>
<body>
<header>
  <h1>Dumper<span>Pro</span> - Dosya Analizi</h1>
  <p class="sub">exe / dll / sys / apk / so / dex / metadata / vdex / oat yukleyin - PE/ELF/DEX/APK/IL2CPP statik analizi</p>
</header>
<main>
  <div id="drop">
    <b>Dosyayi surukleyip birakin</b>
    <small>ya da tiklayip secin - .exe .dll .sys .apk .so .dex .zip .dat .vdex .odex</small>
    <input id="f" type="file" accept=".exe,.dll,.sys,.apk,.so,.dex,.zip,.bin,.pak,.obb,.dat,.vdex,.odex,.oat,.cs">
  </div>
  <div id="bar"><div></div></div>
  <div id="st"></div>
  <pre id="out"></pre>
  <section id="live">
    <h2>Canli Hedefler</h2>
    <p class="livesub">calisan prosesleri listele - motor ipucu sutununda UE / Unity IL2CPP / Unity Mono gorunur; Dump butonu canli proses uzerinde GNames + GObjects + SDK cikarir (ayni UE hatti, --pid ile yeniden baslatim)</p>
    <div class="liverow">
      <button id="prefresh">Listeyi Yenile</button>
      <button id="pdeep">Derin Tara (UE surumu)</button>
      <span id="pinfo"></span>
    </div>
    <div id="pwrap">
      <table id="ptab">
        <thead><tr><th>PID</th><th>Ad</th><th>Modul</th><th>Motor</th><th>Detay</th><th></th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
    <div id="pst"></div>
    <pre id="pout"></pre>
  </section>
  <section id="hexs">
    <h2>Hex Duzenleyici</h2>
    <p id="hexsub">acik dosya veya canli (Windows) bolge uzerinde hex goruntuleme + arama + yama - tek oturum; yamalar oturum belleginde kalir, diske Kaydet ile yazilir</p>
    <div class="hexrow">
      <input id="hxfile" type="text" size="36" placeholder="dosya yolu (orn: /tmp/oyun.bin)">
      <button id="hxopenf">Dosya Ac</button>
      <span id="hxinfo">oturum yok</span>
    </div>
    <div class="hexrow">
      <input id="hxpid" type="text" size="8" placeholder="pid">
      <input id="hxmod" type="text" size="26" placeholder="modul (opsiyonel; orn: GameAssembly.dll)">
      <label class="chk"><input id="hxwrite" type="checkbox"> yazma izni (write:true)</label>
      <button id="hxopenl">Canli Ac (Windows)</button>
    </div>
    <div class="hexrow">
      <input id="hxaddr" type="text" size="14" placeholder="adres (0x1000)">
      <input id="hxrows" type="text" size="4" value="16" title="satir sayisi (1-64)">
      <button id="hxview">Goruntule</button>
      <input id="hxq" type="text" size="32" placeholder="arama (text:selam / 48 8B 05 ?? / f32:3.14)">
      <button id="hxsearch">Ara</button>
    </div>
    <div class="hexrow">
      <input id="hxpatchaddr" type="text" size="14" placeholder="yama adresi (0x1000)">
      <input id="hxpatchbytes" type="text" size="26" placeholder="yeni baytlar (90 E9 CC)">
      <button id="hxpatch">Yamala</button>
      <span id="hxpatchwarn">yamalar yalnizca oturum belleginde; diske yazmak icin Kaydet</span>
    </div>
    <div id="hxwrap"><table id="hextab"><tbody></tbody></table></div>
    <div id="hxst"></div>
    <div class="hexrow">
      <input id="hxsavepath" type="text" size="36" placeholder="yamali kopya hedefi (orn: /tmp/yamali.bin)">
      <button id="hxsave">Kaydet</button>
      <button id="hxclose">Oturumu Kapat</button>
    </div>
  </section>
</main>
<footer>yalnizca yerel analiz - raporlar DumperPro_Out/serve/ altina kaydedilir</footer>
<script>
const drop=document.getElementById('drop'),f=document.getElementById('f'),
      bar=document.getElementById('bar'),fill=bar.firstElementChild,
      st=document.getElementById('st'),out=document.getElementById('out');
drop.onclick=()=>f.click();
drop.ondragover=e=>{e.preventDefault();drop.classList.add('hot')};
drop.ondragleave=()=>drop.classList.remove('hot');
drop.ondrop=e=>{e.preventDefault();drop.classList.remove('hot');
  if(e.dataTransfer.files.length) upload(e.dataTransfer.files[0]);};
f.onchange=()=>{if(f.files.length) upload(f.files[0]);};
async function upload(file){
  bar.style.display='block';fill.style.width='8%';
  st.textContent='Yukleniyor: '+file.name+' ('+file.size+' bayt)';
  out.style.display='none';out.textContent='';
  const fd=new FormData();fd.append('file',file,file.name);
  try{
    fill.style.width='45%';
    const r=await fetch('/upload',{method:'POST',body:fd});
    if(!r.ok){const t=await r.text();st.textContent='Hata: '+t;fill.style.width='0%';return;}
    fill.style.width='100%';
    st.textContent='Analiz tamamlandi: '+file.name;
    out.textContent=await r.text();out.style.display='block';
  }catch(err){st.textContent='Hata: '+err;}
  setTimeout(()=>{bar.style.display='none';fill.style.width='0%';},600);
}
const ptab=document.querySelector('#ptab tbody'),pinfo=document.getElementById('pinfo'),
      pst=document.getElementById('pst'),pout=document.getElementById('pout');
async function refreshProcs(deep){
  pst.textContent=deep?'Derin tarama... (UE surum dizesi her aday prosesin bellek imajindan okunuyor - 10-30 sn)':'Liste aliniyor...';
  document.getElementById('prefresh').disabled=true;document.getElementById('pdeep').disabled=true;
  try{
    const r=await fetch('/api/processes'+(deep?'?deep=1':''));
    const j=await r.json();
    ptab.innerHTML='';
    let hinted=0;
    (j.processes||[]).forEach(p=>{
      if(p.hint)hinted++;
      const tr=document.createElement('tr');if(p.hint)tr.className='hint';
      const td=t=>{const d=document.createElement('td');d.textContent=t==null?'':String(t);return d};
      tr.appendChild(td(p.pid));tr.appendChild(td(p.name));tr.appendChild(td(p.modules??0));
      tr.appendChild(td(p.hint||'-'));
      tr.appendChild(td((p.detail||'')+(p.attachable?'':' [korumali]')));
      const act=document.createElement('td');const b=document.createElement('button');
      b.className='dump';b.textContent='Dump';b.disabled=!p.attachable;
      b.onclick=()=>dumpPid(p.pid,p.name,b);act.appendChild(b);tr.appendChild(act);
      ptab.appendChild(tr);
    });
    pinfo.textContent=j.count+' proses ('+hinted+' motor ipucli)'+(deep?' [deep]':'');
    pst.textContent='';
  }catch(err){pst.textContent='Hata: '+err;}
  document.getElementById('prefresh').disabled=false;document.getElementById('pdeep').disabled=false;
}
async function dumpPid(pid,name,btn){
  btn.disabled=true;
  pst.textContent='Canli dump aliniyor: '+name+' (pid '+pid+') - 1-2 dakika surebilir, sayfayi kapatmayin...';
  pout.style.display='none';pout.textContent='';
  try{
    const r=await fetch('/api/dump',{method:'POST',headers:{'Content-Type':'application/json'},
                                     body:JSON.stringify({pid:pid})});
    const j=await r.json();
    if(j.ok)pst.textContent='TAMAMLANDI -> '+j.outDir;
    else pst.textContent='DUMP BASARISIZ (exit '+(j.exitCode!=null?j.exitCode:'?')+'): '+(j.error||'ayrinti icin loga bakin');
    let txt='DumperPro dump logu (pid '+pid+'):\n'+(j.log||'(log bos)');
    if(j.result)txt+='\n\nresult.json:\n'+JSON.stringify(j.result,null,2);
    pout.textContent=txt;pout.style.display='block';
  }catch(err){pst.textContent='Hata: '+err;}
  btn.disabled=false;
}
document.getElementById('prefresh').onclick=()=>refreshProcs(false);
document.getElementById('pdeep').onclick=()=>refreshProcs(true);

/* ---- Hex Duzenleyici (roadmap 2.1) ---- */
const hx$=id=>document.getElementById(id);
const hxf=hx$('hxfile'),hxp=hx$('hxpid'),hxm=hx$('hxmod'),hxw=hx$('hxwrite'),
      hxa=hx$('hxaddr'),hxr=hx$('hxrows'),hxq=hx$('hxq'),
      hpa=hx$('hxpatchaddr'),hpb=hx$('hxpatchbytes'),hsp=hx$('hxsavepath'),
      hxst=hx$('hxst'),hxinfo=hx$('hxinfo'),
      hxtab=document.querySelector('#hextab tbody');
let hexKind=null;
function hxClear(){hxtab.innerHTML='';}
function hxErr(e){hxst.textContent='Hata: '+e;hxst.style.color='#f87171';}
function hxMsg(t){hxst.textContent=t;hxst.style.color='#9ca3af';}
async function hxOpen(kind){
  hxst.textContent=kind==='file'?'Dosya aciliyor...':'Canli oturum aciliyor... (Windows)';
  const body=kind==='file'
    ?{path:hxf.value.trim()}
    :{pid:parseInt(hxp.value.trim(),10)||0,module:hxm.value.trim(),write:hxw.checked};
  try{
    const r=await fetch('/api/hex/open',{method:'POST',headers:{'Content-Type':'application/json'},
                                         body:JSON.stringify(body)});
    const j=await r.json();
    if(!j.ok){hxErr(j.error||('HTTP '+r.status));return;}
    hexKind=j.kind;
    hxinfo.textContent='oturum: '+j.kind+'  base='+j.base+'  boyut='+j.size+
                       (j.pid?('  pid='+j.pid):'')+(j.module?('  '+j.module):'');
    hxMsg('oturum acildi ('+j.kind+', base '+j.base+', '+j.size+' bayt)');
    hxa.value=j.base;
  }catch(err){hxErr(err);}
}
async function hxView(){
  hxMsg('goruntuleme aliniyor...');
  try{
    const r=await fetch('/api/hex/view?addr='+encodeURIComponent(hxa.value.trim()||'0')+
                        '&rows='+encodeURIComponent(hxr.value.trim()||'16'));
    const j=await r.json();
    if(!j.ok){hxErr(j.error||('HTTP '+r.status));return;}
    hxClear();
    j.rows.forEach(row=>{
      const tr=document.createElement('tr');
      const c1=document.createElement('td');c1.className='va';c1.textContent=row.va;
      const c2=document.createElement('td');c2.className='hx';c2.textContent=row.hex;
      const c3=document.createElement('td');c3.className='as';c3.textContent=row.ascii;
      tr.appendChild(c1);tr.appendChild(c2);tr.appendChild(c3);
      hxtab.appendChild(tr);
    });
    hxMsg(j.addr+' itibariyla '+j.rows.length+' satir'+(j.truncated?' (oturum sonunda kesildi)':''));
  }catch(err){hxErr(err);}
}
async function hxSearch(){
  hxMsg('arama yapiliyor...');
  try{
    const r=await fetch('/api/hex/search?q='+encodeURIComponent(hxq.value.trim())+'&limit=50');
    const j=await r.json();
    if(!j.ok){hxErr(j.error||('HTTP '+r.status));return;}
    hxClear();
    j.hits.forEach(h=>{
      const tr=document.createElement('tr');tr.className='hit';tr.title='bu adrese git';
      tr.onclick=()=>{hxa.value=h.va;hxView();};
      const c1=document.createElement('td');c1.className='va';c1.textContent=h.va;
      const c2=document.createElement('td');c2.className='as';c2.textContent=h.preview;
      tr.appendChild(c1);tr.appendChild(c2);
      hxtab.appendChild(tr);
    });
    hxMsg(j.total+' eslesme'+(j.truncated?' (ilk 50 gosteriliyor; daha fazlasi var)':''));
  }catch(err){hxErr(err);}
}
async function hxPatch(){
  hxMsg('yama uygulaniyor...');
  const body={addr:hpa.value.trim(),bytes:hpb.value.trim()};
  if(hexKind==='live'&&hxw.checked)body.apply=true;
  try{
    const r=await fetch('/api/hex/patch',{method:'POST',headers:{'Content-Type':'application/json'},
                                         body:JSON.stringify(body)});
    const j=await r.json();
    if(!j.ok){hxErr(j.error||('HTTP '+r.status));return;}
    hxMsg('yama uygulandi: '+j.addr+' ('+j.len+' bayt)');
    hxa.value=j.addr;hxView();
  }catch(err){hxErr(err);}
}
async function hxSave(){
  hxMsg('yamali kopya yaziliyor...');
  try{
    const r=await fetch('/api/hex/save',{method:'POST',headers:{'Content-Type':'application/json'},
                                         body:JSON.stringify({path:hsp.value.trim()})});
    const j=await r.json();
    if(!j.ok){hxErr(j.error||('HTTP '+r.status));return;}
    hxMsg('yamali kopya yazildi: '+j.path+' ('+j.bytes+' bayt)');
  }catch(err){hxErr(err);}
}
async function hxClose(){
  try{
    const r=await fetch('/api/hex/close',{method:'POST'});
    const j=await r.json();
    hexKind=null;hxinfo.textContent='oturum yok';hxClear();
    hxMsg(j.ok?'oturum kapatildi':(j.error||'oturum kapatilamadi'));
  }catch(err){hxErr(err);}
}
hx$('hxopenf').onclick=()=>hxOpen('file');
hx$('hxopenl').onclick=()=>hxOpen('live');
hx$('hxview').onclick=hxView;
hx$('hxsearch').onclick=hxSearch;
hx$('hxpatch').onclick=hxPatch;
hx$('hxsave').onclick=hxSave;
hx$('hxclose').onclick=hxClose;

window.addEventListener('load',()=>refreshProcs(false));
</script>
</body>
</html>)HTML";

} // namespace

// ---------------------------------------------------------------------------
HttpServer::HttpServer(u16 port, const fs::path& outDir)
    : port_(port), outDir_(outDir) {}

// unique_ptr<HexTool>/<IMemoryReader> uyeleri bu TU'da tam tiptir (HexTool.h
// include edildi); yikici burada tanimlanir ki main.cpp incomplete tip gormesin
HttpServer::~HttpServer() = default;

bool HttpServer::Start() {
    SocketInit();
    SocketT srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == kInvalidSocket) {
        lastErr_ = "socket() basarisiz: " + SocketErr();
        return false;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // yalnizca yerel baglanti
    addr.sin_port = htons(port_);

    if (bind(srv, (sockaddr*)&addr, sizeof(addr)) != 0) {
        lastErr_ = "bind(" + std::to_string(port_) + ") basarisiz: " + SocketErr();
        CloseSocket(srv);
        return false;
    }
    if (listen(srv, 8) != 0) {
        lastErr_ = "listen() basarisiz: " + SocketErr();
        CloseSocket(srv);
        return false;
    }

    // socket'i HandleClient icin uye degiskeni olmadan aktarmak:
    // accept loop Run() icinde yeniden socket olusturulur - burada sadece dogrulama.
    CloseSocket(srv);
    return true;
}

void HttpServer::Run() {
    SocketInit();
    SocketT srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port_);
    if (bind(srv, (sockaddr*)&addr, sizeof(addr)) != 0 || listen(srv, 8) != 0) {
        lastErr_ = "bind/listen basarisiz: " + SocketErr();
        return;
    }

    // -- eszamanli yukleme havuzu (roadmap 2.1) --
    // Baglanti basina thread; ayni anda en fazla 4 analiz (saturasyon: yeni
    // kabul kisaca bekler). Analiz CPU/IO agir oldugu icin sinir dusuk tutuldu.
    std::atomic<int> active{0};
    constexpr int kMaxConcurrent = 4;
    for (;;) {
        SocketT cli = accept(srv, nullptr, nullptr);
        if (cli == kInvalidSocket) continue;
        while (active.load(std::memory_order_acquire) >= kMaxConcurrent)
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        active.fetch_add(1, std::memory_order_relaxed);
        SocketT sock = cli;
        std::thread([this, sock, &active]() {
            HandleClient((u64)(intptr_t)sock);
            CloseSocket(sock);
            active.fetch_sub(1, std::memory_order_release);
        }).detach();
    }
}

void HttpServer::HandleClient(u64 sock) {
    SocketT s = (SocketT)(intptr_t)sock;

    // --- istek oku: header + govde tek akista (sadece Content-Length tabanli) ---
    char buf[65536];
    std::vector<u8> raw;
    size_t headerEnd = std::string::npos;
    size_t searchFrom = 0;

    // ilk once header'i topla (kMaxHeader cap)
    while (raw.size() <= kMaxHeader) {
        const int n = (int)recv(s, buf, sizeof(buf), 0);
        if (n <= 0) return;
        raw.insert(raw.end(), buf, buf + (size_t)n);

        // \r\n\r\n ara (yeni baytlardan geriye 4 bayt pay ile)
        if (raw.size() >= 4) {
            const size_t from = searchFrom > 3 ? searchFrom - 3 : 0;
            for (size_t i = from; i + 4 <= raw.size(); i++) {
                if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                    headerEnd = i + 4;
                    break;
                }
            }
            if (headerEnd != std::string::npos) break;
            searchFrom = raw.size();
        }
    }
    if (headerEnd == std::string::npos) {
        SendResponse(s, "431 Request Header Fields Too Large", "text/plain; charset=utf-8",
                     "istek basligi cok buyuk");
        return;
    }

    // --- istek satiri + headerlar ---
    std::string header(reinterpret_cast<const char*>(raw.data()), headerEnd);
    const size_t lineEnd = header.find("\r\n");
    const std::string reqLine = header.substr(0, lineEnd);
    const size_t sp = reqLine.find(' ');
    const std::string method = sp == std::string::npos ? "" : reqLine.substr(0, sp);
    std::string path = "";
    std::string query = "";
    if (sp != std::string::npos) {
        const size_t sp2 = reqLine.find(' ', sp + 1);
        path = reqLine.substr(sp + 1, sp2 == std::string::npos ? std::string::npos : sp2 - sp - 1);
        const size_t q = path.find('?');
        if (q != std::string::npos) {
            query = path.substr(q + 1);
            path = path.substr(0, q);
        }
    }

    std::map<std::string, std::string> hdrs;
    {
        size_t pos = lineEnd + 2;
        while (pos < header.size()) {
            const size_t e = header.find("\r\n", pos);
            const std::string line = e == std::string::npos ? header.substr(pos) : header.substr(pos, e - pos);
            if (line.empty()) break;
            const size_t c = line.find(':');
            if (c != std::string::npos)
                hdrs[str::Lower(str::Trim(line.substr(0, c)))] = str::Trim(line.substr(c + 1));
            pos = (e == std::string::npos) ? header.size() : e + 2;
        }
    }

    // --- govde uzunlugu ---
    size_t contentLength = 0;
    {
        auto it = hdrs.find("content-length");
        if (it != hdrs.end()) contentLength = (size_t)strtoull(it->second.c_str(), nullptr, 10);
    }
    if (contentLength > kMaxUpload) {
        SendResponse(s, "413 Payload Too Large", "text/plain; charset=utf-8",
                     "dosya cok buyuk (limit: " + HumanSize(kMaxUpload) + ")");
        return;
    }

    // --- govde: header ile birlikte gelen kisim + kalanini recv ile doldur ---
    std::vector<u8> body(raw.begin() + headerEnd, raw.end());
    if (body.size() > contentLength) body.resize(contentLength);
    while (body.size() < contentLength) {
        const int n = (int)recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        const size_t take = std::min<size_t>((size_t)n, contentLength - body.size());
        body.insert(body.end(), buf, buf + take);
    }
    if (body.size() < contentLength) {
        SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "govde yarim geldi");
        return;
    }

    // --- yonlendirme ---
    if (method == "GET" && (path == "/" || path == "/index.html")) {
        SendHtml(s, kUploadPage);
    } else if (method == "GET" && path == "/health") {
        SendResponse(s, "200 OK", "text/plain; charset=utf-8", "ok");
    } else if (method == "GET" && path == "/api/processes") {
        // canli proses listesi; ?deep=1 ile UE surum dizesi bellekte dogrulanir
        HandleProcesses((u64)(intptr_t)s, query.find("deep=1") != std::string::npos);
    } else if (method == "POST" && path == "/api/dump") {
        // canli dump tetikleme: {"pid":N,"module":"...","noSdk":bool,"metadata":"..."}
        HandleDump((u64)(intptr_t)s, body);
    } else if (method == "POST" && path == "/api/hex/open") {
        // hex oturumu ac: {"path":"..."} | {"pid":N,"module":"...","write":bool}
        HandleHexOpen((u64)(intptr_t)s, body);
    } else if (method == "GET" && path == "/api/hex/view") {
        // hex+ascii gorunum: ?addr=0x1000&rows=16
        HandleHexView((u64)(intptr_t)s, query);
    } else if (method == "GET" && path == "/api/hex/search") {
        // ParseQuery semantikli arama: ?q=text:selam&limit=50
        HandleHexSearch((u64)(intptr_t)s, query);
    } else if (method == "POST" && path == "/api/hex/patch") {
        // yama: {"addr":"0x..","bytes":"90 E9 CC","apply":bool}
        HandleHexPatch((u64)(intptr_t)s, body);
    } else if (method == "POST" && path == "/api/hex/save") {
        // yamali kopya (yalnizca dosya oturumu): {"path":"..."}
        HandleHexSave((u64)(intptr_t)s, body);
    } else if (method == "POST" && path == "/api/hex/close") {
        HandleHexClose((u64)(intptr_t)s);
    } else if (method == "POST" && (path == "/upload" || path == "/raw")) {
        std::string ct;
        auto it = hdrs.find("content-type");
        if (it != hdrs.end()) ct = it->second;

        std::string fileName = "dosya.bin";
        size_t bodyOffset = 0, bodyLen = body.size();

        if (str::Lower(ct).find("multipart/form-data") == 0) {
            // boundary cikar
            std::string boundary;
            const size_t bpos = ct.find("boundary=");
            if (bpos != std::string::npos) boundary = ct.substr(bpos + 9);
            if (!boundary.empty() && boundary.front() == '"') {
                boundary = boundary.substr(1, boundary.size() - 2);
            }
            if (boundary.empty()) {
                SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "boundary eksik");
                return;
            }
            const std::string delim = "--" + boundary;

            // ilk dosya parcasini bul
            std::string bodyStr(reinterpret_cast<const char*>(body.data()), body.size());
            const size_t p1 = bodyStr.find(delim);
            if (p1 == std::string::npos) {
                SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "multipart parca bulunamadi");
                return;
            }
            // parca header'lari
            const size_t hdrStart = p1 + delim.size();
            const size_t partHdrEnd = bodyStr.find("\r\n\r\n", hdrStart);
            if (partHdrEnd == std::string::npos) {
                SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "parca basligi bozuk");
                return;
            }
            const std::string partHdr = bodyStr.substr(hdrStart, partHdrEnd - hdrStart);
            // filename="..."
            const size_t fn = partHdr.find("filename=\"");
            if (fn != std::string::npos) {
                const size_t fe = partHdr.find('"', fn + 10);
                if (fe != std::string::npos) fileName = partHdr.substr(fn + 10, fe - fn - 10);
            }
            const size_t dataStart = partHdrEnd + 4;
            const size_t dataEnd = bodyStr.find("\r\n" + delim, dataStart);
            if (dataEnd == std::string::npos) {
                SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "parca sonu bulunamadi");
                return;
            }
            bodyOffset = dataStart;
            bodyLen = dataEnd - dataStart;
            fileName = SanitizeFilePartName(fileName);
        }

        if (bodyLen == 0) {
            SendResponse(s, "400 Bad Request", "text/plain; charset=utf-8", "bos yukleme");
            return;
        }
        SendHtml(s, HandleUpload(body, ct, fileName, bodyOffset, bodyLen));
    } else {
        SendResponse(s, "404 Not Found", "text/plain; charset=utf-8", "bulunamadi: " + path);
    }
}

std::string HttpServer::HandleUpload(const std::vector<u8>& body, const std::string& /*ct*/,
                                     const std::string& fileName, size_t offset, size_t len) {
    const u8* data = body.data() + offset;
    const size_t size = len;

    const StaticReport rep = StaticAnalyzer::Analyze(data, size, fileName);

    // raporu diske yaz (TXT + JSON; IL2CPP ise tam cikti seti)
    std::error_code ec;
    fs::create_directories(outDir_, ec);
    std::time_t t = std::time(nullptr);
    std::tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tmv);
    const std::string base = std::string(stamp) + "_" + SanitizeFilePartName(fileName);
    const fs::path reportFile = outDir_ / (base + "_report.txt");
    {
        std::ofstream out(reportFile, std::ios::binary | std::ios::trunc);
        out << rep.text;
        if (!rep.gamesIni.empty()) {
            std::ofstream ini(reportFile.parent_path() / "games.ini.oneri.txt", std::ios::binary | std::ios::trunc);
            ini << rep.gamesIni;
        }
        std::ofstream jr(outDir_ / (base + "_report.json"), std::ios::binary | std::ios::trunc);
        jr << StaticAnalyzer::BuildJsonReport(rep, fileName, size);
    }
    if (rep.il2cppMeta && rep.il2cppMeta->valid) {
        Il2CppMetadataParser::WriteOutputs(*rep.il2cppMeta, outDir_ / (base + "_il2cpp"), fileName);
    }
    // IL2CPP binary es cifti (APK yuklemesinde otomatik eslestirildi)
    if (rep.il2cppBinary && rep.il2cppMeta) {
        Il2CppBinaryMatch::WriteOutputs(*rep.il2cppMeta, *rep.il2cppBinary,
                                        outDir_ / (base + "_il2cpp"),
                                        rep.il2cppSoName.empty() ? "binary" : rep.il2cppSoName,
                                        "global-metadata.dat",
                                        rep.il2cppBinaryData ? rep.il2cppBinaryData->data() : nullptr,
                                        rep.il2cppBinaryData ? rep.il2cppBinaryData->size() : 0);
        // DummyDll: image basina derlenebilir C# kaynak stub'lar
        Il2CppDummyDll::WriteOutputs(*rep.il2cppMeta, *rep.il2cppBinary,
                                     outDir_ / (base + "_il2cpp"),
                                     rep.il2cppBinaryData ? rep.il2cppBinaryData->data() : nullptr,
                                     rep.il2cppBinaryData ? rep.il2cppBinaryData->size() : 0);
    }

    // HTML sonuc sayfasi
    std::string escName;
    HtmlEscape(fileName, escName);
    std::string escReport;
    HtmlEscape(rep.text, escReport);

    std::string html;
    html.reserve(escReport.size() + 2048);
    html += "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\">";
    html += "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">";
    html += "<title>DumperPro - Rapor: " + escName + "</title>";
    html += "<style>body{margin:0;font-family:ui-monospace,Consolas,monospace;background:#0a0f0d;color:#d4d4d8}"
            "header{border-bottom:1px solid #1f2937;padding:16px 24px;background:#0d1512;display:flex;gap:12px;align-items:center;flex-wrap:wrap}"
            "h1{margin:0;font-size:18px;color:#34d399}"
            "a{color:#34d399;font-size:13px;text-decoration:none;border:1px solid #1f4037;padding:6px 12px;border-radius:8px}"
            "pre{margin:20px;padding:16px;background:#0a0f0d;border:1px solid #1f2937;border-radius:10px;"
            "font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word;color:#a7f3d0;"
            "max-height:75vh;overflow:auto}</style></head><body>";
    html += "<header><h1>" + escName + "</h1><a href=\"/\">Yeni yukleme</a></header>";
    html += "<pre>" + escReport + "</pre></body></html>";
    return html;
}

// ---------------------------------------------------------------------------
// GET /api/processes[?deep=1] - canli proses listesi (motor ipuclari + JSON)
// ---------------------------------------------------------------------------
void HttpServer::HandleProcesses(u64 sock, bool deep) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::vector<ProcessListEntry> procs = ListLiveProcesses(deep);

    std::string js;
    js.reserve(256 + procs.size() * 96);
    js += "{\"format\":\"dumperpro-processes\",\"version\":1,\"deep\":";
    js += (deep ? "true" : "false");
    js += ",\"count\":";
    js += std::to_string(procs.size());
    js += ",\"processes\":[";
    for (size_t i = 0; i < procs.size(); i++) {
        const ProcessListEntry& e = procs[i];
        js += i ? ",\n{" : "\n{";
        js += "\"pid\":" + std::to_string(e.pid);
        js += ",\"name\":\"" + JsonEscape(e.name) + "\"";
        js += ",\"modules\":" + std::to_string(e.moduleCount);
        js += ",\"hint\":\"" + JsonEscape(e.hint) + "\"";
        js += ",\"detail\":\"" + JsonEscape(e.hintDetail) + "\"";
        js += e.attachable ? ",\"attachable\":true" : ",\"attachable\":false";
        js += e.deep ? ",\"deep\":true}" : ",\"deep\":false}";
    }
    js += "\n]}";
    SendResponse(s, "200 OK", "application/json; charset=utf-8", js);
}

// ---------------------------------------------------------------------------
// POST /api/dump - canli dump tetikleme (0.5.2)
// Govde: {"pid":N, "module":"...", "noSdk":bool, "metadata":"..."}
// DumperPro.exe kendini --pid ile subprocess olarak yeniden baslatir (self-
// spawn); UE hattinin TAMAMI (GNames/GObjects/SDK/result.json) ayni kod yoluyla
// kosar. Sonuc: exit code + stdout logu + result.json icerigi.
// ---------------------------------------------------------------------------
void HttpServer::HandleDump(u64 sock, const std::vector<u8>& body) {
    SocketT s = (SocketT)(intptr_t)sock;
#ifndef _WIN32
    (void)body;
    SendResponse(s, "400 Bad Request", "application/json; charset=utf-8",
                 "{\"ok\":false,\"error\":\"canli proses dump yalnizca Windows yapida desteklenir (--pid Win32 API)\"}");
#else
    const std::string bodyStr(reinterpret_cast<const char*>(body.data()), body.size());
    const long pid = ExtractJsonNumber(bodyStr, "pid");
    if (pid <= 0) {
        SendResponse(s, "400 Bad Request", "application/json; charset=utf-8",
                     "{\"ok\":false,\"error\":\"pid eksik veya gecersiz\"}");
        return;
    }
    const std::string module   = ExtractJsonString(bodyStr, "module");
    const std::string metadata = ExtractJsonString(bodyStr, "metadata");
    const bool noSdk = ExtractJsonBool(bodyStr, "noSdk");
    if (module.find('"') != std::string::npos || metadata.find('"') != std::string::npos) {
        SendResponse(s, "400 Bad Request", "application/json; charset=utf-8",
                     "{\"ok\":false,\"error\":\"module/metadata alaninda tirnak olamaz\"}");
        return;
    }

    // kendi exe yolu + cikti klasoru: DumperPro_Out/serve/live_<stamp>_pid<N>
    wchar_t exePathW[1024] = {};
    GetModuleFileNameW(nullptr, exePathW, 1024);
    const fs::path exePath(exePathW);

    const std::string pidStr = std::to_string(pid);
    std::time_t t = std::time(nullptr);
    std::tm tmv;
    localtime_s(&tmv, &t);
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tmv);
    const fs::path outDir = outDir_ / (std::string("live_") + stamp + "_pid" + pidStr);
    std::error_code ec;
    fs::create_directories(outDir, ec);

    // komut satiri: ayni UE hatti --json ile (result.json + functions.json her zaman)
    std::string cmd = "\"" + exePath.string() + "\" --pid " + pidStr +
                      " --json --out \"" + outDir.string() + "\"";
    if (!module.empty())   cmd += " --module \"" + module + "\"";
    if (noSdk)             cmd += " --no-sdk";
    if (!metadata.empty()) cmd += " --metadata \"" + metadata + "\"";

    std::string log;
    DWORD exitCode = (DWORD)-1;
    const bool spawned = SpawnSelfCapture(cmd, log, 600000, exitCode); // 10 dk tavan

    // result.json oku (varsa yanita gom)
    std::string resultJson;
    {
        std::ifstream rf(outDir / "result.json", std::ios::binary);
        if (rf.good()) {
            std::stringstream ss;
            ss << rf.rdbuf();
            resultJson = ss.str();
        }
    }

    std::string js = "{\"ok\":";
    js += (spawned && exitCode == 0) ? "true" : "false";
    js += spawned ? ",\"exitCode\":" + std::to_string((unsigned long)exitCode)
                  : ",\"error\":\"process olusturulamadi (CreateProcessA)\"";
    js += ",\"outDir\":\"" + JsonEscape(outDir.string()) + "\"";
    js += ",\"cmd\":\"" + JsonEscape(cmd) + "\"";
    js += ",\"result\":";
    js += resultJson.empty() ? "null" : resultJson;
    js += ",\"log\":\"" + JsonEscape(log) + "\"";
    js += "}";
    SendResponse(s, "200 OK", "application/json; charset=utf-8", js);
#endif
}

// ---------------------------------------------------------------------------
// POST /api/hex/open - hex oturumu ac (dosya | canli proses[Windows])
// Govde: {"path":"..."} veya {"pid":N,"module":"...","write":bool}
// Tek oturum modeli: yeni acilis eski oturumu kapatir; kalicilik yok.
// Dosya boyutu kHexMaxFile (256 MiB) ile sinirlidir. Canli mod yalnizca Windows
// derlemelerinde ProcessReader + HexTool::OpenLive ile acilir; diger
// derlemelerde /api/dump ile ayni usluple 400 doner.
// ---------------------------------------------------------------------------
void HttpServer::HandleHexOpen(u64 sock, const std::vector<u8>& body) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::string bodyStr(reinterpret_cast<const char*>(body.data()), body.size());
    const std::string path   = str::Trim(ExtractJsonString(bodyStr, "path"));
    const long pidNum        = ExtractJsonNumber(bodyStr, "pid");
    const std::string module = str::Trim(ExtractJsonString(bodyStr, "module"));
    const bool writeReq      = ExtractJsonBool(bodyStr, "write");

    if (!path.empty() && pidNum > 0) {
        SendJsonError(s, "400 Bad Request", "\"path\" ve \"pid\" ayni anda kullanilamaz");
        return;
    }
    if (path.empty() && pidNum <= 0) {
        SendJsonError(s, "400 Bad Request",
                      "\"path\" (dosya) veya \"pid\" (canli, Windows) gerekli");
        return;
    }

    // ---- dosya oturumu (tum platformlarda tam destek) ----
    if (!path.empty()) {
        std::error_code ec;
        if (!fs::exists(path, ec) || ec) {
            SendJsonError(s, "400 Bad Request", "dosya bulunamadi: " + path);
            return;
        }
        const u64 sz = fs::file_size(path, ec);
        if (ec) {
            SendJsonError(s, "400 Bad Request", "dosya boyutu okunamadi: " + path);
            return;
        }
        if (sz > kHexMaxFile) {
            SendJsonError(s, "400 Bad Request",
                          "dosya hex oturumu icin cok buyuk (" + HumanSize(sz) +
                          "); limit " + HumanSize(kHexMaxFile));
            return;
        }
        auto hx = HexTool::OpenFile(path);
        if (!hx || !hx->OK()) {
            SendJsonError(s, "400 Bad Request",
                          "hex kaynagi acilamadi: " + (hx ? hx->LastError() : std::string("?")));
            return;
        }
        std::string js;
        {
            std::lock_guard<std::mutex> lk(hexMutex_);
            hex_.tool = std::move(hx);          // onceki oturumu kapatir (tek oturum)
            hex_.live = false;
            hex_.writeEnabled = false;
            hex_.pid = 0;
            hex_.module = hex_.tool->Label();   // dosya oturumunda modul = dosya adi
            const std::string label = hex_.module;
            const u64 base = hex_.tool->BaseAddr();
            const size_t size = hex_.tool->Size();
            js = "{\"ok\":true,\"kind\":\"file\",\"base\":\"" + Hex(base) + "\"";
            js += ",\"size\":" + std::to_string(size);
            js += ",\"module\":\"" + JsonEscape(label) + "\"";
            js += "}";
        }
        SendResponse(s, "200 OK", "application/json; charset=utf-8", js);
        return;
    }

    // ---- canli oturum (yalnizca Windows) ----
#ifndef _WIN32
    (void)module;
    (void)writeReq;
    SendJsonError(s, "400 Bad Request",
                  "canli hex yalnizca Windows derlemelerinde kullanilabilir");
#else
    if (pidNum > 0x7FFFFFFFl) {
        SendJsonError(s, "400 Bad Request", "gecersiz pid");
        return;
    }
    auto reader = CreateProcessReader("", (u32)pidNum, false);
    if (!reader || !reader->IsOK()) {
        SendJsonError(s, "400 Bad Request",
                      "proses acilamadi: " + (reader ? reader->LastError() : std::string("?")));
        return;
    }
    const std::vector<ModuleInfo> mods = reader->Modules();
    if (mods.empty()) {
        SendJsonError(s, "400 Bad Request",
                      "hedef prosesde modul bulunamadi (pid " + std::to_string(pidNum) + ")");
        return;
    }
    ModuleInfo mod = mods.front(); // modul verilmediyse ana modul (RunHexMode ile ayni secim)
    if (!module.empty()) {
        bool found = false;
        const std::string want = str::Lower(module);
        for (const ModuleInfo& m : mods) {
            if (str::Contains(str::Lower(m.name), want)) { mod = m; found = true; break; }
        }
        if (!found) {
            SendJsonError(s, "400 Bad Request", "modul bulunamadi: " + module);
            return;
        }
    }
    auto hx = HexTool::OpenLive(*reader, mod);
    if (!hx || !hx->OK()) {
        SendJsonError(s, "400 Bad Request",
                      "hex kaynagi acilamadi: " + (hx ? hx->LastError() : std::string("?")));
        return;
    }
    std::string js;
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        hex_.tool = std::move(hx);              // onceki oturumu kapatir
        hex_.reader = std::move(reader);        // canli yama (Write) icin canli kalsin
        hex_.live = true;
        hex_.writeEnabled = writeReq;           // yalnizca acilista write:true ise yama yazar
        hex_.pid = (u32)pidNum;
        hex_.module = mod.name;
        js = "{\"ok\":true,\"kind\":\"live\",\"base\":\"" + Hex(hex_.tool->BaseAddr()) + "\"";
        js += ",\"size\":" + std::to_string(hex_.tool->Size());
        js += ",\"module\":\"" + JsonEscape(hex_.module) + "\"";
        js += ",\"pid\":" + std::to_string(hex_.pid);
        js += ",\"write\":"; js += hex_.writeEnabled ? "true" : "false";
        js += "}";
    }
    SendResponse(s, "200 OK", "application/json; charset=utf-8", js);
#endif
}

// ---------------------------------------------------------------------------
// GET /api/hex/view?addr=0x1000&rows=16 - hex+ascii gorunum (JSON satirlari)
// HexTool::RenderHex ciktisi yeniden kullanilir; addr oturum araliginda olmak
// zorundadir, satir listesi oturum sonunda kesilir (truncated).
// ---------------------------------------------------------------------------
void HttpServer::HandleHexView(u64 sock, const std::string& query) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::string addrStr = str::Trim(QueryParam(query, "addr"));
    const std::string rowsStr = str::Trim(QueryParam(query, "rows"));

    u64 addr = 0; // addr verilmezse oturum basi
    if (!addrStr.empty() && !str::ParseU64(addrStr, addr)) {
        SendJsonError(s, "400 Bad Request", "gecersiz addr: " + addrStr);
        return;
    }
    int rows = 16;
    if (!rowsStr.empty()) {
        rows = std::atoi(rowsStr.c_str());
        if (rows <= 0) {
            SendJsonError(s, "400 Bad Request", "gecersiz rows (1.." +
                          std::to_string(kHexMaxRows) + "): " + rowsStr);
            return;
        }
    }
    if (rows > (int)kHexMaxRows) rows = (int)kHexMaxRows;

    std::string js, err;
    std::string status = "200 OK";
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        if (!hex_.tool) {
            status = "404 Not Found";
            err = kHexNoSession;
        } else {
            HexTool* hx = hex_.tool.get();
            const u64 base = hx->BaseAddr();
            const size_t size = hx->Size();
            if (addr < base || (size_t)(addr - base) >= size) {
                status = "400 Bad Request";
                err = "adres oturum araligi disinda (base=" + Hex(base) +
                      ", boyut=" + std::to_string(size) + " bayt)";
            } else {
                const u64 off = addr - base;
                const u64 want = (u64)rows * 16;
                const bool truncated = off + want > (u64)size;
                const std::string dump = hx->RenderHex(off, (size_t)rows);
                js = "{\"ok\":true,\"addr\":\"" + Hex(addr) + "\",\"rows\":[";
                bool first = true;
                size_t start = 0;
                while (start < dump.size()) {
                    const size_t end = dump.find('\n', start);
                    const std::string line = dump.substr(start, end == std::string::npos
                                                              ? std::string::npos : end - start);
                    start = (end == std::string::npos) ? dump.size() : end + 1;
                    std::string va, hexRow, ascii;
                    if (!ParseHexDumpLine(line, va, hexRow, ascii)) continue;
                    if (!first) js += ",";
                    first = false;
                    js += "{\"va\":\"" + va + "\",\"hex\":\"" + hexRow +
                          "\",\"ascii\":\"" + JsonEscape(ascii) + "\"}";
                }
                js += "],\"truncated\":";
                js += truncated ? "true" : "false";
                js += "}";
            }
        }
    }
    if (!err.empty()) SendJsonError(s, status, err);
    else SendResponse(s, status, "application/json; charset=utf-8", js);
}

// ---------------------------------------------------------------------------
// GET /api/hex/search?q=text:...&limit=50 - HexTool::ParseQuery semantigi
// (AOB / jokerli AOB / text: / text16: / f32: / i32: / u64: / str: / vec3: ...)
// total: bulunan eslesme sayisi (kHexScanCap ile sinirli alt sinir),
// truncated: donen isabet listesi 'limit' ile kesildi mi.
// ---------------------------------------------------------------------------
void HttpServer::HandleHexSearch(u64 sock, const std::string& query) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::string q = str::Trim(QueryParam(query, "q"));
    const std::string limStr = str::Trim(QueryParam(query, "limit"));

    if (q.empty()) {
        SendJsonError(s, "400 Bad Request",
                      "\"q\" gerekli (orn: text:selam / 48 8B 05 ?? ?? / f32:3.14 / text16:selam)");
        return;
    }
    size_t limit = 50;
    if (!limStr.empty()) {
        limit = (size_t)strtoul(limStr.c_str(), nullptr, 10);
        if (limit == 0) {
            SendJsonError(s, "400 Bad Request",
                          "gecersiz limit (1.." + std::to_string(kHexMaxHits) + "): " + limStr);
            return;
        }
        if (limit > kHexMaxHits) limit = kHexMaxHits;
    }
    std::vector<u8> bytes;
    std::vector<bool> wild;
    std::string qerr;
    if (!HexTool::ParseQuery(q, bytes, wild, qerr)) {
        SendJsonError(s, "400 Bad Request", "sorgu cozulemedi: " + qerr);
        return;
    }

    std::string js, err;
    std::string status = "200 OK";
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        if (!hex_.tool) {
            status = "404 Not Found";
            err = kHexNoSession;
        } else {
            // toplam eslesmeyi raporlamak icin genis tarama (kHexScanCap);
            // donen isabet listesi 'limit' ile sinirli kalir
            std::vector<HexSearchHit> hits = hex_.tool->Search(bytes, wild, kHexScanCap);
            const size_t total = hits.size();
            const bool truncated = total > limit;
            if (truncated) hits.resize(limit);
            js = "{\"ok\":true,\"hits\":[";
            bool first = true;
            for (const HexSearchHit& h : hits) {
                if (!first) js += ",";
                first = false;
                js += "{\"va\":\"" + Hex(h.addr) + "\",\"preview\":\"" +
                      JsonEscape(HexHitPreview(*hex_.tool, h.offset)) + "\"}";
            }
            js += "],\"total\":" + std::to_string(total);
            js += ",\"truncated\":";
            js += truncated ? "true" : "false";
            js += "}";
        }
    }
    if (!err.empty()) SendJsonError(s, status, err);
    else SendResponse(s, status, "application/json; charset=utf-8", js);
}

// ---------------------------------------------------------------------------
// POST /api/hex/patch - {"addr":"0x..","bytes":"90 E9 CC","apply":bool}
// Dosya oturumu: yama yalnizca oturum bellegine uygulanir (kaynak dosya DISKTE
// degismez; /api/hex/save ile yamali kopya yazilir).
// Canli oturum: yama aninda hedef prosese yalnizca body "apply":true ISE ve
// oturum acilisinde "write":true ISE uygulanir; aksi halde 403.
// ---------------------------------------------------------------------------
void HttpServer::HandleHexPatch(u64 sock, const std::vector<u8>& body) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::string bodyStr(reinterpret_cast<const char*>(body.data()), body.size());

    // addr: string ("0x1000") ya da bare sayi (4096) kabul edilir
    u64 addr = 0;
    {
        const std::string addrStr = str::Trim(ExtractJsonString(bodyStr, "addr"));
        bool okAddr = false;
        if (!addrStr.empty()) {
            okAddr = str::ParseU64(addrStr, addr);
        } else {
            const std::string pat = "\"addr\"";
            const size_t k = bodyStr.find(pat);
            if (k != std::string::npos) {
                const size_t colon = bodyStr.find(':', k + pat.size());
                if (colon != std::string::npos) {
                    const size_t comma = bodyStr.find(',', colon);
                    const std::string raw = str::Trim(bodyStr.substr(colon + 1,
                        comma == std::string::npos ? std::string::npos : comma - colon - 1));
                    okAddr = str::ParseU64(raw, addr);
                }
            }
        }
        if (!okAddr) {
            SendJsonError(s, "400 Bad Request", "\"addr\" eksik veya gecersiz");
            return;
        }
    }

    std::vector<u8> patchBytes;
    std::string perr;
    if (!ParseHexPairs(ExtractJsonString(bodyStr, "bytes"), patchBytes, perr)) {
        SendJsonError(s, "400 Bad Request", "yama baytlari gecersiz: " + perr);
        return;
    }
    const bool apply = ExtractJsonBool(bodyStr, "apply");

    std::string js, err;
    std::string status = "200 OK";
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        if (!hex_.tool) {
            status = "404 Not Found";
            err = kHexNoSession;
        } else {
            HexTool* hx = hex_.tool.get();
            const u64 base = hx->BaseAddr();
            if (addr < base || (size_t)(addr - base) >= hx->Size()) {
                status = "400 Bad Request";
                err = "adres oturum araligi disinda (base=" + Hex(base) +
                      ", boyut=" + std::to_string(hx->Size()) + " bayt)";
            } else if (hex_.live && apply && !hex_.writeEnabled) {
                status = "403 Forbidden";
                err = "yazma kapali; /api/hex/open cagrisinda \"write\":true gerekli";
            } else if (!hx->Patch(addr - base, patchBytes, perr)) {
                status = "400 Bad Request";
                err = "yama reddedildi: " + perr;
            } else {
#ifdef _WIN32
                if (hex_.live && apply) {
                    // oturum write:true ile acildi; yama buffer'a uygulandi, simdi
                    // hedef prosese aninda yaz (IMemoryReader::Write)
                    if (!hex_.reader ||
                        !hex_.reader->Write(base + (addr - base), patchBytes.data(), patchBytes.size())) {
                        status = "500 Internal Server Error";
                        err = "canli yama yazilamadi" +
                              std::string(hex_.reader ? (": " + hex_.reader->LastError()) : "");
                    }
                }
#endif
                if (status == "200 OK") {
                    js = "{\"ok\":true,\"addr\":\"" + Hex(addr) + "\",\"len\":" +
                         std::to_string(patchBytes.size()) + "}";
                }
            }
        }
    }
    if (!err.empty()) SendJsonError(s, status, err);
    else SendResponse(s, status, "application/json; charset=utf-8", js);
}

// ---------------------------------------------------------------------------
// POST /api/hex/save - yamali kopyayi YENI dosyaya yazar (--hex-save semantigi)
// Yalnizca dosya oturumu; canli oturum 400. Yol kurallari: bos / mevcut klasor
// ve parent traversal ("..") reddedilir. Kaynak dosya diskte hic degismez.
// ---------------------------------------------------------------------------
void HttpServer::HandleHexSave(u64 sock, const std::vector<u8>& body) {
    SocketT s = (SocketT)(intptr_t)sock;
    const std::string bodyStr(reinterpret_cast<const char*>(body.data()), body.size());
    const std::string pathStr = str::Trim(ExtractJsonString(bodyStr, "path"));

    std::string js, err;
    std::string status = "200 OK";
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        if (!hex_.tool) {
            status = "404 Not Found";
            err = kHexNoSession;
        } else if (hex_.live) {
            status = "400 Bad Request";
            err = "canli oturum dosyaya kaydedilemez; yamalar proses bellegine uygulanir (patch apply:true)";
        } else if (pathStr.empty()) {
            status = "400 Bad Request";
            err = "\"path\" gerekli (yamali kopya hedefi)";
        } else {
            const fs::path out(pathStr);
            bool traversal = false;
            for (const fs::path& part : out) {
                if (part == "..") { traversal = true; break; }
            }
            std::error_code ec;
            if (traversal) {
                status = "400 Bad Request";
                err = "gecersiz kaydetme yolu: '..' iceren yollar reddedilir";
            } else if (fs::is_directory(out, ec)) {
                status = "400 Bad Request";
                err = "hedef bir klasor; dosya adi verin: " + pathStr;
            } else {
                std::string serr;
                if (hex_.tool->SaveToFile(out, serr)) {
                    js = "{\"ok\":true,\"path\":\"" + JsonEscape(pathStr) +
                         "\",\"bytes\":" + std::to_string(hex_.tool->Size()) + "}";
                } else {
                    status = "400 Bad Request";
                    err = "kaydetme basarisiz: " + serr;
                }
            }
        }
    }
    if (!err.empty()) SendJsonError(s, status, err);
    else SendResponse(s, status, "application/json; charset=utf-8", js);
}

// ---------------------------------------------------------------------------
// POST /api/hex/close - aktif oturumu kapatir (tek oturum; kalicilik yok)
// ---------------------------------------------------------------------------
void HttpServer::HandleHexClose(u64 sock) {
    SocketT s = (SocketT)(intptr_t)sock;
    std::string js, err;
    std::string status = "200 OK";
    {
        std::lock_guard<std::mutex> lk(hexMutex_);
        if (!hex_.tool) {
            status = "404 Not Found";
            err = kHexNoSession;
        } else {
            hex_.tool.reset();     // HexTool burada serbest birakilir (dangling yok)
            hex_ = HexSession{};   // oturum durumunu sifirla
            js = "{\"ok\":true}";
        }
    }
    if (!err.empty()) SendJsonError(s, status, err);
    else SendResponse(s, status, "application/json; charset=utf-8", js);
}

} // namespace dumper
