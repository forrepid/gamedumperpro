// ============================================================================
// DumperPro - HttpServer.h
//
// DumperPro.exe --serve [port]
//
// "Online dosya yukleme" modu: arac yerel bir web sunucusu baslatir,
// tarayicidan http://127.0.0.1:<port> acilir, exe/dll/apk/so/dex dosyalari
// surukle-birak ile yuklenir ve aninda statik analiz edilir.
//
// - Tamamen kendi kendine yeterli (herhangi bir kutuphane yok):
//     * portable TCP soket katmani (WinSock2 / POSIX)
//     * minimal HTTP/1.0-1.1 istek cozumleme (GET / POST)
//     * multipart/form-data dosya yukleme (RFC 7578) + raw octet-stream
// - Analiz StaticAnalyzer ile yapilir (PE/ELF/DEX/ZIP-APK).
// - Canli hedefler (0.5.2):
//     GET  /api/processes         -> calisan prosesler + motor ipuclari (JSON)
//     GET  /api/processes?deep=1  -> UE surumunu bellekten dogrula
//     POST /api/dump              -> {"pid":N,"module":"...","noSdk":bool,
//                                   "metadata":"..."} -> DumperPro.exe kendini
//                                   --pid ile yeniden baslatir (self-spawn),
//                                   UE/IL2CPP dump hattini kosar ve result.json
//                                   (artifacts ile) JSON olarak doner.
// - Hex Duzenleyici (roadmap 2.1): TEK aktif hex oturumu (dosya VEYA canli
//     proses[Windows]) uzerinde tarayici tabanli hex edit:
//     POST /api/hex/open   -> {"path":"..."} | {"pid":N,"module":"...",
//                             "write":bool} -> oturum ac (eskiyi kapatir)
//     GET  /api/hex/view   -> ?addr=0x1000&rows=16 (JSON hex+ascii satirlari)
//     GET  /api/hex/search -> ?q=text:...&limit=50 (ParseQuery semantigi)
//     POST /api/hex/patch  -> {"addr":"0x..","bytes":"90 E9","apply":bool}
//     POST /api/hex/save   -> {"path":"..."} yamali kopya (yalnizca dosya modu)
//     POST /api/hex/close  -> oturumu kapat
// - Panel + Cagri Grafigi (A-5 / roadmap C ilk adim):
//     GET  /dashboard      -> ozet kartlari (result.json minimal tarama) + cikti
//                             dosya listesi (mtime sirali; Goruntule/Indir)
//     GET  /graph          -> en yeni callgraph.json'u TEK gomulu HTML sayfasi
//                             olarak doner (vanilla JS + inline SVG, CDN yok)
//     GET  /out/<yol>?dl=1 -> serve koku altindaki cikti dosyasini goster/indir
// - Rapor DumperPro_Out/serve/ altina kaydedilir.
//
// Guvenlik notlari:
//   - Varsayilan baglama adresi 127.0.0.1'dir (harici erisim yok).
//   - Yukleme boyutu limiti 512 MiB'dir; istek govdesi disk disi
//     tamponda tutulup islenir (LFS/yazma yok).
//   - Bu sunucu halka acik bir servis DEGILDIR; yalnizca yerel analiz icin.
// ============================================================================
#pragma once
#include "../framework.h"

namespace dumper {

class HexTool;        // hex/HexTool.h - hex oturum uyesi (tanim .cpp tarafinda)
class IMemoryReader;  // core/MemoryReader.h - canli yama okuyucusu (Windows)

class HttpServer {
public:
    explicit HttpServer(u16 port = 8420, const fs::path& outDir = "DumperPro_Out/serve");
    ~HttpServer();  // unique_ptr<HexTool> uyesi icin .cpp'te tanimlanir (incomplete tip)

    bool Start();  // binds + listens; false on error (LastError)
    void Run();    // blocking accept loop (Ctrl+C ile kesilir)
    std::string LastError() const { return lastErr_; }

private:
    void HandleClient(u64 socket);
    std::string HandleUpload(const std::vector<u8>& body, const std::string& contentType,
                             const std::string& fileName, size_t bodyOffset, size_t bodyLen);
    void HandleProcesses(u64 socket, bool deep);            // GET /api/processes
    void HandleDump(u64 socket, const std::vector<u8>& body); // POST /api/dump

    // ---- Panel + Cagri Grafigi (A-5 / roadmap C ilk adim) ----
    void HandleDashboard(u64 socket);                  // GET /dashboard
    void HandleGraph(u64 socket);                      // GET /graph
    void HandleOutFile(u64 socket, const std::string& rel, bool download); // GET /out/<yol>

    // ---- Hex Duzenleyici (roadmap 2.1) ----
    // TEK aktif hex oturumu; tum erisim hexMutex_ ile korunur. Yeni /api/hex/open
    // eski oturumu kapatir; kalicilik yok (close ile durum sifirlanir).
    struct HexSession {
        std::unique_ptr<HexTool> tool;          // view / search / patch / save
#ifdef _WIN32
        std::unique_ptr<IMemoryReader> reader;  // canli yama (Write) icin yasayan okuyucu
#endif
        bool live = false;                      // dosya(false) | canli proses(true)
        bool writeEnabled = false;              // canli: open "write":true ile acildi mi
        u32 pid = 0;
        std::string module;                     // canli: modul adi | dosya: dosya adi
    };
    void HandleHexOpen(u64 socket, const std::vector<u8>& body);   // POST /api/hex/open
    void HandleHexView(u64 socket, const std::string& query);      // GET /api/hex/view
    void HandleHexSearch(u64 socket, const std::string& query);    // GET /api/hex/search
    void HandleHexPatch(u64 socket, const std::vector<u8>& body);  // POST /api/hex/patch
    void HandleHexSave(u64 socket, const std::vector<u8>& body);   // POST /api/hex/save
    void HandleHexClose(u64 socket);                               // POST /api/hex/close

    u16 port_;
    fs::path outDir_;
    std::string lastErr_;
    HexSession hex_;
    std::mutex hexMutex_;
};

} // namespace dumper
