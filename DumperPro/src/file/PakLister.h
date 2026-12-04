// ============================================================================
// DumperPro - PakLister.h
//
// UE paket konteynerleri icin YALNIZCA ICERIK LISTELEME (FModel hizasi;
// asset acma/cozme kapsam disi - RESEARCH.md bolum 5 / roadmap 2.3):
//   .pak  (FPakInfo footer + v8 klasik index + v10/v11 primary index +
//          directory index + encoded/non-encoded FPakEntry)
//   .utoc (IoStore Zen TOC: header + chunk id/offset tablolari +
//          directory index agaci)
//
// Format referanslari (CUE4Parse/FModel + AOSP/UE kaynaklari ile dogrulandi):
//   - FPakInfo: magic 0x5A6F12E1; footer alani sirasi (v7+): GUID(16) ->
//     EncryptedIndex(1) -> Magic(4) -> Version(4) -> IndexOffset(8) ->
//     IndexSize(8) -> IndexHash(20); v8+ compression adlari 32 bayt/ad;
//     v9'da +1 frozen bayt. Aday footer boylari: 61/93/125/157/189/221/222/
//     225/262 (v3-6: 44; v1-2: 24 - hash'siz eski akis).
//   - v10+ primary index: mount FString -> fileCount -> PathHashSeed(8 skip)
//     -> HasPathHashIndex(1) -> 36 skip -> HasDirectoryIndex(1) ->
//     DirectoryIndexOffset(8) -> DirectoryIndexSize(8) -> 20 skip ->
//     EncodedPakEntriesSize(4) -> encoded blob -> FilesNum(4) -> tam
//     FPakEntry'ler (non-encoded).
//   - Encoded FPakEntry (UE FPakFile::DecodePakEntry): bitfield u32:
//     [0-5] blockSize/2048 (0x3f -> ayrac u32), [22] encrypted, [23-28]
//     compression index, [29] size32, [30] uncompSize32, [31] offset32;
//     alan sirasi: [blockSize u32] -> Offset(u32/i64) -> UncompSize(u32/i64)
//     -> CompSize(u32/i64, yalniz compressed).
//   - .utoc: magic "-==--==--==--==-"(16), header 144 bayt, ChunkId 12 bayt,
//     OffsetAndLength 10 bayt (5+5 big-endian kisaltilmis u64), compression
//     block entry 12 bayt, IV 12 bayt; directory index: dirs 16 bayt +
//     files 12 bayt (UserData -> ChunkIds indeksi) + string tablo.
//   - Index/directory sifreleme: pak index AES-128-ECB (UE FAES); utoc
//     EIoEncryptionMethod: None/AES(ECB)/AES_CTR (IV12 + BE32 sayac).
//
// Yayin kurallari:
//   - Sifreli index ve anahtar yoksa: footer metasi raporlanir, kayit sayisi
//     "bilinmiyor" etiketi + Liste YAZILMAZ (sessiz bozuk cikti YOK).
//   - Tum okumalar sinir kontrollu; bozuk index kismi rapor + hata uretir.
// ============================================================================

#pragma once
#include "../framework.h"

namespace dumper {

// --- .pak ---
struct PakFooter {
    bool valid = false;
    u32 version = 0;                    // 1..15
    u64 indexOffset = 0;                // v10+: path hash index; v9-: klasik index
    u64 indexSize = 0;
    std::string indexHashHex;           // 40 hex
    bool encryptedIndex = false;        // v7+
    std::string encryptionKeyGuid;      // 32 hex (v7+)
    bool indexFrozen = false;           // yalniz v9
    std::string pakchunkIndexNote;      // v14+: trailer pakchunk index notu
    std::vector<std::string> compressionMethods;  // v8-: sabit liste; v8+: footer adlari
    int footerSize = 0;                 // eslesen aday boyut
    int compMethodCount = 0;            // v8+ eslesen ad sayisi
};

struct PakEntryInfo {
    std::string path;
    u64 offset = 0;             // veri baslangici (FPakEntry kaydi dahil)
    u64 compressedSize = 0;
    u64 uncompressedSize = 0;
    std::string compression;    // method adi ("None","Zlib","Oodle",...)
    bool encrypted = false;
    bool deleted = false;
};

struct PakInfo {
    bool valid = false;
    std::string lastError;
    PakFooter footer;
    std::string mountPoint;
    u32 fileCount = 0;              // primary/klasik index'ten
    u32 entryCount = 0;             // directory index'ten (yol bilinen kayitlar)
    u32 entriesTotal = 0;           // directory index'teki toplam dosya kaydi
    u32 encryptedFileCount = 0;
    bool indexEncrypted = false;    // index sifreli mi (footer + okuma sonucu)
    bool keyUsed = false;           // index AES ile cozuldu mu
    bool listedOk = false;          // yol listesi uretildi mi
    std::vector<PakEntryInfo> entries;   // cap'li (PakLister::kEntryCap)
    u64 fileSize = 0;
};

// --- .utoc (IoStore Zen TOC) ---
struct UtocHeader {
    bool valid = false;
    u32 version = 0;                        // EIoStoreTocVersion (1..10)
    std::string versionName;                // "Initial","DirectoryIndex",...
    u32 tocHeaderSize = 0;
    u32 tocEntryCount = 0;
    u32 compressedBlockEntryCount = 0;
    u32 compressionMethodNameCount = 0;
    u32 compressionMethodNameLength = 0;
    u32 compressionBlockSize = 0;
    u32 directoryIndexSize = 0;
    u32 partitionCount = 0;
    u64 partitionSize = 0;
    std::string containerId;                // 16 hex
    std::string encryptionKeyGuid;          // 32 hex
    bool compressed = false;                // ContainerFlags bitleri
    bool encrypted = false;
    bool signedToc = false;
    bool indexed = false;
    std::string encryptionMethod;           // "None" | "AES (ECB)" | "AES_CTR"
    std::vector<std::string> compressionMethods;  // + "None" onu
};

struct UtocFileInfo {
    std::string path;
    u64 offset = 0;             // .ucas icindeki offset
    u64 length = 0;             // .ucas icinde saklanan uzunluk
    std::string chunkType;      // "ExportBundleData"(uasset/umap),"BulkData"(ubulk),...
};

struct UtocInfo {
    bool valid = false;
    std::string lastError;
    UtocHeader header;
    u32 chunkCount = 0;                 // TocEntryCount
    std::vector<std::string> chunks;    // cap'li "0x0000000000000001 ExportBundleData"
    u32 fileCount = 0;                  // directory index dosya kayitlari
    bool dirIndexPresent = false;
    bool keyUsed = false;
    bool listedOk = false;
    std::vector<UtocFileInfo> files;    // cap'li (PakLister::kEntryCap)
    u64 fileSize = 0;
};

class PakLister {
public:
    static constexpr u32 kEntryCap = 1024;   // tam yol listesi cap'i
    static constexpr u32 kChunkCap = 256;    // utoc chunk ornek cap'i
    static constexpr size_t kMaxPakSize = 4ull * 1024 * 1024 * 1024;  // 4 GiB

    // aesKey: 16 bayt (AES-128) veya nullptr (sifreli index cozulmez)
    static bool ParsePak(const u8* data, size_t size, const u8* aesKey, PakInfo& out);
    static bool ParseUtoc(const u8* data, size_t size, const u8* aesKey, UtocInfo& out);

    // insan-okur rapor bloklari (StaticAnalyzer raporuna eklenir)
    static std::string BuildPakReport(const PakInfo& p, const std::string& fileName);
    static std::string BuildUtocReport(const UtocInfo& u, const std::string& fileName);

    // makine-okur JSON (packages.json + analysis_report.json "packages" blogu)
    static std::string BuildPakJson(const PakInfo& p, const std::string& fileName,
                                    size_t fileCap = 256);
    static std::string BuildUtocJson(const UtocInfo& u, const std::string& fileName,
                                     size_t fileCap = 256);

    // <stem>_packages.txt: kayit sayisi + ilk N yol (RESEARCH kapsam ciktisi)
    static std::string BuildPackagesTxt(const PakInfo& p, size_t lineCap = 512);
    static std::string BuildPackagesTxt(const UtocInfo& u, size_t lineCap = 512);

    // hex anahtar dizesi ("0x..." / 32 hex) -> 16 bayt; degilse false
    static bool ParseAesKeyHex(const std::string& hex, u8 out[16]);

    // sniff yardimcilari (UniFormat::SniffMagic kullanir)
    static bool LooksLikePak(const u8* data, size_t size);
    static bool LooksLikeUtoc(const u8* data, size_t size);
};

} // namespace dumper
