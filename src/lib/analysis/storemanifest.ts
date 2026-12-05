// ----------------------------------------------------------------------------
// DumperPro Online - Magaza manifestolari cozucu (Epic / Steam / GOG)
//
// Kapsam: Epic ikili chunked manifest (.manifest), Epic JSON manifest
// (.item / .cloudappmanifest), Epic BuildManifest.xml, Steam appmanifest .acf,
// Steam depotcache *.manifest (yuzeyel tanima) ve GOG Galaxy cache JSON'u.
//
// Kaynak/teyit: NotOfficer/EpicManifestParser (MIT) davranisi referans
// (UE FBuildPatchAppManifest / FManifestHeader / FManifestMeta / FChunkInfo /
// FFileManifest / FCustomField semantigi). Kod kopyalamasi yok; alan yuruyusu
// asagida belgelenmistir. Steam .acf icin vdf.ts parse fonksiyonu import
// edilir (bu dosya vdf.ts'i DEGISTIRMEZ). GOG Galaxy cache: topluluk
// gozlemleri (JSON oyun cache yapisi) uzerinden best-effort.
//
// Ikili manifest iki varyant:
//   1) MODERN  (magic u32 LE 0x44BEC00C) - EpicManifestParser 2.x ile eslesen
//      yerlesim:
//      Header : u32 magic | i32 HeaderSize | i32 DataSizeUncompressed |
//               i32 DataSizeCompressed | 20B SHA-1 | u8 StoredAs
//               (HeaderSize > 37 ise u32 FeatureLevel)
//               (FeatureLevel >= ChunkEncryptionSupport ise 16B secretId +
//                16B authTag) -> HeaderSize'a seek.
//      Veri   : StoredAs&1 ise zlib (node:zlib). Bolumler oz baslikli:
//               meta      = [i32 boyut][u8 ver] ...
//               chunkList = [i32 boyut][u8 ver][i32 count] + kolon siralisi
//                           (count x 16B guid, count x u64 hash, count x 20B
//                           sha1, count x u8 group, count x u32 window,
//                           count x i64 fileSize; ver>=1: count x 16B secretId,
//                           ver>=2: count x u32 compressedSize,
//                           ver>=3: count x 16B authTag)
//               fileList  = [i32 boyut][u8 ver][i32 count] + kolon siralisi
//                           (FString fileName, FString symlink, 20B sha1,
//                            u8 flags, FString[] installTags, parca basina
//                            [i32 boyut][16B guid][u32 offset][u32 size];
//                            ver>=1: i32 md5Bayragi (+16B), FString mime;
//                            ver>=2: 32B sha256)
//               customFld = [i32 boyut][u8 ver][i32 count] + (FString isim,
//                           FString deger) kolonlari
//               Meta govdesi (EManifestMetaVersion): u8 ver; ver>=0: u32
//               FeatureLevel, u8 bIsFileData, u32 AppID, FString AppName,
//               FString BuildVersion, FString LaunchExe, FString LaunchCommand,
//               FString[] PrereqIds, FString PrereqName, FString PrereqPath,
//               FString PrereqArgs; BuildId: ver>=1 FString (yoksa appid+meta
//               SHA1'in base64url'i - UE geriye uyumlu hesap); ver>=2:
//               FString UninstallActionPath/Args.
//   2) LEGACY  (ilk 3 bayt 0x44 0xAF 0x44, u32 LE 0x0044AF44) - eski UE
//      BuildPatchServices yerlesimi (best-effort):
//      Header : u32 magic | i32 HeaderSize | i32 DataSizeUncompressed |
//               i32 DataSizeCompressed | 20B SHA-1 | u8 StoredAs
//               (HeaderSize > 37 ise u8 FeatureLevel) -> HeaderSize'a seek.
//      Veri   : StoredAs&1 ise zlib. Bolum caplari YOK (eski format):
//               meta      : u32 FeatureLevel, u32 Notification, FString AppName,
//                           FString BuildVersion, FString LaunchCommand,
//                           FString AppNameOverride; FeatureLevel>=3 ise
//                           u32 BuildId (gorev tanimi; eski alan yuruyusunde
//                           emin olunamadi -> not).
//               chunkList : u32 count; kayit basina [12B guid][20B sha1]
//                           (FeatureLevel>=2 ise 32B sha256)[u32 group]
//                           [u32 windowSize][u64 fileSize]
//               fileList  : u32 count; kayit basina FString name,
//                           u32 symlinkCount(+FString'ler), 20B sha1, u8 flags,
//                           FString[] installTags, u32 partCount x [12B guid]
//                           [u32 offset][u32 size]
//               customFld : u32 count x [FString isim][FString deger]
//
// Notlar:
//  - FString: i32 boyut + utf8; negatif boyut = UTF-16LE (-boyut) karakter
//    sayisi; son bayt null ayirici (kopyalanmaz). VDF FString semantigi.
//  - Kapsamlar: files en fazla 500 (asimda not), dosya basina chunk part en
//    fazla 200k, JSON/XML/ACF metni ilk 8 MB. Asimda parse durmaz, not eklenir.
//  - fileCount/totalSize FileManifestList'ten hesaplanir (file size = chunk
//    part boyutlarinin toplami); chunkTotalSize = chunk fileSize toplami.
//  - cdnUrls ikili manifest icinde yoktur; CustomFields icindeki URL bicimli
//    degerlerden ve .item/.cloudappmanifest JSON'undaki CDN anahtarlarindan
//    toplanir.
//  - Steam depot manifest protobuf'tur (payload magic 0x71F61790); icerik
//    yuruyusu faz 2 icin kasten yapilmaz, sadece tanima + not.
//  - never-throw: her yol bilinen bir StoreManifestInfo dondurur; bozuk
//    girdiler valid:false + error ile raporlanir. strict TS, harici paket yok.
// ----------------------------------------------------------------------------

import crypto from "node:crypto";
import zlib from "node:zlib";

import { parseVdfText } from "./vdf";
import type { VdfNode } from "./vdf";

// ---------------------------------------------------------------------------
// tipler
// ---------------------------------------------------------------------------

export type StoreManifestKind =
  | "epic-manifest"
  | "epic-item"
  | "epic-xml"
  | "steam-acf"
  | "steam-depot-manifest"
  | "gog-galaxy"
  | null;

export interface StoreManifestFileEntry {
  name: string;
  size: number;
  hash?: string;
}

export interface StoreManifestInfo {
  kind: Exclude<StoreManifestKind, null>;
  valid: boolean;
  appName?: string;
  displayName?: string;
  buildVersion?: string;
  appOrDepotId?: string;
  /** dosya sayisi (binary: FileManifestList; gog: entries) */
  fileCount?: number;
  /** byte (binary: dosya boyutlari toplami; acf: SizeOnDisk; gog: entries) */
  totalSize?: number;
  chunkCount?: number;
  /** byte (chunk fileSize toplami = toplam indirme boyutu) */
  chunkTotalSize?: number;
  /** en fazla 500 kayit (asimda notes'a not) */
  files?: StoreManifestFileEntry[];
  /** Epic: custom fields / item-cloudappmanifest JSON CDN listesi; varsa */
  cdnUrls?: string[];
  /** custom fields / acf anahtar ozeti */
  fields?: Record<string, string>;
  notes: string[];
  error?: string;
}

// --- kapsam sabitleri -------------------------------------------------------

const MAX_FILES = 500;
const MAX_CHUNK_PARTS_PER_FILE = 200_000;
const MAX_TEXT_BYTES = 8 * 1024 * 1024;
const MAX_FIELDS = 256;
const MAX_CDN_URLS = 16;

// Epic bolum/deger etiketleri (EpicManifestParser enum karsiliklari)
const FL_STORED_AS_BINARY_DATA = 14; // EFeatureLevel.StoredAsBinaryData
const FL_CHUNK_ENCRYPTION_SUPPORT = 22; // EFeatureLevel.ChunkEncryptionSupport
const FL_MANIFEST_ENCRYPTION_SUPPORT = 24; // EFeatureLevel.ManifestEncryptionSupport

// ---------------------------------------------------------------------------
// bayt okuyucu (ic hata firlatabilir; API seviyesinde yakalanir)
// ---------------------------------------------------------------------------

class Reader {
  buf: Buffer;
  pos: number;
  limit: number;

  constructor(buf: Buffer, pos = 0, limit = buf.length) {
    this.buf = buf;
    this.pos = pos;
    this.limit = limit;
  }

  need(n: number, what: string): void {
    if (n < 0 || this.pos + n > this.limit) {
      throw new Error(`${what} dosya sinirlari disinda (pos=${this.pos}, gerek=${n}, kalan=${this.limit - this.pos})`);
    }
  }

  i32(what: string): number {
    this.need(4, what);
    const v = this.buf.readInt32LE(this.pos);
    this.pos += 4;
    return v;
  }

  u32(what: string): number {
    this.need(4, what);
    const v = this.buf.readUInt32LE(this.pos);
    this.pos += 4;
    return v;
  }

  u64(what: string): number {
    this.need(8, what);
    const v = this.buf.readBigUInt64LE(this.pos);
    this.pos += 8;
    // Number'a daraltma: oyun boyutlari 2^53'u gecmez; gecerse parse sonunda not.
    return Number(v);
  }

  i64(what: string): number {
    this.need(8, what);
    const v = this.buf.readBigInt64LE(this.pos);
    this.pos += 8;
    return Number(v);
  }

  u8(what: string): number {
    this.need(1, what);
    const v = this.buf[this.pos]!;
    this.pos += 1;
    return v;
  }

  bytes(n: number, what: string): Buffer {
    this.need(n, what);
    const v = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }

  /** FString: i32 boyut + utf8 (pozitif) / utf16le (negatif); null ayirici kesilir. */
  fString(what: string): string {
    const len = this.i32(`${what} uzunlugu`);
    if (len === 0) return "";
    if (len < 0) {
      const chars = -len;
      const raw = this.bytes(chars * 2, `${what} utf16 govdesi`);
      const cut = chars >= 1 ? (chars - 1) * 2 : 0;
      return raw.subarray(0, cut).toString("utf16le");
    }
    const raw = this.bytes(len, `${what} utf8 govdesi`);
    const cut = len >= 1 ? len - 1 : 0;
    return raw.subarray(0, cut).toString("utf8");
  }

  fStringArray(what: string): string[] {
    const count = this.u32(`${what} sayisi`);
    if (count < 0 || count > 100_000) throw new Error(`${what}: makul disi dizi uzunlugu ${count}`);
    const out: string[] = [];
    for (let i = 0; i < count; i++) out.push(this.fString(`${what}[${i}]`));
    return out;
  }

  skipTo(pos: number, what: string): void {
    if (pos < this.pos || pos > this.limit) throw new Error(`${what}: bolum sonu donuk (hedef=${pos}, limit=${this.limit})`);
    this.pos = pos;
  }
}

function sha1Hex(b: Buffer): string {
  return crypto.createHash("sha1").update(b).digest("hex");
}

/** UE geriye uyumlu BuildId: SHA1(appId LE + utf8 meta) base64url (dolgusuz). */
function backwardsBuildId(appId: number, appName: string, buildVersion: string, launchExe: string, launchCommand: string): string {
  const parts: Buffer[] = [Buffer.alloc(4)];
  parts[0]!.writeUInt32LE(appId >>> 0, 0);
  parts.push(Buffer.from(appName, "utf8"), Buffer.from(buildVersion, "utf8"), Buffer.from(launchExe, "utf8"), Buffer.from(launchCommand, "utf8"));
  const digest = crypto.createHash("sha1").update(Buffer.concat(parts)).digest("base64");
  return digest.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function guidHex(b: Buffer, size: number): string {
  return b.subarray(0, size).toString("hex");
}

/** Not listesi tasma korumasi: 96 kayittan sonra tek seferlik kisitlama notu. */
function addNote(notes: string[], msg: string): void {
  if (notes.length < 96) {
    notes.push(msg);
  } else if (notes.length === 96) {
    notes.push("... (not listesi 96 kayitla sinirlandi)");
  }
}

// ---------------------------------------------------------------------------
// ozel ikili manifest (magic 0x44BEC00C) - EpicManifestParser 2.x yerlesimi
// ---------------------------------------------------------------------------

interface EpicBinaryResult {
  info: StoreManifestInfo;
}

function parseEpicManifestModern(buf: Buffer, notes: string[]): EpicBinaryResult | null {
  const r = new Reader(buf);
  const magic = r.u32("magic");
  if (magic !== 0x44BEC00C) return null;

  const headerSize = r.i32("HeaderSize");
  const dataSizeUncompressed = r.i32("DataSizeUncompressed");
  const dataSizeCompressed = r.i32("DataSizeCompressed");
  const shaStored = r.bytes(20, "SHA-1");
  const storedAs = r.u8("StoredAs");

  if (headerSize < 37 || headerSize > buf.length) {
    notes.push(`gecersiz HeaderSize: ${headerSize}`);
    return { info: { kind: "epic-manifest", valid: false, notes, error: `HeaderSize ${headerSize} kabul disi` } };
  }

  let featureLevel = 9; // StoredAsCompressedUClass (HeaderSize <= 37 default'u)
  if (headerSize > 37) {
    featureLevel = r.u32("FeatureLevel");
    if (featureLevel >= FL_CHUNK_ENCRYPTION_SUPPORT) {
      // chunk sifreleme donemi header: 16B secretId + 16B authTag atlanir
      r.bytes(16, "secretId");
      r.bytes(16, "authTag");
    }
  }
  r.skipTo(headerSize, "header sonu");

  const info: StoreManifestInfo = { kind: "epic-manifest", valid: true, notes };
  if (featureLevel < FL_STORED_AS_BINARY_DATA) {
    // EpicManifestParser ile ayni kisit: UObject-compressed eski yerlesim desteklenmez
    notes.push(`FeatureLevel ${featureLevel} StoredAsBinaryData altinda - eski UObject yerlesimi desteklenmiyor`);
    info.valid = false;
    info.error = "desteklenmeyen manifest surumu (FeatureLevel < 14)";
    return { info };
  }
  if (dataSizeCompressed < 0 || headerSize + dataSizeCompressed > buf.length) {
    notes.push(`gecersiz DataSizeCompressed: ${dataSizeCompressed}`);
    info.valid = false;
    info.error = "veri boyutu header ile uyumsuz";
    return { info };
  }

  let data = buf.subarray(headerSize, headerSize + dataSizeCompressed);
  if ((storedAs & 1) !== 0) {
    try {
      const inflated = zlib.inflateSync(data);
      if (inflated.length !== dataSizeUncompressed) {
        notes.push(`zlib acilim boyutu beklenenden farkli (${inflated.length} != ${dataSizeUncompressed})`);
      }
      data = inflated;
    } catch (err) {
      info.valid = false;
      info.error = `zlib acilimi basarisiz: ${err instanceof Error ? err.message : String(err)}`;
      return { info };
    }
  }
  if ((storedAs & 2) !== 0) {
    notes.push("veri sifreli isaretli (StoredAs&Encrypted) - yapisal cozum atlandi");
    info.valid = false;
    if (!info.error) info.error = "sifreli veri";
    return { info };
  }

  // SHA-1 dogrulamasi (EpicManifestParser aynen dogrular)
  if (shaStored.toString("hex") !== sha1Hex(data)) {
    notes.push("SHA-1 dogrulamasi basarisiz (veri bozuk olabilir); parse best-effort suruyor");
    info.valid = false;
    if (!info.error) info.error = "SHA-1 uyumsuz";
  }

  try {
    parseEpicSectionsModern(r, data, featureLevel, info, notes);
  } catch (err) {
    info.valid = false;
    info.error = `bolum yuruyusu kesildi: ${err instanceof Error ? err.message : String(err)}`;
  }
  return { info };
}

function beginSectionModern(r: Reader, data: Buffer, what: string, minSize: number): number {
  const startPos = r.pos;
  const available = data.length - startPos;
  if (available < 4) throw new Error(`${what} bolumu eksik (kalan ${available} bayt)`);
  const dataSize = r.i32(`${what} bolum boyutu`);
  if (dataSize < minSize || startPos + dataSize > data.length) {
    throw new Error(`${what} bolum boyutu gecersiz: ${dataSize} (min ${minSize}, kalan ${available})`);
  }
  return startPos + dataSize;
}

function parseEpicSectionsModern(r: Reader, data: Buffer, featureLevel: number, info: StoreManifestInfo, notes: string[]): void {
  const fields: Record<string, string> = {};
  const cdnUrls: string[] = [];
  const files: StoreManifestFileEntry[] = [];

  // --- meta ---------------------------------------------------------------
  let end = beginSectionModern(r, data, "meta", 5);
  const metaVersion = r.u8("meta versiyonu");
  if (metaVersion >= 0) {
    const metaFeatureLevel = r.u32("meta FeatureLevel");
    const bIsFileData = r.u8("bIsFileData");
    const appId = r.u32("AppID");
    const appName = r.fString("AppName");
    const buildVersion = r.fString("BuildVersion");
    const launchExe = r.fString("LaunchExe");
    const launchCommand = r.fString("LaunchCommand");
    const prereqIds = r.fStringArray("PrereqIds");
    const prereqName = r.fString("PrereqName");
    const prereqPath = r.fString("PrereqPath");
    const prereqArgs = r.fString("PrereqArgs");

    let buildId: string;
    if (metaVersion >= 1) {
      buildId = r.fString("BuildId");
    } else {
      buildId = backwardsBuildId(appId, appName, buildVersion, launchExe, launchCommand);
      notes.push("BuildId yok (eski meta surumu) - UE geriye uyumlu hesap kullanildi");
    }
    if (metaVersion >= 2) {
      const uninstallPath = r.fString("UninstallActionPath");
      const uninstallArgs = r.fString("UninstallActionArgs");
      if (uninstallPath) fields.UninstallActionPath = uninstallPath;
      if (uninstallArgs) fields.UninstallActionArgs = uninstallArgs;
    }

    if (appName) info.appName = appName;
    if (buildVersion) info.buildVersion = buildVersion;
    info.appOrDepotId = appName || (appId > 0 ? String(appId) : undefined);
    fields.FeatureLevel = String(metaFeatureLevel);
    fields.bIsFileData = bIsFileData === 1 ? "true" : "false";
    if (appId > 0) fields.AppID = String(appId);
    if (launchExe) fields.LaunchExe = launchExe;
    if (launchCommand) fields.LaunchCommand = launchCommand;
    if (prereqIds.length) fields.PrereqIds = prereqIds.join(",");
    if (prereqName) fields.PrereqName = prereqName;
    if (prereqPath) fields.PrereqPath = prereqPath;
    if (prereqArgs) fields.PrereqArgs = prereqArgs;
    if (buildId) fields.BuildId = buildId;
  }
  r.skipTo(end, "meta sonu");

  // --- chunk data list ----------------------------------------------------
  end = beginSectionModern(r, data, "chunk data list", 9);
  const chunkVersion = r.u8("chunk list versiyonu");
  const chunkCount = r.i32("chunk sayisi");
  let minChunk = 16 + 8 + 20 + 1 + 4 + 8; // guid+hash+sha1+group+window+fileSize
  if (chunkVersion >= 1) minChunk += 16;
  if (chunkVersion >= 2) minChunk += 4;
  if (chunkVersion >= 3) minChunk += 16;
  if (chunkCount < 0 || chunkCount * minChunk > end - r.pos) {
    throw new Error(`chunk sayisi gecersiz: ${chunkCount}`);
  }
  let chunkTotalSize = 0;
  const chunkGuids = new Set<string>();
  for (let i = 0; i < chunkCount; i++) chunkGuids.add(guidHex(r.bytes(16, `chunk[${i}] guid`), 16));
  for (let i = 0; i < chunkCount; i++) r.u64(`chunk[${i}] hash`);
  for (let i = 0; i < chunkCount; i++) r.bytes(20, `chunk[${i}] sha1`);
  for (let i = 0; i < chunkCount; i++) r.u8(`chunk[${i}] group`);
  for (let i = 0; i < chunkCount; i++) r.u32(`chunk[${i}] window`);
  for (let i = 0; i < chunkCount; i++) {
    const fs = r.i64(`chunk[${i}] fileSize`);
    chunkTotalSize += fs;
  }
  if (chunkVersion >= 1) for (let i = 0; i < chunkCount; i++) r.bytes(16, `chunk[${i}] secretId`);
  if (chunkVersion >= 2) for (let i = 0; i < chunkCount; i++) r.u32(`chunk[${i}] compressedSize`);
  if (chunkVersion >= 3) for (let i = 0; i < chunkCount; i++) r.bytes(16, `chunk[${i}] authTag`);
  r.skipTo(end, "chunk list sonu");
  info.chunkCount = chunkCount;
  info.chunkTotalSize = chunkTotalSize;
  if (!Number.isSafeInteger(chunkTotalSize)) notes.push("chunk toplam boyutu Number guvenli aralikta degil");

  // --- file manifest list ---------------------------------------------------
  end = beginSectionModern(r, data, "file manifest list", 9);
  const fileVersion = r.u8("file list versiyonu");
  const fileCount = r.i32("dosya sayisi");
  const minFile = 4 + 4 + 20 + 1 + 4 + 4; // isim+symlink bos FString, sha1, flags, bos tags, bos parcalar
  if (fileCount < 0 || fileCount * minFile > end - r.pos) {
    throw new Error(`dosya sayisi gecersiz: ${fileCount}`);
  }

  const fileNames: string[] = [];
  const sha1s: string[] = [];
  let totalSize = 0;
  let partsOverrun = false;

  for (let i = 0; i < fileCount && !partsOverrun; i++) fileNames.push(r.fString(`dosya[${i}] adi`));
  for (let i = 0; i < fileCount; i++) r.fString(`dosya[${i}] symlink`);
  for (let i = 0; i < fileCount; i++) sha1s.push(r.bytes(20, `dosya[${i}] sha1`).toString("hex"));
  for (let i = 0; i < fileCount; i++) r.u8(`dosya[${i}] flags`);
  for (let i = 0; i < fileCount; i++) r.fStringArray(`dosya[${i}] installTags`);
  for (let i = 0; i < fileCount && !partsOverrun; i++) {
    const partCount = r.i32(`dosya[${i}] parca sayisi`);
    if (partCount < 0 || partCount > MAX_CHUNK_PARTS_PER_FILE) {
      notes.push(`dosya[${i}] chunk part sayisi ${partCount} kapsam disi (${MAX_CHUNK_PARTS_PER_FILE} ust limiti) - dosya listesi kesildi`);
      partsOverrun = true;
      break;
    }
    let fileSize = 0;
    for (let p = 0; p < partCount; p++) {
      const partEnd = beginSectionModern(r, data, `dosya[${i}] parca[${p}]`, 4 + 16 + 4 + 4);
      const guid = guidHex(r.bytes(16, "parca guid"), 16);
      if (!chunkGuids.has(guid)) {
        addNote(notes, `dosya[${i}] parca[${p}] chunk listede yok (${guid.slice(0, 12)}...)`);
      }
      r.u32("parca offset");
      const partSize = r.u32("parca boyut");
      fileSize += partSize;
      r.skipTo(partEnd, "parca sonu");
    }
    totalSize += fileSize;
    if (i < MAX_FILES && fileNames[i] !== undefined) {
      files.push({ name: fileNames[i]!, size: fileSize, hash: sha1s[i] });
    }
  }
  if (!partsOverrun) {
    if (fileVersion >= 1) {
      for (let i = 0; i < fileCount; i++) {
        const md5Valid = r.i32("md5 bayragi") === 1;
        if (md5Valid) r.bytes(16, "md5");
      }
      for (let i = 0; i < fileCount; i++) r.fString("mime");
    }
    if (fileVersion >= 2) for (let i = 0; i < fileCount; i++) r.bytes(32, "sha256");
    r.skipTo(end, "file list sonu");
  }

  info.fileCount = fileCount;
  info.totalSize = totalSize;
  if (files.length > 0) info.files = files;
  if (fileCount > MAX_FILES) {
    notes.push(`dosya listesi ${MAX_FILES} kayitla sinirlandi (toplam ${fileCount})`);
  }
  if (partsOverrun) {
    info.valid = false;
    if (!info.error) info.error = "chunk part kapsam asimi";
  } else if (fileCount <= MAX_FILES && files.length !== fileCount) {
    // parcalar uzerinde kesinti: kismi liste
    notes.push(`dosya listesi kismi (${files.length}/${fileCount})`);
    info.valid = false;
    if (!info.error) info.error = "dosya listesi tam okunamadi";
  }

  // --- custom fields --------------------------------------------------------
  try {
    end = beginSectionModern(r, data, "custom fields", 9);
    const fieldVersion = r.u8("custom fields versiyonu");
    const fieldCount = r.i32("custom field sayisi");
    if (fieldCount < 0 || fieldCount * 8 > end - r.pos) {
      throw new Error(`custom field sayisi gecersiz: ${fieldCount}`);
    }
    const names: string[] = [];
    const values: string[] = [];
    for (let i = 0; i < fieldCount; i++) names.push(r.fString(`custom field[${i}] adi`));
    for (let i = 0; i < fieldCount; i++) values.push(r.fString(`custom field[${i}] degeri`));
    r.skipTo(end, "custom fields sonu");
    for (let i = 0; i < fieldCount && i < MAX_FIELDS; i++) {
      const k = names[i]!;
      if (!k || fields[k] !== undefined) continue;
      fields[k] = values[i] ?? "";
    }
    if (fieldCount > MAX_FIELDS) notes.push(`custom fields ${MAX_FIELDS} ile sinirlandi`);
  } catch (err) {
    notes.push(`custom fields okunamadi: ${err instanceof Error ? err.message : String(err)}`);
  }

  // sifreli manifest veri bolumu (FeatureLevel >= ManifestEncryptionSupport):
  // anahtar olmadan cozum mumkun degil; sadece atlanir.
  if (featureLevel >= FL_MANIFEST_ENCRYPTION_SUPPORT && r.pos + 4 <= data.length) {
    notes.push("encrypted data bolumu var - atlandi");
  }

  // CustomFields icerisindeki URL benzeri degerler cdnUrls'e tasınır
  for (const k of Object.keys(fields)) {
    if (cdnUrls.length >= MAX_CDN_URLS) break;
    if (!/^(\w*(cdn|url|uri)\w*)$/i.test(k)) continue;
    const v = fields[k]!;
    if (/^https?:\/\//i.test(v)) cdnUrls.push(v);
  }
  if (cdnUrls.length > 0) info.cdnUrls = cdnUrls;
  if (Object.keys(fields).length > 0) info.fields = fields;
}

// ---------------------------------------------------------------------------
// eski ikili manifest (magic 0x0044AF44) - eski UE BuildPatchServices yerlesimi
// ---------------------------------------------------------------------------

function parseEpicManifestLegacy(buf: Buffer, notes: string[]): EpicBinaryResult | null {
  if (buf[0] !== 0x44 || buf[1] !== 0xaf || buf[2] !== 0x44 || buf[3] !== 0x00) return null;

  const r = new Reader(buf);
  r.u32("magic");
  const headerSize = r.i32("HeaderSize");
  const dataSizeUncompressed = r.i32("DataSizeUncompressed");
  const dataSizeCompressed = r.i32("DataSizeCompressed");
  r.bytes(20, "SHA-1");
  const storedAs = r.u8("StoredAs");
  let headerFeatureLevel = 0;
  if (headerSize > 37) headerFeatureLevel = r.u8("header FeatureLevel");

  const info: StoreManifestInfo = { kind: "epic-manifest", valid: true, notes };
  if (headerSize < 37 || headerSize > buf.length) {
    notes.push(`gecersiz HeaderSize: ${headerSize}`);
    info.valid = false;
    info.error = `HeaderSize ${headerSize} kabul disi`;
    return { info };
  }
  r.skipTo(headerSize, "header sonu");
  if (headerSize > 37) notes.push(`header FeatureLevel: ${headerFeatureLevel}`);

  let data = buf.subarray(headerSize, Math.min(buf.length, headerSize + Math.max(0, dataSizeCompressed)));
  if ((storedAs & 1) !== 0) {
    try {
      data = zlib.inflateSync(data);
    } catch (err) {
      info.valid = false;
      info.error = `zlib acilimi basarisiz: ${err instanceof Error ? err.message : String(err)}`;
      return { info };
    }
  }
  if (data.length !== dataSizeUncompressed) {
    notes.push(`veri boyutu beklenenle uyumsuz (${data.length} != ${dataSizeUncompressed})`);
  }
  notes.push("eski (legacy) ikili manifest yerlesimi - bolum caplari yok, best-effort");

  try {
    // --- meta (bolum capi yok) ---
    const metaFeatureLevel = r.u32("meta FeatureLevel");
    const notification = r.u32("Notification");
    const appName = r.fString("AppName");
    const buildVersion = r.fString("BuildVersion");
    const launchCommand = r.fString("LaunchCommand");
    const appNameOverride = r.fString("AppNameOverride");
    if (metaFeatureLevel >= 3) {
      const buildId = r.u32("legacy BuildId");
      notes.push(`legacy BuildId (u32): ${buildId}`);
      info.fields = { BuildId: String(buildId), Notification: String(notification) };
    } else if (notification !== 0) {
      info.fields = { Notification: String(notification) };
    }
    if (appName) info.appName = appName;
    if (appNameOverride) info.fields = { ...(info.fields ?? {}), AppNameOverride: appNameOverride };
    if (buildVersion) info.buildVersion = buildVersion;
    info.appOrDepotId = appName || undefined;
    if (launchCommand) {
      info.fields = { ...(info.fields ?? {}), LaunchCommand: launchCommand };
    }

    // --- chunk data list ---
    const chunkCount = r.u32("chunk sayisi");
    const perChunk = metaFeatureLevel >= 2 ? 12 + 20 + 32 + 4 + 4 + 8 : 12 + 20 + 4 + 4 + 8;
    if (chunkCount * perChunk > r.limit - r.pos) throw new Error(`chunk sayisi gecersiz: ${chunkCount}`);
    let chunkTotalSize = 0;
    const chunkGuids = new Set<string>();
    for (let i = 0; i < chunkCount; i++) {
      chunkGuids.add(guidHex(r.bytes(12, `chunk[${i}] guid`), 12));
      r.bytes(20, `chunk[${i}] sha1`);
      if (metaFeatureLevel >= 2) r.bytes(32, `chunk[${i}] sha256`);
      r.u32(`chunk[${i}] group`);
      r.u32(`chunk[${i}] windowSize`);
      chunkTotalSize += r.u64(`chunk[${i}] fileSize`);
    }
    info.chunkCount = chunkCount;
    info.chunkTotalSize = chunkTotalSize;

    // --- file manifest list ---
    const fileCount = r.u32("dosya sayisi");
    const files: StoreManifestFileEntry[] = [];
    let totalSize = 0;
    let partial = false;
    for (let i = 0; i < fileCount; i++) {
      const name = r.fString(`dosya[${i}] adi`);
      const symlinkCount = r.u32(`dosya[${i}] symlink sayisi`);
      for (let s = 0; s < symlinkCount; s++) r.fString(`symlink[${s}]`);
      const sha1 = r.bytes(20, `dosya[${i}] sha1`).toString("hex");
      r.u8(`dosya[${i}] flags`);
      r.fStringArray(`dosya[${i}] installTags`);
      const partCount = r.u32(`dosya[${i}] parca sayisi`);
      if (partCount > MAX_CHUNK_PARTS_PER_FILE) {
        notes.push(`dosya[${i}] chunk part sayisi ${partCount} kapsam asimi - liste kesildi`);
        partial = true;
        break;
      }
      let fileSize = 0;
      for (let p = 0; p < partCount; p++) {
        const guid = guidHex(r.bytes(12, `parca guid`), 12);
        if (!chunkGuids.has(guid)) addNote(notes, `dosya[${i}] parca[${p}] chunk listede yok`);
        r.u32("parca offset");
        fileSize += r.u32("parca boyut");
      }
      totalSize += fileSize;
      if (i < MAX_FILES) files.push({ name, size: fileSize, hash: sha1 });
    }
    info.fileCount = fileCount;
    info.totalSize = totalSize;
    if (files.length) info.files = files;
    if (fileCount > MAX_FILES) notes.push(`dosya listesi ${MAX_FILES} kayitla sinirlandi (toplam ${fileCount})`);
    if (partial) {
      info.valid = false;
      if (!info.error) info.error = "chunk part kapsam asimi";
    }

    // --- custom fields ---
    try {
      const fieldCount = r.u32("custom field sayisi");
      if (fieldCount * 8 > r.limit - r.pos) throw new Error(`custom field sayisi gecersiz: ${fieldCount}`);
      for (let i = 0; i < fieldCount && i < MAX_FIELDS; i++) {
        const k = r.fString("custom field adi");
        const v = r.fString("custom field degeri");
        if (k && info.fields?.[k] === undefined) {
          info.fields = { ...(info.fields ?? {}), [k]: v };
        }
        if (/^(\w*(cdn|url|uri)\w*)$/i.test(k) && /^https?:\/\//i.test(v)) {
          info.cdnUrls = info.cdnUrls ?? [];
          if (info.cdnUrls.length < MAX_CDN_URLS) info.cdnUrls.push(v);
        }
      }
    } catch (err) {
      notes.push(`custom fields okunamadi: ${err instanceof Error ? err.message : String(err)}`);
    }
  } catch (err) {
    info.valid = false;
    info.error = `bolum yuruyusu kesildi: ${err instanceof Error ? err.message : String(err)}`;
  }
  return { info };
}

// ---------------------------------------------------------------------------
// Epic JSON (.item / .cloudappmanifest) + XML + Steam + GOG
// ---------------------------------------------------------------------------

function decodeText(buf: Buffer, notes: string[]): string {
  let src = buf;
  if (buf.length > MAX_TEXT_BYTES) {
    src = buf.subarray(0, MAX_TEXT_BYTES);
    notes.push(`metin ilk ${MAX_TEXT_BYTES} bayt ile sinirlandi (toplam ${buf.length})`);
  }
  let s = src.toString("utf8");
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  if (s.includes("\uFFFD")) {
    let alt = src.toString("latin1");
    if (alt.startsWith("\u00EF\u00BB\u00BF")) alt = alt.slice(3);
    if (!alt.includes("\uFFFD")) {
      s = alt;
      notes.push("utf8 cozuminde bozuk bayt bulundu - latin1 ile devam edildi");
    }
  }
  return s;
}

function pushUrlCandidates(obj: Record<string, unknown>, notes: string[]): string[] {
  const out: string[] = [];
  const visit = (v: unknown): void => {
    if (out.length >= MAX_CDN_URLS) return;
    if (typeof v === "string") {
      if (/^https?:\/\//i.test(v) && !out.includes(v)) out.push(v);
    } else if (Array.isArray(v)) {
      for (const e of v) visit(e);
    } else if (v && typeof v === "object") {
      for (const k of Object.keys(v as Record<string, unknown>)) {
        const val = (v as Record<string, unknown>)[k];
        if (typeof val === "string" || Array.isArray(val) || (val && typeof val === "object")) visit(val);
      }
    }
  };
  for (const k of Object.keys(obj)) {
    if (!/cdn|url|uri|endpoint|base/i.test(k)) continue;
    visit(obj[k]);
    if (out.length >= MAX_CDN_URLS) break;
  }
  if (out.length > 0) notes.push(`${out.length} CDN/URL adayi bulundu`);
  return out;
}

function pickKeys(obj: Record<string, unknown>, keys: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  const lower = new Map<string, string>();
  for (const k of Object.keys(obj)) lower.set(k.toLowerCase(), k);
  for (const want of keys) {
    const real = lower.get(want.toLowerCase());
    if (real === undefined) continue;
    const v = obj[real];
    if (v === null || v === undefined) continue;
    if (typeof v === "object") continue;
    out[real] = String(v);
  }
  return out;
}

function parseEpicJsonItem(buf: Buffer, notes: string[]): StoreManifestInfo {
  const info: StoreManifestInfo = { kind: "epic-item", valid: true, notes };
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(decodeText(buf, notes)) as Record<string, unknown>;
  } catch (err) {
    info.valid = false;
    info.error = `JSON cozumu basarisiz: ${err instanceof Error ? err.message : String(err)}`;
    return info;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    info.valid = false;
    info.error = "kok JSON nesnesi degil";
    return info;
  }

  const picked = pickKeys(obj, [
    "AppName", "DisplayName", "BuildVersion", "InstallLocation", "InstallSize",
    "CatalogItemId", "CatalogNamespace", "MainGameAppName", "AppID", "FormatVersion",
  ]);
  if (picked["AppName"]) info.appName = picked["AppName"];
  if (picked["DisplayName"]) info.displayName = picked["DisplayName"];
  if (picked["BuildVersion"]) info.buildVersion = picked["BuildVersion"];
  if (picked["CatalogItemId"]) info.appOrDepotId = picked["CatalogItemId"];
  else if (picked["AppName"]) info.appOrDepotId = picked["AppName"];
  const installSize = Number(picked["InstallSize"]);
  if (Number.isFinite(installSize) && installSize > 0) info.totalSize = installSize;
  info.fields = picked;
  info.cdnUrls = pushUrlCandidates(obj, notes);
  notes.push("Epic JSON manifest (.item/.cloudappmanifest) - yapisal dosya listesi JSON'da yok");
  return info;
}

function parseEpicXml(buf: Buffer, notes: string[]): StoreManifestInfo {
  const info: StoreManifestInfo = { kind: "epic-xml", valid: true, notes };
  const text = decodeText(buf, notes);
  if (!/<BuildManifest\b/i.test(text) && !(/ManifestName/i.test(text) && /FileManifest/i.test(text))) {
    info.valid = false;
    info.error = "BuildManifest.xml yapisi bulunamadi";
    return info;
  }

  const rootMatch = /<BuildManifest\b([^>]*)>/i.exec(text);
  const fields: Record<string, string> = {};
  if (rootMatch) {
    const attrRe = /([\w:.-]+)\s*=\s*"([^"]*)"/g;
    let m: RegExpExecArray | null;
    while ((m = attrRe.exec(rootMatch[1]!)) !== null) {
      const k = m[1]!;
      const v = m[2] ?? "";
      if (!fields[k]) fields[k] = v;
    }
  }
  if (fields["AppName"]) info.appName = fields["AppName"];
  if (fields["DisplayName"]) info.displayName = fields["DisplayName"];
  if (fields["BuildVersion"]) info.buildVersion = fields["BuildVersion"];
  if (fields["ManifestName"]) info.appOrDepotId = fields["ManifestName"];
  else if (fields["AppName"]) info.appOrDepotId = fields["AppName"];

  const files: StoreManifestFileEntry[] = [];
  const fileRe = /<FileManifest\b([^>]*?)\/?>/gi;
  let m: RegExpExecArray | null;
  let totalSize = 0;
  let counted = 0;
  while ((m = fileRe.exec(text)) !== null) {
    const attrs: Record<string, string> = {};
    const attrRe = /([\w:.-]+)\s*=\s*"([^"]*)"/g;
    let a: RegExpExecArray | null;
    while ((a = attrRe.exec(m[1]!)) !== null) attrs[a[1]!.toLowerCase()] = a[2] ?? "";
    const name = attrs["name"] ?? "";
    const size = Number(attrs["size"] ?? "0");
    counted++;
    if (Number.isFinite(size)) totalSize += size;
    if (files.length < MAX_FILES && name) {
      const entry: StoreManifestFileEntry = { name, size: Number.isFinite(size) ? size : 0 };
      if (attrs["hash"]) entry.hash = attrs["hash"];
      files.push(entry);
    }
  }
  info.fileCount = counted;
  info.totalSize = totalSize;
  if (files.length) info.files = files;
  if (counted > MAX_FILES) notes.push(`dosya listesi ${MAX_FILES} kayitla sinirlandi (toplam ${counted})`);

  const chunkRe = /<ChunkManifest\b/gi;
  let chunkCount = 0;
  let chunkTotalSize = 0;
  while (chunkRe.exec(text) !== null) chunkCount++;
  const sizeRe = /<ChunkManifest\b[^>]*FileSize\s*=\s*"(\d+)"/gi;
  while ((m = sizeRe.exec(text)) !== null) chunkTotalSize += Number(m[1]!);
  if (chunkCount > 0) {
    info.chunkCount = chunkCount;
    info.chunkTotalSize = chunkTotalSize;
  }

  const cdnUrls: string[] = [];
  const cfRe = /<CustomField\b[^>]*Name\s*=\s*"([^"]*)"[^>]*Value\s*=\s*"([^"]*)"[^>]*\/?>/gi;
  while ((m = cfRe.exec(text)) !== null) {
    const k = m[1]!;
    const v = m[2] ?? "";
    if (k && fields[k] === undefined) fields[k] = v;
    if (/cdn|url|uri/i.test(k) && /^https?:\/\//i.test(v) && cdnUrls.length < MAX_CDN_URLS) cdnUrls.push(v);
  }
  if (cdnUrls.length) info.cdnUrls = cdnUrls;
  if (Object.keys(fields).length) info.fields = fields;
  notes.push("Epic BuildManifest.xml - regex/yuruyus ile cozum");
  return info;
}

function vdfBlockKey(block: Record<string, VdfNode>, ...names: string[]): string | undefined {
  for (const want of names) {
    for (const k of Object.keys(block)) {
      if (k.toLowerCase() === want.toLowerCase()) return block[k]?.v;
    }
  }
  return undefined;
}

function parseSteamAcf(buf: Buffer, fileName: string | undefined, notes: string[]): StoreManifestInfo {
  const info: StoreManifestInfo = { kind: "steam-acf", valid: true, notes };
  let root: Record<string, VdfNode>;
  try {
    root = parseVdfText(buf);
  } catch (err) {
    info.valid = false;
    info.error = `VDF cozumu basarisiz: ${err instanceof Error ? err.message : String(err)}`;
    return info;
  }

  let state: Record<string, VdfNode> = root["AppState"]?.c ?? {};
  if (Object.keys(state).length === 0) {
    // bazi .acf varyantlari kokte dogrudan anahtarlari tasir
    const firstKey = Object.keys(root).find((k) => root[k]?.c && vdfBlockKey(root[k]!.c!, "appid"));
    state = firstKey ? root[firstKey]!.c! : root;
  }

  const appId = vdfBlockKey(state, "appid");
  const name = vdfBlockKey(state, "appname", "name");
  const buildId = vdfBlockKey(state, "buildid");
  const sizeOnDisk = vdfBlockKey(state, "sizeondisk", "SizeOnDisk");
  const installdir = vdfBlockKey(state, "installdir");
  const stateFlags = vdfBlockKey(state, "stateflags");

  if (name) info.appName = name;
  if (name) info.displayName = name;
  if (buildId) info.buildVersion = buildId;
  info.appOrDepotId = appId ?? (fileName ? fileName.replace(/^appmanifest_|\.acf$/gi, "") : undefined);
  const diskSize = Number(sizeOnDisk);
  if (Number.isFinite(diskSize) && diskSize > 0) info.totalSize = diskSize;

  const fields: Record<string, string> = {};
  if (appId) fields.appid = appId;
  if (buildId) fields.buildid = buildId;
  if (stateFlags) fields.StateFlags = stateFlags;
  if (installdir) fields.installdir = installdir;
  if (sizeOnDisk) fields.SizeOnDisk = sizeOnDisk;

  const depots = state["InstalledDepots"]?.c ?? null;
  if (depots) {
    const keys = Object.keys(depots);
    fields.InstalledDepots = String(keys.length);
    notes.push(`Steam appmanifest: ${keys.length} depot kurulu`);
    for (const d of keys.slice(0, 8)) {
      const depotNode = depots[d]!;
      const manifest = depotNode.c ? vdfBlockKey(depotNode.c, "manifest") : depotNode.v;
      const dSize = depotNode.c ? vdfBlockKey(depotNode.c, "size") : undefined;
      fields[`depot_${d}`] = [manifest ? `manifest=${manifest}` : "", dSize ? `size=${dSize}` : ""].filter(Boolean).join(" ");
    }
  } else {
    notes.push("InstalledDepots blogu yok");
  }
  if (Object.keys(fields).length) info.fields = fields;
  return info;
}

function parseSteamDepotManifest(buf: Buffer, fileName: string | undefined, notes: string[]): StoreManifestInfo {
  const info: StoreManifestInfo = { kind: "steam-depot-manifest", valid: true, notes };
  const base = fileName?.split(/[\\/]/).pop() ?? "";
  const depotMatch = /^(\d+)\.manifest$/i.exec(base);
  if (depotMatch) {
    info.appOrDepotId = depotMatch[1]!;
    notes.push(`depot id dosya adindan: ${depotMatch[1]}`);
  }
  // payload magic 0x71F61790 (big-endian yazilir: 71 F6 17 90)
  if (buf.length >= 4 && buf[0] === 0x71 && buf[1] === 0xf6 && buf[2] === 0x17 && buf[3] === 0x90) {
    notes.push("payload magic 0x71F61790 (protobuf payload v1)");
  } else if (buf.length >= 1 && buf[0]! <= 0x0f && (buf[0]! & 0x07) <= 2) {
    notes.push("ilk bayt protobuf alan basligiyla uyumlu (wire type 0-2)");
  } else {
    notes.push("protobuf imzasi dogrulanamadi - dosya adi taniyor");
  }
  notes.push("protobuf icerik yuruyusu faz 2 kapsaminda (depotcache *.manifest)");
  return info;
}

function parseGogGalaxy(buf: Buffer, notes: string[]): StoreManifestInfo {
  const info: StoreManifestInfo = { kind: "gog-galaxy", valid: true, notes };
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(decodeText(buf, notes)) as Record<string, unknown>;
  } catch (err) {
    info.valid = false;
    info.error = `JSON cozumu basarisiz: ${err instanceof Error ? err.message : String(err)}`;
    return info;
  }
  const picked = pickKeys(obj, ["gameID", "gameId", "clientId", "clientID", "buildId", "language", "installPath", "platform"]);
  const gameId = picked["gameID"] ?? picked["gameId"];
  if (gameId) info.appOrDepotId = gameId;
  if (picked["buildId"]) info.buildVersion = picked["buildId"];
  if (picked["installPath"]) info.displayName = picked["installPath"];
  info.fields = picked;

  const entries = obj["entries"];
  if (Array.isArray(entries)) {
    info.fileCount = entries.length;
    let totalSize = 0;
    const files: StoreManifestFileEntry[] = [];
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as Record<string, unknown> | null;
      if (!e || typeof e !== "object") continue;
      const name = String(e["path"] ?? e["name"] ?? "");
      const size = Number(e["size"] ?? e["fileSize"] ?? 0);
      if (Number.isFinite(size)) totalSize += size;
      if (files.length < MAX_FILES && name) {
        const entry: StoreManifestFileEntry = { name, size: Number.isFinite(size) ? size : 0 };
        const checksum = e["checksum"];
        if (typeof checksum === "string" && checksum) entry.hash = checksum;
        files.push(entry);
      }
    }
    info.totalSize = totalSize;
    if (files.length) info.files = files;
    if (entries.length > MAX_FILES) notes.push(`entries ${MAX_FILES} ile sinirlandi (toplam ${entries.length})`);
    notes.push(`GOG Galaxy cache: ${entries.length} entries`);
  } else if (entries && typeof entries === "object") {
    const keys = Object.keys(entries as Record<string, unknown>);
    info.fileCount = keys.length;
    notes.push(`GOG Galaxy cache: ${keys.length} entries (map)`);
  }
  info.cdnUrls = pushUrlCandidates(obj, notes);
  return info;
}

// ---------------------------------------------------------------------------
// tespit + genel API
// ---------------------------------------------------------------------------

export function detectStoreManifest(buf: Buffer, fileName?: string): StoreManifestKind {
  try {
    if (!buf || buf.length < 4) {
      // kucuk dosyalar: sadece dosya adi tabanli JSON tespiti mumkun
      if (fileName && /\.(item|cloudappmanifest)$/i.test(fileName) && buf.length > 2) return "epic-item";
      return null;
    }
    // 1) Epic ikili magic'leri
    if (buf[0] === 0x44 && buf[1] === 0xaf && buf[2] === 0x44 && buf[3] === 0x00) return "epic-manifest";
    if (buf[0] === 0x0c && buf[1] === 0xc0 && buf[2] === 0xbe && buf[3] === 0x44) return "epic-manifest";
    // 2) *.manifest -> steam depot manifest (epic magic elendigi icin)
    if (fileName && /\.manifest$/i.test(fileName)) return "steam-depot-manifest";
    // 3) metin tabanli tespit
    const head = buf.subarray(0, Math.min(buf.length, 8192)).toString("latin1");
    const trimmed = head.trimStart();
    if (/^<\?xml/i.test(trimmed) && /BuildManifest|ManifestName/i.test(head)) return "epic-xml";
    if (/<BuildManifest\b/i.test(head) || (/ManifestName/i.test(head) && /<FileManifest/i.test(head))) return "epic-xml";
    if (trimmed.startsWith("{")) {
      const sniff = buf.subarray(0, Math.min(buf.length, 256 * 1024)).toString("utf8");
      try {
        const obj = JSON.parse(sniff) as Record<string, unknown> | null;
        if (obj && typeof obj === "object" && !Array.isArray(obj)) {
          const keys = Object.keys(obj).map((k) => k.toLowerCase());
          const has = (k: string): boolean => keys.includes(k.toLowerCase());
          // GOG galaxy cache
          if ((has("gameID") || has("gameId")) && (has("clientId") || has("clientID") || has("entries"))) return "gog-galaxy";
          // Epic item/cloudappmanifest
          if (has("CatalogItemId") || (has("AppName") && (has("BuildVersion") || has("InstallLocation")))) return "epic-item";
        }
      } catch {
        // JSON degil; dosya adi ipuclarina bakilir
      }
    }
    if (fileName) {
      if (/\.(item|cloudappmanifest)$/i.test(fileName)) return "epic-item";
      if (/\.acf$/i.test(fileName)) return "steam-acf";
      if (/\.xml$/i.test(fileName) && /Manifest/i.test(head)) return "epic-xml";
    }
    // icerik tabanli acf: metin VDF + AppState/appid ipucu
    if (/"/.test(head) && /\{|\}/.test(head)) {
      const lower = head.toLowerCase();
      if (/"appstate"/.test(lower) || /"appid"/.test(lower) || /"installeddepots"/.test(lower)) return "steam-acf";
    }
    return null;
  } catch {
    return null;
  }
}

export function parseStoreManifest(buf: Buffer, fileName?: string): StoreManifestInfo | null {
  const kind = detectStoreManifest(buf, fileName);
  if (!kind) return null;
  const notes: string[] = [];
  if (fileName) notes.push(`dosya: ${fileName}`);
  try {
    switch (kind) {
      case "epic-manifest": {
        const modern = parseEpicManifestModern(buf, notes);
        if (modern) return modern.info;
        const legacy = parseEpicManifestLegacy(buf, notes);
        if (legacy) return legacy.info;
        notes.push("epic magic bulundu ama header cozulemedi");
        return { kind: "epic-manifest", valid: false, notes, error: "manifest header cozulemedi" };
      }
      case "epic-item":
        return parseEpicJsonItem(buf, notes);
      case "epic-xml":
        return parseEpicXml(buf, notes);
      case "steam-acf":
        return parseSteamAcf(buf, fileName, notes);
      case "steam-depot-manifest":
        return parseSteamDepotManifest(buf, fileName, notes);
      case "gog-galaxy":
        return parseGogGalaxy(buf, notes);
      default:
        return null;
    }
  } catch (err) {
    notes.push(`beklenmedik durum: ${err instanceof Error ? err.message : String(err)}`);
    return { kind, valid: false, notes, error: err instanceof Error ? err.message : String(err) };
  }
}
