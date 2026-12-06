// ----------------------------------------------------------------------------
// DumperPro Online - UE .pak v10/v11 derin index (D-4: FModel/Snooper ->
// CUE4Parse davranisi referans; GPL-3 KOD KOPYALANMADI - yalnizca kamuya acik
// FPak format bilgisi ile kendi sifir-bagimlilik uygulamamiz)
//
// Kapsam:
//   1) Footer (FPakInfo) yuruyusu: magic 0x5A6F12E1, version, IndexOffset/
//      IndexSize, bEncryptedIndex (v9+ EncryptionKeyGuid once).
//   2) Birincil index ONUNDeki tam FPakEntry (v10+: Offset/Size/UncompressedSize
//      u64 + Hash 20B + Flags u32 + CompressionBlockSize u32 [+ blocks]) -
//      CUE4Parse FPakEntry(Ar, Info) hizasi.
//   3) Birincil index (FPakPrimaryIndex hizasi): MountPoint FString, NumEntries,
//      PathHashSeed u64, bReaderHeader u8, EncodedPakEntriesSize, PathHash
//      Offset/Size (+ encrypted bayragi), FullDirectoryIndex Offset/Size
//      (+ encrypted bayragi), EncodedPakEntries blogu.
//   4) Tam dizin indexi (FPakFullDirectoryIndex hizasi): NumFiles, dosya
//      kayitlari (Name FString + Flags u32 + Offset i32 + Size i32), NumDirs,
//      dizin kayitlari (DirName + FirstFileIndex + NumFiles).
//   5) AES-256-ECB sifreli index cozumleme (footer bEncryptedIndex tum indexi
//      sifreler; bEncryptedFullDirectoryIndex yalnizca dizin blogunu) - anahtar
//      KULLANICIDAN gelir, diskte saklanmaz (save editor AES hatti davranisi).
//   6) zlib ile sikistirilmis birincil index desteği; Oodle -> dürüst hata.
//
// ONEMLI NOTLAR:
//   1) PathHashIndex kayitlari (hash-adli) PARSE EDILMEZ - isim yoktur; dizin
//      indexi gercek dosya adlarini verir (FModel davranisi).
//   2) Dosya kayitlarindaki Offset, encoded FPakEntry konumudur (index
//      basina gore); Size diskteki serilestirilmis boyuttur. Encoded entry
//      cozumu (sikistirma/blok detaylari) ileri faza birakildi - dürüst etiket.
//   3) Her alan sinir kontroluyle dogrulanir; layout uyusmazligi sessizce
//      veri uretir - hata notu doner.
//   4) Kullanim: yalnizca sahip olunan/yetkili icerigin cevrimdisi analizi.
// ----------------------------------------------------------------------------

import crypto from "node:crypto";
import { inflateSync } from "node:zlib";

// ------------------------- tipler -------------------------

export interface PakIndexFileEntry {
  name: string;
  dir: string;
  flags: number;
  deleted: boolean; // flags bit 0 (FModel: deleted dosya gosterilmez, biz etiketleriz)
  offset: number; // encoded FPakEntry konumu (index tabani + offset)
  size: number; // diskteki boyut (FPakEntry.Size)
}

export interface PakIndexDir {
  name: string;
  first: number; // dosya indeks araligi
  count: number;
}

export interface PakIndexInfo {
  version: number;
  indexOffset: number;
  indexSize: number;
  encryptedPrimary: boolean; // footer bEncryptedIndex
  primaryDecrypted: boolean; // anahtarla cozuldumu
  encryptedPathHash?: boolean; // yol hash index blogu sifreli
  encryptedDirIndex: boolean; // dizin blogu ozel sifreli
  dirIndexDecrypted: boolean;
  encryptionKeyGuid?: string; // v9+ 16B hex
  compressionMethods: string[];
  mountPoint?: string;
  entryCount?: number;
  pathHashSeed?: string; // u64 hex
  pathHashOffset?: number;
  pathHashSize?: number;
  dirIndexOffset?: number;
  dirIndexSize?: number;
  fileCount?: number;
  dirCount?: number;
  files: PakIndexFileEntry[]; // cap 600
  dirs: PakIndexDir[]; // cap 200
  notes: string[];
  error?: string;
}

// ------------------------- yardimcilar -------------------------

const PAK_MAGIC = 0x5a6f12e1;
const MAX_ENTRY_COUNT = 2_000_000;
const FILE_CAP = 600;
const DIR_CAP = 200;

function findFooter(buf: Buffer): { pos: number; version: number; indexOffset: number; indexSize: number; encrypted: boolean; guid?: string } | null {
  const scanStart = Math.max(0, buf.length - 1024);
  for (let i = buf.length - 4; i >= scanStart; i--) {
    if (buf.readUInt32LE(i) !== PAK_MAGIC) continue;
    const version = buf.readInt32LE(i + 4);
    const indexOffset = Number(buf.readBigUInt64LE(i + 8));
    const indexSize = Number(buf.readBigUInt64LE(i + 16));
    let encrypted = false;
    let guid: string | undefined;
    if (version >= 9) {
      // FPakInfo v9+ duzeni (PakLister.cpp ile ayni): guid 16B -> enc 1B -> magic
      guid = buf.subarray(Math.max(0, i - 17), Math.max(0, i - 1)).toString("hex");
      encrypted = i >= 1 && buf.readUInt8(i - 1) !== 0;
    } else if (version >= 3) {
      encrypted = i >= 1 && buf.readUInt8(i - 1) !== 0;
    }
    return { pos: i, version, indexOffset, indexSize, encrypted, guid };
  }
  return null;
}

function readFStringAt(buf: Buffer, off: number, limit = buf.length): { value: string; next: number } | null {
  if (off + 4 > limit || off < 0) return null;
  const len = buf.readInt32LE(off);
  const abs = Math.abs(len);
  if (abs <= 0 || abs > 4096 || off + 4 + abs > limit) return null;
  let s: string;
  if (len < 0) {
    const raw = buf.subarray(off + 4, off + 4 + abs);
    let u = "";
    for (let i = 0; i + 1 < raw.length; i += 2) u += String.fromCharCode(raw[i]);
    s = u;
  } else {
    s = buf.subarray(off + 4, off + 4 + abs).toString("latin1");
  }
  return { value: s.replace(/\0+$/, ""), next: off + 4 + abs };
}

/** AES-256-ECB, dolgu yok (UE FAES hizasi; blog 16 hizali alan). */
function decryptAesEcb(data: Buffer, keyHex: string): Buffer | null {
  const key = Buffer.from(keyHex.replace(/[^0-9a-fA-F]/g, ""), "hex");
  if (key.length !== 32) return null;
  try {
    const d = crypto.createDecipheriv("aes-256-ecb", key, null);
    d.setAutoPadding(false);
    return Buffer.concat([d.update(data), d.final()]);
  } catch {
    return null;
  }
}

function pad16(n: number): number {
  return Math.ceil(n / 16) * 16;
}

// ------------------------- ana giris -------------------------

/**
 * v10/v11 pak birincil index + tam dizin indexi. Anahtar verilirse sifreli
 * indexler cozulur; dogrulama basarisizsa hata notu ile doner (sessiz veri
 * yok). v10 alti surumler null (eski yol gamefiles.ts'te zaten listelenir).
 */
export function parsePakIndex(buf: Buffer, keyHex?: string): PakIndexInfo | null {
  const foot = findFooter(buf);
  if (!foot) return null;
  const info: PakIndexInfo = {
    version: foot.version,
    indexOffset: foot.indexOffset,
    indexSize: foot.indexSize,
    encryptedPrimary: foot.encrypted,
    primaryDecrypted: false,
    encryptedDirIndex: false,
    dirIndexDecrypted: false,
    compressionMethods: [],
    files: [],
    dirs: [],
    notes: [],
  };
  if (foot.guid && /^[0-9a-f]{32}$/.test(foot.guid)) info.encryptionKeyGuid = foot.guid;

  if (foot.version < 10) {
    info.error = `pak v${foot.version} - derin index yalnizca v10/v11 (eski surumler ozet tablosunda listelendi)`;
    return info;
  }
  if (foot.indexOffset <= 0 || foot.indexOffset >= buf.length || foot.indexSize <= 0) {
    info.error = "index offset/boyut gecersiz";
    return info;
  }
  if (foot.version >= 8) {
    const compsBase = foot.pos + 44;
    for (let c = 0; c < 5; c++) {
      const base = compsBase + c * 32;
      if (base + 32 > buf.length) break;
      const name = buf.subarray(base, base + 32).toString("latin1").replace(/\0+$/, "");
      if (name) info.compressionMethods.push(name);
    }
  }

  // --- 1) index blogu (sifreliyse AES ile coz) ---
  const encLen = pad16(foot.indexSize);
  if (foot.indexOffset + encLen > buf.length && foot.indexOffset + foot.indexSize > buf.length) {
    info.error = "index dosya sinirlari disinda";
    return info;
  }
  let idxRaw = buf.subarray(foot.indexOffset, Math.min(foot.indexOffset + encLen, buf.length));
  if (foot.encrypted) {
    if (!keyHex) {
      info.error = "index sifreli (AES-256-ECB) - cozum icin 32 bayt anahtar girin";
      return info;
    }
    const dec = decryptAesEcb(idxRaw, keyHex);
    if (!dec) {
      info.error = "AES cozumleme basarisiz - anahtar 64 hex karakter (32 bayt) olmali";
      return info;
    }
    idxRaw = dec;
    info.primaryDecrypted = true;
    info.notes.push("Birincil index AES-256-ECB anahtariyla cozuldu (anahtar saklanmaz)");
  }

  // --- 2) birincil index onundeki tam FPakEntry (v10+) ---
  const head = parsePrimaryEntryHeader(idxRaw, foot, info);
  if (head === null) {
    if (foot.encrypted) info.error = info.error ?? "cozuldu ama index dogrulanamadi - anahtar hatali olabilir";
    else info.error = info.error ?? "birincil index FPakEntry dogrulanamadi";
    return info;
  }

  // --- 3) sikistirmaliysa zlib ile ac (Oodle -> desteklenmez) ---
  let indexData = idxRaw;
  if (head.compressed) {
    const method = head.method ?? "";
    if (method.toUpperCase() === "ZLIB" || method.toUpperCase() === "ZLIBE") {
      try {
        const comp = idxRaw.subarray(head.headerSize);
        const out = inflateSync(comp);
        indexData = out;
        info.notes.push("Birincil index zlib ile acildi");
      } catch {
        info.error = "zlib acilma basarisiz - index bozuk olabilir";
        return info;
      }
    } else {
      info.error = `birincil index ${method} ile sikistirilmis - desteklenmiyor (yalnizca zlib)`;
      return info;
    }
  }

  // --- 4) birincil index alanlari ---
  const pri = parsePrimaryHeader(indexData, head.compressed ? 0 : head.headerSize, info);
  if (!pri) {
    info.error = info.error ?? "birincil index alanlari dogrulanamadi (layout farki/anahtar hatali)";
    return info;
  }
  info.mountPoint = pri.mountPoint;
  info.entryCount = pri.entryCount;
  info.pathHashSeed = pri.seedHex;
  info.pathHashOffset = pri.pathHashOffset;
  info.pathHashSize = pri.pathHashSize;
  info.dirIndexOffset = pri.dirOffset;
  info.dirIndexSize = pri.dirSize;
  info.encryptedDirIndex = pri.encryptedDir;
  if (pri.encryptedHash) info.encryptedPathHash = true;

  // --- 5) tam dizin indexi ---
  const dirBlob = blobAt(pri.dirOffset, pri.dirSize, pri.encryptedDir, keyHex, buf, idxRaw, info, foot);
  if (dirBlob === null) {
    info.error = info.error ?? "dizin indexi cozulemedi (sifreli ve anahtar yok/hatali)";
    return info;
  }
  const parsed = parseDirectoryIndex(dirBlob, info, foot.indexOffset);
  if (!parsed) {
    info.error = info.error ?? "dizin indexi kayitlari dogrulanamadi";
    return info;
  }
  info.fileCount = parsed.fileCount;
  info.dirCount = parsed.dirCount;
  info.files = parsed.files;
  info.dirs = parsed.dirs;
  info.notes.push(
    `Dizin indexi: ${parsed.fileCount} dosya, ${parsed.dirCount} dizin` +
      (parsed.fileCount > FILE_CAP ? ` (ilk ${parsed.files.length} listelendi)` : ""),
  );
  return info;
}

interface PrimaryHeader {
  mountPoint: string;
  entryCount: number;
  seedHex: string;
  pathHashOffset: number;
  pathHashSize: number;
  encryptedHash: boolean;
  dirOffset: number;
  dirSize: number;
  encryptedDir: boolean;
}

interface EntryHeader {
  headerSize: number;
  compressed: boolean;
  method?: string;
}

/** FPakEntry tam serilestirimi (v10+): 52 B (sikistirmasiz) + blocks. */
function parsePrimaryEntryHeader(idx: Buffer, foot: { version: number; indexSize: number; indexOffset: number }, info: PakIndexInfo): EntryHeader | null {
  if (idx.length < 52) return null;
  const offset = Number(idx.readBigUInt64LE(0));
  const size = Number(idx.readBigUInt64LE(8));
  const uncSize = Number(idx.readBigUInt64LE(16));
  const flags = idx.readUInt32LE(44);
  const blockSize = idx.readUInt32LE(48);
  const compMethod = (flags >>> 23) & 0x3f;
  const deleted = (flags >>> 31) === 1;

  // saglama: IndexOffset'teki kayit kendi konumunu isaret eder (well-formed)
  const sane =
    (offset === 0 || offset === foot.indexOffset || (offset > 0 && offset < 0x100000000)) &&
    size > 0 &&
    size <= 0x40000000 &&
    uncSize > 0 &&
    uncSize <= 0x40000000 &&
    !deleted;
  if (!sane) {
    if (info.encryptedPrimary && !info.primaryDecrypted) {
      info.error = "index sifreli";
    }
    return null;
  }

  if (compMethod !== 0) {
    const method = info.compressionMethods[compMethod - 1] ?? `Comp${compMethod}`;
    if (blockSize <= 0 || uncSize > 0x40000000) return null;
    const blocks = Math.ceil(uncSize / blockSize);
    const headerSize = 52 + blocks * 16; // her blok: i64 start + i64 end
    if (headerSize + 16 > idx.length) return null;
    return { headerSize, compressed: true, method };
  }
  return { headerSize: 52, compressed: false };
}

function parsePrimaryHeader(idx: Buffer, dataStart: number, info: PakIndexInfo): PrimaryHeader | null {
  let p = dataStart;
  const mp = readFStringAt(idx, p);
  if (!mp) return null;
  p = mp.next;
  if (p + 4 + 8 + 1 + 4 + 4 + 4 + 1 + 4 + 4 + 1 > idx.length) return null;
  const entryCount = idx.readInt32LE(p); p += 4;
  const seed = idx.readBigUInt64LE(p); p += 8;
  p += 1; // bReaderHeader
  const encodedSize = idx.readInt32LE(p); p += 4;
  const pathHashOffset = idx.readInt32LE(p); p += 4;
  const pathHashSize = idx.readInt32LE(p); p += 4;
  const encHash = idx.readUInt8(p) !== 0; p += 1;
  const dirOffset = idx.readInt32LE(p); p += 4;
  const dirSize = idx.readInt32LE(p); p += 4;
  const encDir = idx.readUInt8(p) !== 0; p += 1;

  // saglama
  if (entryCount < 0 || entryCount > MAX_ENTRY_COUNT) return null;
  if (encodedSize < 0 || encodedSize > idx.length) return null;
  if (dirSize < 0 || dirSize > idx.length || dirOffset < 0) return null;
  if (pathHashSize < 0 || pathHashSize > idx.length || pathHashOffset < 0) return null;

  void encodedSize; // encoded entry blobu su asamada cozulmuyor (ileri faz)
  return {
    mountPoint: mp.value,
    entryCount,
    seedHex: seed.toString(16),
    pathHashOffset,
    pathHashSize,
    encryptedHash: encHash,
    dirOffset,
    dirSize,
    encryptedDir: encDir,
  };
}

/**
 * Alt-blob getirme: footer-sifreli index durumunda cozulmus idxRaw icinden;
 * degilse ham dosyadan (+ blob-ozel sifreleme icin AES).
 */
function blobAt(
  off: number,
  size: number,
  blobEncrypted: boolean,
  keyHex: string | undefined,
  buf: Buffer,
  idxRaw: Buffer,
  info: PakIndexInfo,
  foot: { indexOffset: number; indexSize: number },
): Buffer | null {
  if (size <= 0 || off < 0) return null;
  if (info.encryptedPrimary && info.primaryDecrypted) {
    // tum index zaten cozuldu - alt blob idxRaw icinde (index tabani koordinati)
    if (off + size > idxRaw.length) return null;
    return idxRaw.subarray(off, off + size);
  }
  if (blobEncrypted) {
    if (!keyHex) return null;
    const raw = buf.subarray(foot.indexOffset + off, Math.min(foot.indexOffset + off + pad16(size), buf.length));
    const dec = decryptAesEcb(raw, keyHex);
    if (!dec) return null;
    info.dirIndexDecrypted = true;
    return dec.subarray(0, size);
  }
  const abs = foot.indexOffset + off;
  if (abs + size > buf.length) return null;
  return buf.subarray(abs, abs + size);
}

/** FPakFullDirectoryIndex: NumFiles + kayitlar + NumDirs + dizinler. */
function parseDirectoryIndex(
  blob: Buffer,
  info: PakIndexInfo,
  indexBase: number,
): { fileCount: number; dirCount: number; files: PakIndexFileEntry[]; dirs: PakIndexDir[] } | null {
  let p = 0;
  if (blob.length < 4) return null;
  const numFiles = blob.readInt32LE(p); p += 4;
  if (numFiles < 0 || numFiles > MAX_ENTRY_COUNT) return null;

  interface RawFile { name: string; flags: number; offset: number; size: number }
  const raws: RawFile[] = [];
  for (let i = 0; i < numFiles; i++) {
    if (p + 4 > blob.length) return null;
    const f = readFStringAt(blob, p);
    if (!f) return null;
    p = f.next;
    if (p + 12 > blob.length) return null;
    const flags = blob.readUInt32LE(p); p += 4;
    const offset = blob.readInt32LE(p); p += 4;
    const size = blob.readInt32LE(p); p += 4;
    raws.push({ name: f.value, flags, offset, size });
  }
  // dizin listesi: (A) UE tarzi NumDirs sayacindan sonra kayitlar;
  // bazi ucuncu-parti paklayicilarda (B) sayac yok - blob sonuna kadar yuruyus.
  const readDirAt = (start: number): { dir: PakIndexDir; next: number } | null => {
    const d = readFStringAt(blob, start);
    if (!d) return null;
    if (d.next + 8 > blob.length) return null;
    const first = blob.readInt32LE(d.next);
    const count = blob.readInt32LE(d.next + 4);
    if (first < 0 || count < 0 || first + count > numFiles) return null;
    // sondaki "/" temizlenir (UI klasor filtresi yol-turevi dir ile eslesir)
    return { dir: { name: d.value.replace(/\/+$/, ""), first, count }, next: d.next + 8 };
  };
  const walkDirs = (start: number, cap: number): { dirs: PakIndexDir[]; next: number } => {
    const acc: PakIndexDir[] = [];
    let dp = start;
    while (dp + 4 <= blob.length && acc.length < cap) {
      const d = readDirAt(dp);
      if (!d) break;
      acc.push(d.dir);
      dp = d.next;
    }
    return { dirs: acc, next: dp };
  };

  let dirs: PakIndexDir[] = [];
  let dirCount = 0;
  let afterDirs = p;
  if (p + 4 <= blob.length) {
    const numDirs = blob.readInt32LE(p);
    if (numDirs >= 0 && numDirs <= MAX_ENTRY_COUNT) {
      const r = walkDirs(p + 4, Math.min(numDirs, DIR_CAP));
      // sayac dogrulamasi: okunan kayit sayisi sayaca esit olmali
      if (r.dirs.length === numDirs) {
        dirs = r.dirs;
        dirCount = numDirs;
        afterDirs = r.next;
      } else {
        // variant B: sayac degil, dogrudan kayit akisi
        const rb = walkDirs(p, DIR_CAP);
        if (rb.dirs.length > 0) {
          dirs = rb.dirs;
          dirCount = rb.dirs.length;
          afterDirs = rb.next;
        }
      }
    } else {
      const rb = walkDirs(p, DIR_CAP);
      dirs = rb.dirs;
      dirCount = rb.dirs.length;
      afterDirs = rb.next;
    }
  }

  // dosya kayitlarini dizin adlariyla esle (FModel klasor agaci).
  // Isimler: UE dizin indexinde tam goreli yol ("Maps/TestMap.umap") YAZAR;
  // bazi paklayicilar dizine-gore kisa ad verir - karisim tespit edilir.
  const anySlashed = raws.some((r) => r.name.includes("/"));
  const files: PakIndexFileEntry[] = [];
  const mount = info.mountPoint ?? "";
  for (let i = 0; i < raws.length && files.length < FILE_CAP; i++) {
    const r = raws[i];
    const rel = r.name.replace(/^\/+/, "");
    const dir = anySlashed ? (rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "") : dirs.find((d) => i >= d.first && i < d.first + d.count)?.name ?? "";
    const full = anySlashed
      ? mount + rel
      : dir
        ? mount + dir.replace(/^\/+/, "") + "/" + rel
        : mount + rel;
    files.push({
      name: full,
      dir,
      flags: r.flags,
      deleted: (r.flags & 1) === 1,
      offset: r.offset >= 0 ? indexBase + r.offset : 0,
      size: r.size,
    });
  }
  return { fileCount: numFiles, dirCount, files, dirs };
}
