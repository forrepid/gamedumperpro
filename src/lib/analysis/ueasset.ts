// ----------------------------------------------------------------------------
// DumperPro Online - UE .uasset/.umap derin okuyucu (property agaci)
//
// Kapsam: gamefiles.ts'teki uasset hattinin (yalnizca summary + isim
// tablosu) UZERINE: import/export tablolari + export icerigi property agaci
// + JSON disa aktarma. atenfyr/UAssetAPI (MIT) DAVRANISI referans alinmistir
// (kod kopyalamasi yok; FObjectImport/FObjectExport/FPropertyTag
// serilestirme semantigi kaynak incelemesiyle belgelendi):
//   - FObjectImport: ClassPackage FName, ClassName FName, OuterIndex i32,
//     ObjectName FName [, PackageName FName (UE4.20+, filtre-degil) ]
//     [, bImportOptional i32 (UE5.1+) ]
//   - FObjectExport: ClassIndex, SuperIndex, [TemplateIndex UE4.11+],
//     OuterIndex i32, ObjectName FName, ObjectFlags u32, SerialSize/Offset
//     (UE4.20+: i64), ForcedExport/NotForClient/NotForServer i32-bit'leri,
//     [PackageGuid 16B (UE5.2-)], [PackageFlags u32], [2-3 bit alanlar],
//     [5x i32 dependency (UE4.20+)], [ScriptSerialization 2x i64 UE5.4+]
//   - FPropertyTag (legacy): name FName, type FName, size i32, arrayIndex
//     i32, tip-basina ek FName'ler, [PropertyGuid 1B flag (+16B),
//     UE4.21+], [ext 1B UE5.3+], payload
//   - FPropertyTag (UE5.4+ PROPERTY_TAG_COMPLETE_TYPE_NAME): name FName,
//     typeName FName, length i32, flags 1B, [arrayIndex i32 flag'li],
//     [guid 16B flag'li], payload
//
// SURUM ESIGI KARARI: UAssetAPI'nin kendi ObjectVersion enum'u UE4
// FileVersionUE4 degerleriyle birebir degildir (sayim anchor'lari 522
// AUTOMATIC_VERSION'a oturmuyor); bu yuzden esik degerleri Epic
// FileVersionUE4.h kaynak degerlerinden sabitlenmistir:
//   0.7.4 DUZELTME: esik sabitleri gercek Epic FileVersionUE4.h degerleriyle
//   yeniden sabitlendi (3 bagimsiz kaynak capraz-dogrulandi: Gildor UEViewer
//   Unreal/UE4Version.h + CUE4Parse ObjectVersion.cs + UAssetAPI
//   UE4VersionToObjectVersion.cs ayni tabloyu verir):
//   VER_UE4_TemplateIndex_IN_COOKED_EXPORTS  = 508 (UE4.13; eskiden yanlis 226)
//   VER_UE4_STRUCT_GUID_IN_PROPERTY_TAG      = 441 (UE4.7;  eskiden yanlis 365)
//   VER_UE4_PROPERTY_GUID_IN_PROPERTY_TAG    = 503 (UE4.11; eskiden yanlis 372)
//   VER_UE4_INNER_ARRAY_TAG_INFO             = 500 (UE4.11; eskiden yanlis 416)
//   VER_UE4_ENGINE_VERSION_OBJECT            = 336 (eskiden yanlis 335)
//   VER_UE4_SERIALIZE_TEXT_IN_PACKAGES       = 459 (eskiden yanlis 265)
//   VER_UE4_ADDED_PACKAGE_SUMMARY_LOCALIZATION_ID = 516 (eskiden yanlis 325)
//   Eski yanlis esikler 4.13+ paketlerde ayni davranis veriyordu ( empirik
//   giris-boyutu turetimi telafi ediyordu); 4.0-4.12 arasi paketlerde export
//   giris alani kaymasina yol acabilirdi.
// Ogrek-doyrulama: tablo giris boyutlari (import/export) acik-aralik
// SPAN'indan (ImportOffset-ExportOffset, ilk export SerialOffset) IKI
// GEMLI turetilir; surum esigiyle uyusmayan dosyalarda dogru layout secilir
// (durus uyarisi notes'a yazilir).
//
// ONEMLI NOTLAR:
//   1) OKUMA-ONLY: yazma/duzenleme kapsam disi (save editor hatti baska modul).
//   2) Unversioned (PKG_UnversionedProperties): property tag'leri diske yazilmaz;
//      0.7.3 itibariyla GECERLI bir .usmap verildiginde schema tabanli yuruyus
//      yapilir (unversioned.ts - UAssetAPI FUnversionedHeader + MainSerializer
//      unversioned kolu birebir); usmap yoksa notes'a yazilir ve yalnizca
//      Kismet bytecode yuruyusu denenir.
//   3) Payload yuruyusu size-bounded (tagged); unversioned'da tag olmadigindan
//      boyut bilgisi de yoktur - schema dogruysa deger akisi birebir yuruyur.
//      Uyumsuzlukta export kesilir + note (UAssetAPI "robust fail-safe").
//   4) Asla throw etmez: truncation -> partial + error/notes.
// ----------------------------------------------------------------------------

import type {
  UassetDeepInfo,
  UassetExportEntry,
  UassetImportEntry,
  UassetPropNode,
  UsmapInfo,
} from "./types";
import { walkKismet } from "./kismet";
import {
  buildSchemaIndex,
  readSoftObjectPathList,
  walkUnversionedProps,
  type UnvCur,
  type UnvCtx,
} from "./unversioned";

// --- sabitler ---------------------------------------------------------------

const UASSET_MAGIC = 0x9e2a83c1;
const PKG_FILTER_EDITOR_ONLY = 0x80000000;

// Kismet bytecode tasiyan UStruct siniflari (UAssetAPI StructExport kapsami;
// 0.7.2: script konumu = property listesinden sonra 2x i32 + storage)
const KISMET_CLASS_GATES = new Set(["Function", "UbergraphPage", "BlueprintGeneratedClass", "ScriptStruct"]);
const CAP_MAX_SCRIPT = 8 * 1024 * 1024;

// 0.7.4: Epic FileVersionUE4.h gercek degerleri (capraz-dogrulandi: Gildor
// UEViewer + CUE4Parse + UAssetAPI ayni tablo; bkz. dosya basindaki not)
const VER_TEMPLATEINDEX = 508;
const VER_STRUCT_GUID = 441;
const VER_PROP_GUID = 503;
const VER_INNER_ARRAY_TAG = 500;
const VER_ENGINE_VERSION_OBJECT = 336;
const VER_LOCALIZATION_ID = 516;
const VER_TEXT_IN_PACKAGES = 459;
void VER_ENGINE_VERSION_OBJECT;
void VER_LOCALIZATION_ID;
void VER_TEXT_IN_PACKAGES;

const UE5_INITIAL = 1000;
const UE5_NEW_TAG_FORMAT = 1012; // PROPERTY_TAG_COMPLETE_TYPE_NAME
const UE5_TAG_EXT = 1011; // PROPERTY_TAG_EXTENSION_AND_OVERRIDABLE_SERIALIZATION
const UE5_SOFTOBJECTPATH_LIST = 1008;
const UE5_NAMES_REFERENCED = 1001; // LocalizationId kaldirildi

const CAP_MAX_NAMES = 50_000;
const CAP_MAX_IMPORTS = 50_000;
const CAP_MAX_EXPORTS = 2_000;
const CAP_MAX_PROPS_PER_EXPORT = 5_000;
const CAP_MAX_TOTAL_PROPS = 200_000;
const CAP_MAX_DEPTH = 12;

// --- alt duzey okuyucu ------------------------------------------------------

interface Cur {
  buf: Buffer;
  p: number;
  end: number; // yuruyus ust siniri (payload end vb.)
}

function u8(c: Cur): number | null {
  if (c.p + 1 > c.end) return null;
  return c.buf[c.p++];
}
function i16(c: Cur): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readInt16LE(c.p);
  c.p += 2;
  return v;
}
function i32(c: Cur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readInt32LE(c.p);
  c.p += 4;
  return v;
}
function u32(c: Cur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readUInt32LE(c.p);
  c.p += 4;
  return v;
}
function i64(c: Cur): number | null {
  if (c.p + 8 > c.end) return null;
  const v = Number(c.buf.readBigInt64LE(c.p));
  c.p += 8;
  return v;
}
function f32(c: Cur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readFloatLE(c.p);
  c.p += 4;
  return v;
}
function f64(c: Cur): number | null {
  if (c.p + 8 > c.end) return null;
  const v = c.buf.readDoubleLE(c.p);
  c.p += 8;
  return v;
}
function bytes(c: Cur, n: number): Buffer | null {
  if (n < 0 || c.p + n > c.end) return null;
  const b = c.buf.subarray(c.p, c.p + n);
  c.p += n;
  return b;
}
function skip(c: Cur, n: number): boolean {
  if (n < 0 || c.p + n > c.end) return false;
  c.p += n;
  return true;
}

// FString: i32 boyut + utf8 (pozitif) / utf16le (negatif). null'lu sonlandirici dahil.
function fstring(c: Cur): string | null {
  const len = i32(c);
  if (len === null) return null;
  if (len === 0) return "";
  const abs = Math.abs(len);
  if (abs > 16384 || c.p + abs > c.end) return null;
  const raw = c.buf.subarray(c.p, c.p + abs);
  c.p += abs;
  try {
    if (len < 0) {
      let s = "";
      for (let j = 0; j + 1 < raw.length; j += 2) s += String.fromCharCode(raw.readUInt16LE(j));
      return s.replace(/\0+$/, "");
    }
    return raw.toString("utf8").replace(/\0+$/, "");
  } catch {
    return null;
  }
}

// --- isim tablosu -----------------------------------------------------------

interface NameTable {
  names: string[];
  ok: boolean;
}

function readNameTable(
  buf: Buffer,
  off: number,
  count: number,
  out: string[],
  ue5Hash: boolean,
): boolean {
  if (count <= 0 || count > CAP_MAX_NAMES) return false;
  if (off <= 0 || off >= buf.length) return false;
  let p = off;
  const n = Math.min(count, CAP_MAX_NAMES);
  for (let i = 0; i < n; i++) {
    if (p + 4 > buf.length) return false;
    const len = buf.readInt32LE(p);
    p += 4;
    const abs = Math.abs(len);
    if (abs === 0) {
      out.push("");
      continue;
    }
    if (abs > 1024 || p + abs > buf.length) return false;
    const raw = buf.subarray(p, p + abs);
    p += abs;
    if (len < 0) {
      let s = "";
      for (let j = 0; j + 1 < raw.length; j += 2) s += String.fromCharCode(raw.readUInt16LE(j));
      out.push(s.replace(/\0+$/, ""));
    } else {
      out.push(raw.toString("latin1").replace(/\0+$/, ""));
    }
    if (ue5Hash) p += 4; // UE5: NonAscii hash u32
  }
  return true;
}

// FName: i32 mapIdx + u32 number; idx 0 = "None"
function makeFname(names: string[], mapIdx: number, num: number): string {
  const base = mapIdx >= 0 && mapIdx < names.length ? names[mapIdx] : `?FName${mapIdx}?`;
  return num > 0 ? `${base}_${num - 1}` : base;
}

// --- ozet yuruyusu -----------------------------------------------------------

interface Summary {
  legacy: number;
  ue4: number;
  ue5: number | undefined;
  licensee: number;
  totalHeaderSize: number;
  packageFlags: number;
  nameCount: number;
  nameOffset: number;
  exportCount: number;
  exportOffset: number;
  importCount: number;
  importOffset: number;
  softPathCount: number;
  softPathOffset: number;
  engineVersion: string;
  unversioned: boolean;
}

/** 0.7.4: ozet ozeti + custom version GUID ciftleri (mesh.ts kullanir) */
export interface UassetSummaryLight extends Summary {
  customVersions: { guid: [number, number, number, number]; version: number }[];
}

// LocalizationId + GatherableTextData alanlari (325/265 esikleri) surume gore
// degisir; iki olasilik da denenir, ExportOffset/ImportOffset'i header
// icine dusuren secilir (empirik doyrulama - yorumdaki ONEMLI NOTLAR'a bak).
function resolveSummaryVariant(
  buf: Buffer,
  at: number,
  nameOffset: number,
): { localization: boolean; gatherable: boolean; after: number } | null {
  // LocalizationId (FString) ve GatherableTextData (2x i32) alanlari surume
  // gore opsiyonel; iki ihtimal de denenir, ExportOffset/ImportOffset'i
  // saglam araliga dusuren secilir (empirik doyrulama).
  const variants: [boolean, boolean][] = [
    [false, false],
    [true, false],
    [false, true],
    [true, true],
  ];
  for (const [locId, gather] of variants) {
    let p = at;
    if (locId) {
      if (p + 4 > buf.length) return null;
      const len = buf.readInt32LE(p);
      const abs = Math.abs(len);
      if (abs > 16384 || p + 4 + abs > buf.length) return null;
      p += 4 + abs;
    }
    if (gather) p += 8; // GatherableTextDataCount + GatherableTextDataOffset
    if (p + 16 > buf.length) return null;
    const exportCount = buf.readInt32LE(p);
    const exportOffset = buf.readInt32LE(p + 4);
    const importCount = buf.readInt32LE(p + 8);
    const importOffset = buf.readInt32LE(p + 12);
    const sane =
      exportCount >= 0 &&
      importCount >= 0 &&
      exportOffset > nameOffset &&
      importOffset >= nameOffset &&
      importOffset <= exportOffset &&
      exportOffset < buf.length &&
      importOffset < buf.length &&
      // kisinin adi tablosundan sonra geldigi; export/import konumlari sahte
      // variant'ta genelde 0/1 olur - bu yüzden nameOffset esigi kritik
      exportCount > 0 === exportOffset > 0;
    if (sane) return { localization: locId, gatherable: gather, after: p + 16 };
  }
  return null;
}

function readSummary(buf: Buffer): { s: UassetSummaryLight; notes: string[] } | null {
  const notes: string[] = [];
  if (buf.length < 64) return null;
  if (buf.readUInt32LE(0) !== UASSET_MAGIC) return null;
  let p = 4;
  const legacy = buf.readInt32LE(p);
  p += 4;
  if (legacy !== -4) p += 4; // LegacyUE3Version
  const ue4 = buf.readInt32LE(p);
  p += 4;
  let ue5: number | undefined;
  if (legacy <= -8) {
    ue5 = buf.readInt32LE(p);
    p += 4;
  }
  const licensee = buf.readInt32LE(p);
  p += 4;
  // UE5 PACKAGE_SAVED_HASH (UE5.6+) hiza bakmayan varyant: desteklenmez
  if (ue5 !== undefined && ue5 >= 1016) {
    notes.push("UE5.6+ (PACKAGE_SAVED_HASH) ozeti desteklenmiyor - kisim parse");
  }
  // custom versions (0.7.4: mesh.ts custom-version esikleri icin GUID+deger
  // ciftleri yakalanir - FRenderingObjectVersion vb. esikler birebir cozulur)
  const cvCount = buf.readInt32LE(p);
  p += 4;
  if (cvCount < 0 || cvCount > 4096) {
    notes.push("custom version sayisi gecersiz");
    return null;
  }
  const customVersions: { guid: [number, number, number, number]; version: number }[] = [];
  for (let i = 0; i < cvCount; i++) {
    if (p + 20 > buf.length) return null;
    customVersions.push({
      guid: [
        buf.readUInt32LE(p),
        buf.readUInt32LE(p + 4),
        buf.readUInt32LE(p + 8),
        buf.readUInt32LE(p + 12),
      ],
      version: buf.readInt32LE(p + 16),
    });
    p += 20;
  }
  if (p + 4 > buf.length) return null;
  const totalHeaderSize = buf.readInt32LE(p);
  p += 4;
  // FolderName FString
  {
    const len = buf.readInt32LE(p);
    p += 4;
    if (len !== 0) {
      const abs = Math.abs(len);
      if (abs > 4096 || p + abs > buf.length) return null;
      p += abs;
    }
  }
  if (p + 8 > buf.length) return null;
  const packageFlags = buf.readUInt32LE(p);
  p += 4;
  const nameCount = buf.readInt32LE(p);
  p += 4;
  const nameOffset = buf.readInt32LE(p);
  p += 4;
  let softPathCount = 0;
  let softPathOffset = 0;
  if (ue5 !== undefined && ue5 >= UE5_SOFTOBJECTPATH_LIST) {
    softPathCount = buf.readInt32LE(p);
    softPathOffset = buf.readInt32LE(p + 4);
    p += 8; // SoftObjectPathsCount/Offset
  }
  const headerBound = Math.min(totalHeaderSize > 0 ? totalHeaderSize : buf.length, buf.length);
  if (p >= headerBound) return null;
  const variant = resolveSummaryVariant(buf, p, nameOffset);
  if (!variant) {
    notes.push("ozet alan varyanti cozulemedi (LocalizationId/Gatherable)");
    return null;
  }
  if (variant.localization) notes.push("LocalizationId alani okundu (atlandi)");
  if (variant.gatherable) notes.push("GatherableTextData alanlari atlandi (konum)");
  const q = variant.after - 16;
  const exportCount = buf.readInt32LE(q);
  const exportOffset = buf.readInt32LE(q + 4);
  const importCount = buf.readInt32LE(q + 8);
  const importOffset = buf.readInt32LE(q + 12);
  // engine version: SavedByEngineVersion daha derinde; burada surum numaralari
  // ObjectVersionUE5 1000-tabanli, FileVersionUE4 522=4.27; tam surum ancak
  // SavedByEngineVersion'dan gelir (faz 2) - burada ham surum sayisi verilir
  const engineVersion = ue5 !== undefined ? `UE5 (v${ue5})` : `UE4 (v${ue4 >= 0 ? ue4 : 0})`;
  const unversioned = (packageFlags & 0x00000010) !== 0; // PKG_UnversionedProperties
  return {
    s: {
      legacy,
      ue4,
      ue5,
      licensee,
      totalHeaderSize,
      packageFlags,
      nameCount,
      nameOffset,
      exportCount,
      exportOffset,
      importCount,
      importOffset,
      softPathCount,
      softPathOffset,
      engineVersion,
      unversioned,
      customVersions,
    },
    notes,
  };
}

// --- import tablosu ----------------------------------------------------------

function parseImports(
  buf: Buffer,
  s: Summary,
  names: string[],
  notes: string[],
): { imports: UassetImportEntry[]; entrySize: number } {
  const imports: UassetImportEntry[] = [];
  // empirik giris boyutu: span = ExportOffset - ImportOffset (import tablosu
  // export'tan once gelir); giris sayisina tam bolunmeli
  let entrySize = 0;
  if (s.importCount > 0 && s.importOffset > 0 && s.exportOffset > s.importOffset) {
    const span = s.exportOffset - s.importOffset;
    const cand = Math.floor(span / s.importCount);
    const valid = [28, 32, 36, 40];
    if (valid.includes(cand) && cand * s.importCount === span) entrySize = cand;
    else if (valid.includes(cand)) entrySize = cand; // ustu dolgulu son giris tolerans
  }
  if (!entrySize) {
    // surum esigi tahmini: UE4 = 28 (filterEditorOnly), UE4.20+ filtre-degil 36,
    // UE5.1+ = 32/40
    const filtered = (s.packageFlags & PKG_FILTER_EDITOR_ONLY) !== 0;
    if (s.ue5 !== undefined) entrySize = s.ue5 >= 1003 ? (filtered ? 32 : 40) : 28;
    else if (s.ue4 >= 261 && !filtered) entrySize = 36;
    else entrySize = 28;
    notes.push(`import giris boyutu empirik olarak turetilemedi, surum esigi kullanildi (${entrySize} B)`);
  }
  const cnt = Math.min(s.importCount, CAP_MAX_IMPORTS);
  let p = s.importOffset;
  for (let i = 0; i < cnt; i++) {
    if (p + 28 > buf.length || p + entrySize > buf.length) break;
    // FObjectImport: ClassPackage FName(8), ClassName FName(8), OuterIndex
    // i32(4), ObjectName FName(8) = 28B; [+ PackageName FName(8) UE4.20+
    // filtre-degil] [+ bImportOptional i32(4) UE5.1+]
    const clsNameIdx = buf.readInt32LE(p + 8);  // ClassName FName idx
    const outer = buf.readInt32LE(p + 16);      // OuterIndex (ClassName num sonrasi)
    const objNameIdx = buf.readInt32LE(p + 20); // ObjectName FName idx
    void outer;
    imports.push({
      index: i,
      className: makeFname(names, clsNameIdx, 0),
      objectName: makeFname(names, objNameIdx, 0),
    });
    p += entrySize;
  }
  return { imports, entrySize };
}

// FPackageIndex: >0 export (idx-1), <0 import (-idx-1), 0 null
function resolveIndex(
  idx: number,
  imports: UassetImportEntry[],
  exports: UassetExportEntry[],
): string | undefined {
  if (idx === 0) return undefined;
  if (idx < 0) {
    const i = -idx - 1;
    const imp = imports[i];
    if (!imp) return `?import${i}?`;
    return imp.objectName;
  }
  const e = exports[idx - 1];
  return e ? e.name : `?export${idx - 1}?`;
}

// --- export tablosu ----------------------------------------------------------

function parseExports(
  buf: Buffer,
  s: Summary,
  names: string[],
  imports: UassetImportEntry[],
  notes: string[],
): { exports: UassetExportEntry[]; entrySize: number; firstSerial: number; relaxed: boolean } | null {
  void imports;
  if (s.exportCount <= 0) return { exports: [], entrySize: 0, firstSerial: 0, relaxed: false };
  if (s.exportOffset <= 0 || s.exportOffset >= buf.length) return null;
  // SerialSize/SerialOffset sabit konumda: ClassIndex4+SuperIndex4+Template4+
  // Outer4+ObjectName8+Flags4 = 28B sonra SerialSize (i64: 28..36, i32: 28..32),
  // SerialOffset (i64: 36..44, i32: 32..36). Giris boyutu EMPIRIK:
  // entrySize = (ilk SerialOffset - ExportOffset)/ExportCount.
  // 0.7.4: cooked paketlerde export verisi .uexp'e tasiyabilir (split yukleme)
  // -> ikinci GEVSEK turetim: off+size > buf.length kabul edilir (akis uexp'te
  // devam eder; mesh.ts birlesik buffer kullanir). Durust not yazilir.
  const base = s.exportOffset;
  let entrySize = 0;
  let firstSerial = 0;
  let relaxed = false;
  const derive = (size: number, off: number, minE: number, maxE: number, allowOverflow = false): boolean => {
    if (off <= base || off > buf.length || size < 0) return false;
    if (!allowOverflow && off + size > buf.length) return false;
    const span = off - base;
    if (span % s.exportCount !== 0) return false;
    const e = span / s.exportCount;
    if (e < minE || e > maxE) return false;
    entrySize = e;
    firstSerial = off;
    return true;
  };
  // i64 serial (UE4.20+): size@28 off@36 (giris 100-120 B)
  if (base + 44 <= buf.length) {
    derive(Number(buf.readBigInt64LE(base + 28)), Number(buf.readBigInt64LE(base + 36)), 80, 140);
  }
  // i32 serial (UE4.19-): size@28 off@32 (giris ~68-88 B)
  if (!entrySize && base + 36 <= buf.length) {
    derive(buf.readInt32LE(base + 28), buf.readInt32LE(base + 32), 56, 96);
  }
  // gevsek turetim: export verisi dosya sinirini asiyor (split .uasset/.uexp)
  if (!entrySize && base + 44 <= buf.length) {
    if (derive(Number(buf.readBigInt64LE(base + 28)), Number(buf.readBigInt64LE(base + 36)), 80, 140, true)) {
      relaxed = true;
      notes.push("export verisi dosya sinirini asiyor (.uexp birlesik akisi varsayildi)");
    } else if (base + 36 <= buf.length && derive(buf.readInt32LE(base + 28), buf.readInt32LE(base + 32), 56, 96, true)) {
      relaxed = true;
      notes.push("export verisi dosya sinirini asuyor (.uexp birlesik akisi varsayildi)");
    }
  }
  if (!entrySize) return null;
  const i64Serial = entrySize >= 80;
  const exports: UassetExportEntry[] = [];
  const cnt = Math.min(s.exportCount, CAP_MAX_EXPORTS);
  let p = base;
  for (let i = 0; i < cnt; i++) {
    if (p + entrySize > buf.length) break;
    const classIdx = buf.readInt32LE(p);
    const superIdx = buf.readInt32LE(p + 4);
    let q = p + 8;
    const hasTemplate = s.ue4 >= VER_TEMPLATEINDEX || s.ue5 !== undefined;
    if (hasTemplate) q += 4; // TemplateIndex
    const outer = buf.readInt32LE(q);
    q += 4;
    const objNameIdx = buf.readInt32LE(q);
    q += 8; // ObjectName FName (idx + number)
    const flags = buf.readUInt32LE(q);
    q += 4;
    let serialSize: number;
    let serialOffset: number;
    if (i64Serial) {
      serialSize = Number(buf.readBigInt64LE(q));
      serialOffset = Number(buf.readBigInt64LE(q + 8));
    } else {
      serialSize = buf.readInt32LE(q);
      serialOffset = buf.readInt32LE(q + 4);
    }
    if (serialOffset < base || (!relaxed && serialOffset + serialSize > buf.length)) {
      // ilk giriste dogrulanmisti; sonraki girislerde sapma -> kes
      // (gevsek modda .uexp'e tasan export'lar kabul edilir)
      break;
    }
    const name = makeFname(names, objNameIdx & 0xffffffff, 0);
    // ClassIndex import'a cizer (<0): import className + objectName
    let className = "?class?";
    let superName: string | undefined;
    if (classIdx < 0) {
      const imp = imports[-classIdx - 1];
      if (imp) className = imp.objectName;
    } else if (classIdx > 0) {
      className = makeFname(names, classIdx, 0);
    }
    if (superIdx < 0) {
      const imp = imports[-superIdx - 1];
      if (imp) superName = imp.objectName;
    } else if (superIdx > 0 && superIdx - 1 < exports.length) {
      superName = exports[superIdx - 1].name;
    }
    exports.push({
      index: i,
      name,
      className,
      superName,
      offset: serialOffset,
      size: serialSize,
      propCount: 0,
      note: (flags & 0x1) ? "RF_Public" : undefined,
    });
    p += entrySize;
  }
  return { exports, entrySize, firstSerial, relaxed };
}

// --- property agaci ----------------------------------------------------------

interface WalkCtx {
  buf: Buffer;
  names: string[];
  imports: UassetImportEntry[];
  exports: UassetExportEntry[];
  ue4: number;
  ue5: number | undefined;
  newTag: boolean;
  totalProps: { n: number };
  notes: string[];
  hasStructGuid: boolean;
  hasPropGuid: boolean;
  hasExt: boolean;
}

function pkgIndexToStr(ctx: WalkCtx, idx: number): string | null {
  if (idx === 0) return "null";
  if (idx < 0) {
    const i = -idx - 1;
    const imp = ctx.imports[i];
    return imp ? imp.objectName : `?import${i}?`;
  }
  const e = ctx.exports[idx - 1];
  return e ? e.name : `?export${idx - 1}?`;
}

// tek tag oku; null = "None" (liste sonu) veya hata
function readOneTag(ctx: WalkCtx, c: Cur, depth: number): UassetPropNode | null {
  const startP = c.p;
  const nameIdx = i32(c);
  if (nameIdx === null) return null;
  const nameNum = u32(c);
  if (nameNum === null) return null;
  const name = makeFname(ctx.names, nameIdx, nameNum);
  if (name === "None") return null; // liste sonu

  let type: string;
  let structType: string | undefined;
  let arrayIndex = 0;
  let payloadSize = 0;

  if (ctx.newTag) {
    const typeIdx = i32(c);
    const typeNum = u32(c);
    if (typeIdx === null || typeNum === null) return null;
    type = makeFname(ctx.names, typeIdx, typeNum);
    // yeni format: typeName parameters (StructProperty(structType) vb.); basit
    // yuruyuste parameter'lar atlanamaz - tip FName'i tek; StructProperty'de
    // structType parametresi payload oncesi FName olarak okunamaz, bu yuzden
    // yalnizca tip adi kullanilir (faz 2: tam typeName yuruyusu)
    payloadSize = i32(c) ?? 0;
    const flags = u8(c);
    if (flags === null) return null;
    if (flags & 0x02) {
      arrayIndex = i32(c) ?? 0;
    }
    if (flags & 0x04) {
      if (!skip(c, 16)) return null;
    }
    if (type === "StructProperty") {
      // structType yeni formatta typeName parametresidir; payload'dan once
      // 16B StructGuid flag'i yok - payload dogrudan baslar
    }
  } else {
    const typeIdx = i32(c);
    const typeNum = u32(c);
    if (typeIdx === null || typeNum === null) return null;
    type = makeFname(ctx.names, typeIdx, typeNum);
    payloadSize = i32(c) ?? 0;
    arrayIndex = i32(c) ?? 0;
    if (arrayIndex !== 0 && arrayIndex !== 0x80000000) {
      // arrayIndex > 0: array of property (legacy TMap/Set) - degere katma
    }
    // tip-basina ek baslik alanlari
    if (type === "ByteProperty") {
      const t = i32(c);
      const n = u32(c);
      if (t === null || n === null) return null;
      const enumType = makeFname(ctx.names, t, n);
      if (enumType !== "None") structType = enumType;
    } else if (type === "EnumProperty") {
      const t = i32(c);
      const n = u32(c);
      if (t === null || n === null) return null;
      const enumType = makeFname(ctx.names, t, n);
      if (enumType !== "None") structType = enumType;
    } else if (type === "StructProperty") {
      const t = i32(c);
      const n = u32(c);
      if (t === null || n === null) return null;
      structType = makeFname(ctx.names, t, n);
      if (ctx.hasStructGuid) {
        if (!skip(c, 16)) return null;
      }
    } else if (type === "ArrayProperty" || type === "SetProperty") {
      const t = i32(c);
      const n = u32(c);
      if (t === null || n === null) return null;
      const inner = makeFname(ctx.names, t, n);
      if (inner !== "None") structType = inner;
    } else if (type === "MapProperty") {
      const t = i32(c);
      const n = u32(c);
      if (t === null || n === null) return null;
      const key = makeFname(ctx.names, t, n);
      const t2 = i32(c);
      const n2 = u32(c);
      if (t2 === null || n2 === null) return null;
      const val = makeFname(ctx.names, t2, n2);
      structType = `${key}->${val}`;
    } else if (type === "BoolProperty") {
      const v = u8(c);
      if (v === null) return null;
      // bool degeri tag icinde; payload yok (size 0)
      const node: UassetPropNode = {
        name,
        type,
        value: v !== 0,
        size: 0,
      };
      if (arrayIndex > 0) node.structType = `[${arrayIndex}]`;
      if (ctx.hasPropGuid) {
        const g = u8(c);
        if (g === null) return null;
        if (g !== 0 && !skip(c, 16)) return null;
      }
      if (ctx.hasExt) {
        const e = u8(c);
        if (e === null) return null;
        if (e & 0x01 && !skip(c, 5)) return null;
      }
      return node;
    }
    if (ctx.hasPropGuid && type !== "BoolProperty") {
      const g = u8(c);
      if (g === null) return null;
      if (g !== 0 && !skip(c, 16)) return null;
    }
    if (ctx.hasExt && type !== "BoolProperty") {
      const e = u8(c);
      if (e === null) return null;
      if (e & 0x01 && !skip(c, 5)) return null;
    }
  }

  // payload
  const payloadStart = c.p;
  const value = readPayload(ctx, c, type, structType, payloadSize, depth);
  if (value === null) {
    c.p = c.end; // bu listeyi kes
    return { name, type, value: null, size: payloadSize };
  }
  const used = c.p - payloadStart;
  if (used > payloadSize + 32) {
    ctx.notes.push(`tag "${name}" (${type}) payload tasma: beklenen ${payloadSize}, okunan ${used}`);
  }
  // size'a uymayan fark yiyilir (guvenli: sonraki tag bozuk olabilir -> kes)
  const rest = payloadSize - used;
  if (rest > 0 && rest < 65536) skip(c, rest);
  const node: UassetPropNode = { name, type, value: value.value, size: payloadSize };
  if (structType) node.structType = structType;
  if (value.children) node.children = value.children;
  if (arrayIndex > 0) node.size = payloadSize * arrayIndex;
  void startP;
  return node;
}

// payload oku; donus: {value, children?}
function readPayload(
  ctx: WalkCtx,
  c: Cur,
  type: string,
  structType: string | undefined,
  size: number,
  depth: number,
): { value: string | number | boolean | null; children?: UassetPropNode[] } | null {
  if (ctx.totalProps.n >= CAP_MAX_TOTAL_PROPS) return null;
  ctx.totalProps.n++;
  const end = c.p + size > c.end ? c.end : c.p + size;

  switch (type) {
    case "BoolProperty":
      return { value: true }; // deger tag'de okundu
    case "IntProperty": {
      const v = i32(c);
      return v === null ? null : { value: v };
    }
    case "Int64Property":
    case "UInt64Property": {
      const v = i64(c);
      return v === null ? null : { value: v };
    }
    case "FloatProperty": {
      const v = f32(c);
      return v === null ? null : { value: Math.round(v * 1e5) / 1e5 };
    }
    case "DoubleProperty": {
      const v = f64(c);
      return v === null ? null : { value: Math.round(v * 1e9) / 1e9 };
    }
    case "ByteProperty": {
      if (size === 1) {
        const v = u8(c);
        return v === null ? null : { value: v };
      }
      if (size === 8) {
        const t = i32(c);
        const n = u32(c);
        return t === null || n === null ? null : { value: makeFname(ctx.names, t, n) };
      }
      // byte dizi (size > 1 ve structType yok): hex ozet
      const b = bytes(c, Math.min(size, 4096));
      if (b === null) return null;
      const head = Array.from(b.subarray(0, 16))
        .map((x) => x.toString(16).padStart(2, "0"))
        .join(" ");
      return { value: `byte[${size}] ${head}${size > 16 ? " ..." : ""}` };
    }
    case "NameProperty": {
      const t = i32(c);
      const n = u32(c);
      return t === null || n === null ? null : { value: makeFname(ctx.names, t, n) };
    }
    case "StrProperty": {
      const v = fstring(c);
      return v === null ? null : { value: v };
    }
    case "ObjectProperty":
    case "SoftObjectProperty":
    case "AssetObjectProperty": {
      const v = i32(c);
      return v === null ? null : { value: pkgIndexToStr(ctx, v) };
    }
    case "EnumProperty": {
      const t = i32(c);
      const n = u32(c);
      return t === null || n === null ? null : { value: makeFname(ctx.names, t, n) };
    }
    case "DelegateProperty": {
      const v = i32(c);
      const t = i32(c);
      const n = u32(c);
      return v === null || t === null || n === null
        ? null
        : { value: `${pkgIndexToStr(ctx, v)} -> ${makeFname(ctx.names, t, n)}` };
    }
    case "MulticastDelegateProperty": {
      const cnt = i32(c);
      if (cnt === null || cnt < 0 || cnt > 4096) return null;
      const items: string[] = [];
      for (let i = 0; i < cnt; i++) {
        const v = i32(c);
        const t = i32(c);
        const n = u32(c);
        if (v === null || t === null || n === null) return null;
        items.push(`${pkgIndexToStr(ctx, v)} -> ${makeFname(ctx.names, t, n)}`);
      }
      return { value: items.join("; ") };
    }
    case "InterfaceProperty": {
      if (!skip(c, 12)) return null;
      return { value: "(interface)" };
    }
    case "StructProperty":
    case "RawStructProperty": {
      if (depth >= CAP_MAX_DEPTH) {
        c.p = end;
        return { value: `(derinlik limiti ${CAP_MAX_DEPTH})` };
      }
      const children = readTagList(ctx, c, end, depth + 1);
      return { value: structType ?? "struct", children };
    }
    case "ArrayProperty":
    case "SetProperty": {
      const cnt = i32(c);
      if (cnt === null || cnt < 0 || cnt > 1_000_000) return null;
      const inner = structType ?? "ObjectProperty";
      if (inner === "StructProperty") {
        return readArrayOfStructs(ctx, c, end, cnt, depth, false);
      }
      const children: UassetPropNode[] = [];
      for (let i = 0; i < Math.min(cnt, CAP_MAX_PROPS_PER_EXPORT); i++) {
        if (c.p >= end) break;
        const el = readScalarElement(ctx, c, inner, end);
        if (el === null) break;
        children.push({ name: `[${i}]`, type: inner, value: el.value });
      }
      if (cnt > CAP_MAX_PROPS_PER_EXPORT)
        ctx.notes.push(`array eleman kepeni (${cnt} > ${CAP_MAX_PROPS_PER_EXPORT})`);
      return { value: `${type}(${inner})[${cnt}]`, children };
    }
    case "MapProperty": {
      const nk = i32(c); // numKeysToRemove (legacy)
      if (nk === null || nk < 0 || nk > 1_000_000) return null;
      const cnt = i32(c); // numEntries
      if (cnt === null || cnt < 0 || cnt > 1_000_000) return null;
      const parts = (structType ?? "ObjectProperty->ObjectProperty").split("->");
      const keyType = parts[0] || "ObjectProperty";
      const valType = parts[1] || "ObjectProperty";
      const children: UassetPropNode[] = [];
      for (let i = 0; i < Math.min(cnt, 2048); i++) {
        if (c.p >= end) break;
        const k = readScalarElement(ctx, c, keyType, end);
        const v = readScalarElement(ctx, c, valType, end);
        if (k === null || v === null) break;
        children.push({
          name: `[${i}]`,
          type: "Pair",
          value: null,
          children: [
            { name: "anahtar", type: keyType, value: k.value, children: k.children },
            { name: "deger", type: valType, value: v.value, children: v.children },
          ],
        });
      }
      if (cnt > 2048) ctx.notes.push(`map cift kepeni (${cnt})`);
      return { value: `Map(${keyType}->${valType})[${cnt}]`, children };
    }
    case "TextProperty": {
      // faz 1: ham ozet (history tabanli cozumleme faz 2)
      const b = bytes(c, Math.min(size, 64));
      if (b === null) return null;
      return { value: `(text ${size} B)` };
    }
    case "FieldPathProperty": {
      if (!skip(c, size)) return null;
      return { value: "(fieldpath)" };
    }
    default: {
      // bilinmeyen: payload'i yiyerek ilerle (robust fail-safe)
      const ok = skip(c, size);
      if (!ok) return null;
      ctx.notes.push(`bilinmeyen property tipi: ${type} (${size} B)`);
      return { value: `(bilinmeyen ${type})` };
    }
  }
}

// struct dizi elemanlari: UE4.21+ (INNER_ARRAY_TAG_INFO) inner-tag-info'lu;
// oncesi: dogrudan eleman listesi (limit: None sonlandirici ile eleman basina)
function readArrayOfStructs(
  ctx: WalkCtx,
  c: Cur,
  end: number,
  cnt: number,
  depth: number,
  isSet: boolean,
): { value: string | number | boolean | null; children?: UassetPropNode[] } | null {
  void isSet;
  const inner = ctx.ue4 >= VER_INNER_ARRAY_TAG || ctx.ue5 !== undefined;
  let structLen = -1;
  let structType: string | undefined;
  if (inner && cnt > 0) {
    // [name FName][arrayType FName][structLength i64][structType FName][structGuid 16B][guidFlag 1B]
    const t1 = i32(c);
    const n1 = u32(c);
    const t2 = i32(c);
    const n2 = u32(c);
    const len = i64(c);
    const t3 = i32(c);
    const n3 = u32(c);
    if (t1 === null || n1 === null || t2 === null || n2 === null || len === null || t3 === null || n3 === null)
      return null;
    structLen = len;
    structType = makeFname(ctx.names, t3, n3);
    skip(c, 16);
    const g = u8(c);
    if (g === null) return null;
    if (g !== 0 && !skip(c, 16)) return null;
    void t1;
    void n1;
    void t2;
    void n2;
  }
  const children: UassetPropNode[] = [];
  const max = Math.min(cnt, 4096);
  for (let i = 0; i < max; i++) {
    if (c.p >= end) break;
    const elEnd = structLen >= 0 ? Math.min(c.p + structLen, end) : end;
    const sub: Cur = { buf: c.buf, p: c.p, end: elEnd };
    const kids = readTagList(ctx, sub, elEnd, depth + 1);
    c.p = sub.p;
    if (kids.length === 0 && structLen > 0) break;
    children.push({ name: `[${i}]`, type: "StructProperty", value: structType ?? "struct", children: kids });
    if (structLen < 0) {
      // eski format: eleman siniri bilinmiyor; None sonrasi eleman basina
      // dogru yuruyus riskli - ilk elemandan sonra kes (note)
      if (i === 0 && cnt > 1) ctx.notes.push("eski UE4 struct-array: eleman sinirlari tahmin edilemiyor, ilk eleman gosterildi");
      break;
    }
  }
  if (cnt > max) ctx.notes.push(`struct array kepeni (${cnt} > 4096)`);
  return { value: `StructProperty[${cnt}]`, children };
}

// skaler dizi/set/map elemani (tag yok)
function readScalarElement(
  ctx: WalkCtx,
  c: Cur,
  type: string,
  end: number,
): { value: string | number | boolean | null; children?: UassetPropNode[] } | null {
  switch (type) {
    case "IntProperty":
    case "Int32Property": {
      if (c.p + 4 > end) return null;
      const v = c.buf.readInt32LE(c.p);
      c.p += 4;
      return { value: v };
    }
    case "Int64Property":
    case "UInt64Property":
    case "DoubleProperty": {
      if (c.p + 8 > end) return null;
      const v = type === "DoubleProperty" ? c.buf.readDoubleLE(c.p) : Number(c.buf.readBigInt64LE(c.p));
      c.p += 8;
      return { value: Math.round(v * 1e9) / 1e9 };
    }
    case "FloatProperty": {
      if (c.p + 4 > end) return null;
      const v = c.buf.readFloatLE(c.p);
      c.p += 4;
      return { value: Math.round(v * 1e5) / 1e5 };
    }
    case "ByteProperty": {
      if (c.p + 1 > end) return null;
      const v = c.buf[c.p];
      c.p += 1;
      return { value: v };
    }
    case "BoolProperty": {
      if (c.p + 1 > end) return null;
      const v = c.buf[c.p];
      c.p += 1;
      return { value: v !== 0 };
    }
    case "NameProperty":
    case "EnumProperty": {
      if (c.p + 8 > end) return null;
      const t = c.buf.readInt32LE(c.p);
      const n = c.buf.readUInt32LE(c.p + 4);
      c.p += 8;
      return { value: makeFname(ctx.names, t, n) };
    }
    case "StrProperty": {
      const v = fstring(c);
      return v === null ? null : { value: v };
    }
    case "ObjectProperty":
    case "SoftObjectProperty": {
      if (c.p + 4 > end) return null;
      const v = c.buf.readInt32LE(c.p);
      c.p += 4;
      return { value: pkgIndexToStr(ctx, v) };
    }
    case "StructProperty": {
      // struct elemanlari: None sonlandiricili tag listesi (eleman siniri
      // bilinmiyor; icerik None ile bitmezse kes)
      const sub: Cur = { buf: c.buf, p: c.p, end };
      const kids = readTagList(ctx, sub, end, CAP_MAX_DEPTH);
      c.p = sub.p;
      return { value: "struct", children: kids };
    }
    default:
      return null;
  }
}

// tag listesi yuruyusu: "None" isimli tag liste sonunu isaretler
function readTagList(ctx: WalkCtx, c: Cur, end: number, depth: number): UassetPropNode[] {
  const out: UassetPropNode[] = [];
  if (depth > CAP_MAX_DEPTH) return out;
  let guard = CAP_MAX_PROPS_PER_EXPORT;
  while (c.p < end && guard-- > 0) {
    const before = c.p;
    const node = readOneTag(ctx, c, depth);
    if (node === null) {
      c.p = end;
      break;
    }
    out.push(node);
    if (c.p <= before) break; // ilerleme yok
  }
  return out;
}

// 0.7.2: export govdesi icin temiz-durus varyant: "None" sonlandiricisinda
// pozisyon None'dan hemen sonra korunur (kismet script basligi buradan okunur);
// hata durumunda eski davranistaki gibi kalan payload tuketilir. readOneTag
// null'u hem None hem hatayi gosterdigi icin None ayrimi geriye-bakarak yapilir.
function readTagListClean(ctx: WalkCtx, c: Cur, end: number, depth: number): UassetPropNode[] {
  const out: UassetPropNode[] = [];
  if (depth > CAP_MAX_DEPTH) return out;
  let guard = CAP_MAX_PROPS_PER_EXPORT;
  while (c.p < end && guard-- > 0) {
    const before = c.p;
    const node = readOneTag(ctx, c, depth);
    if (node === null) {
      // None mi? (before konumundaki FName "None" ise temiz durus)
      const isNone =
        c.p > before &&
        before + 8 <= c.buf.length &&
        makeFname(ctx.names, c.buf.readInt32LE(before), c.buf.readUInt32LE(before + 4)) === "None";
      if (!isNone) c.p = end; // hata: eski davranis
      break;
    }
    out.push(node);
    if (c.p <= before) break; // ilerleme yok
  }
  return out;
}

// --- ana giris ---------------------------------------------------------------

export function parseUassetDeepInfo(buf: Buffer, mappings?: UsmapInfo): UassetDeepInfo | null {
  const notes: string[] = [];
  const sum = readSummary(buf);
  if (!sum) return null;
  const s = sum.s;
  notes.push(...sum.notes);
  // 0.7.3: unversioned + gecerli usmap -> schema yuruyusu; yoksa durust not
  const usmapOk = mappings !== undefined && mappings.valid && mappings.structs.length > 0;
  if (s.unversioned && !usmapOk) {
    notes.push("unversioned asset (PKG_UnversionedProperties): .usmap bulunamadi - property yuruyusu atlandi (yalnizca Kismet denenir)");
  }
  const names: string[] = [];
  const nameOk = readNameTable(buf, s.nameOffset, s.nameCount, names, s.legacy <= -8);
  if (!nameOk && s.nameCount > 0) notes.push("isim tablosu tam okunamadi");

  const imp = parseImports(buf, s, names, notes);
  const exp = parseExports(buf, s, names, imp.imports, notes);
  if (exp === null) {
    return {
      kind: "uasset",
      valid: false,
      engineVersion: s.engineVersion,
      legacyFileVersion: s.legacy,
      packageFlags: s.packageFlags,
      nameCount: s.nameCount,
      importCount: imp.imports.length,
      exportCount: 0,
      names: names.slice(0, 4096),
      imports: imp.imports,
      exports: [],
      notes: [...notes, "export tablosu cozulemedi (giris boyutu turetilemedi)"],
      error: "export tablosu cozulemedi",
    };
  }
  const hasStructGuid = s.ue4 >= VER_STRUCT_GUID || s.ue5 !== undefined;
  const hasPropGuid = s.ue4 >= VER_PROP_GUID || s.ue5 !== undefined;
  const hasExt = (s.ue5 !== undefined && s.ue5 >= UE5_TAG_EXT) || false;
  const newTag = s.ue5 !== undefined && s.ue5 >= UE5_NEW_TAG_FORMAT;
  const ctx: WalkCtx = {
    buf,
    names,
    imports: imp.imports,
    exports: exp.exports,
    ue4: s.ue4,
    ue5: s.ue5,
    newTag,
    totalProps: { n: 0 },
    notes,
    hasStructGuid,
    hasPropGuid,
    hasExt,
  };
  let truncated = false;
  // 0.7.3: unversioned schema yuruyusu baglami (usmap gecerliyse kurulur)
  let unvCtx: UnvCtx | null = null;
  if (s.unversioned && usmapOk && mappings) {
    const softPaths = readSoftObjectPathList(buf, s.softPathCount, s.softPathOffset, names, s.ue5, notes);
    unvCtx = {
      buf,
      names,
      imports: imp.imports,
      exports: exp.exports,
      schemas: buildSchemaIndex(mappings),
      ue5: s.ue5,
      softPaths,
      totalProps: { n: 0 },
      notes: [],
      unversionedRuns: { n: 0 },
    };
    notes.push(`unversioned property yuruyusu aktif (.usmap v${mappings.version}, ${mappings.structs.length} struct sema)`);
  }
  // 0.7.2: Kismet bytecode baglami (fn/pkg cozuculer names + import/export uzerinden)
  const kctx = {
    ue4: s.ue4,
    ue5: s.ue5,
    fname: (idx: number, num: number) => makeFname(names, idx, num),
    pkgIndex: (idx: number): string | null => {
      if (idx === 0) return null;
      if (idx < 0) {
        const i = -idx - 1;
        const iv = imp.imports[i];
        return iv ? iv.objectName : `?import${i}?`;
      }
      const ev = exp.exports[idx - 1];
      return ev ? ev.name : `?export${idx - 1}?`;
    },
  };
  const tryKismet = (e: UassetExportEntry, pos: number): number => {
    // script konumu (UAssetAPI StructExport.Read): i32 iCodeSize + i32
    // storageSize + storage baytlari. Sahicilik: boyutlar 0..8MB, storage
    // kalan baytlara sigmali; cozum tamamlanmali (yoksa durust kesilir).
    if (!KISMET_CLASS_GATES.has(e.className)) return pos;
    if (pos + 8 > buf.length) return pos;
    const iCodeSize = buf.readInt32LE(pos);
    const storageSize = buf.readInt32LE(pos + 4);
    if (iCodeSize < 0 || iCodeSize > CAP_MAX_SCRIPT || storageSize < 0 || storageSize > CAP_MAX_SCRIPT) return pos;
    if (pos + 8 + storageSize > buf.length) return pos;
    if (storageSize === 0) return pos + 8; // bos script (BGC/ScriptStruct klasik durumu)
    const script = buf.subarray(pos + 8, pos + 8 + storageSize);
    const walk = walkKismet(script, kctx);
    if (walk.insnCount === 0) return pos; // cozum yok - script degil (sessiz)
    e.kismet = {
      scriptSize: storageSize,
      insnCount: walk.insnCount,
      complete: walk.complete,
      stopReason: walk.stopReason,
      calls: walk.calls.slice(0, 128),
      vars: walk.vars.slice(0, 128),
      notes: walk.notes,
    };
    e.insns = walk.insns.slice(0, 4096);
    if (!walk.complete) {
      notes.push(`export "${e.name}" bayt kodu tam cozulemedi (${walk.stopReason ?? "?"})`);
    }
    return pos + 8 + storageSize;
  };
  for (const e of exp.exports) {
    if (e.size <= 0 || e.size > 64 * 1024 * 1024) continue;
    const c: Cur = { buf, p: e.offset, end: Math.min(e.offset + e.size, buf.length) };
    if (s.unversioned) {
      // 0.7.3: usmap semasi varsa schema tabanli property yuruyusu yap
      if (unvCtx) {
        const schemaName = e.className;
        const hasSchema = unvCtx.schemas.byName.has(schemaName) || unvCtx.schemas.byName.has(e.superName ?? "");
        if (!hasSchema) {
          e.note = e.note ? `${e.note}; sema yok (${schemaName})` : `sema yok (${schemaName})`;
        } else {
          const uc: UnvCur = { buf, p: e.offset, end: Math.min(e.offset + e.size, buf.length) };
          unvCtx.unversionedRuns.n++;
          const props = walkUnversionedProps(unvCtx, uc, schemaName, 0);
          if (props && props.length > 0) {
            e.props = props;
            e.propCount = props.length;
          } else {
            e.propCount = 0;
          }
          // 0.7.4: yuruyus tamamlanirsa son konumu kaydet (render data buradan)
          if (props !== null) e.dataPos = uc.p;
          // Kismet bytecode: property yuruyusunden SONRA konum (StructExport
          // sirasi: property bag + i32 iCodeSize + i32 storageSize + storage)
          tryKismet(e, uc.p);
          if (props === null) {
            e.note = e.note ? `${e.note}; kisim` : "kisim";
            truncated = true;
          }
        }
      } else {
        e.note = e.note ? `${e.note}; unversioned` : "unversioned";
        e.propCount = 0;
        // 0.7.2: usmap yoksa property yuruyusu yok ama Kismet bytecode
        // surum-bagimsizdir - script yuruyusu yine denenir
        if (KISMET_CLASS_GATES.has(e.className)) {
          const next = tryKismet(e, c.p);
          void next;
        }
      }
      continue;
    }
    const props = readTagListClean(ctx, c, c.end, 0);
    e.props = props.length ? props : undefined;
    e.propCount = props.length;
    // 0.7.4: tag yuruyusu tamamlanirsa son konumu kaydet (render data buradan;
    // Kismet class'larinda tryKismet bu konumdan itibaren okur - oncesi)
    e.dataPos = c.p;
    tryKismet(e, c.p);
    if (c.p < c.end && props.length > 0 && !e.kismet) {
      e.note = e.note ? `${e.note}; kisim` : "kisim (kalanki payload)";
      truncated = true;
    }
  }
  if (truncated) notes.push("bazi export'lar tam cozulemedi (payload uyumsuzluklari kesildi)");
  // 0.7.3: unversioned yuruyusu notlarini ana listeye birlestir (kepenkli)
  if (unvCtx) {
    if (unvCtx.unversionedRuns.n > 0) {
      notes.push(`unversioned yuruyusu ${unvCtx.unversionedRuns.n} export'a uygulandi`);
    }
    if (unvCtx.notes.length > 0) {
      notes.push(...unvCtx.notes.slice(0, 32));
      if (unvCtx.notes.length > 32) notes.push(`(+${unvCtx.notes.length - 32} unversioned notu kesildi)`);
    }
  }
  const info: UassetDeepInfo = {
    kind: "uasset",
    valid: true,
    engineVersion: s.engineVersion,
    legacyFileVersion: s.legacy,
    packageFlags: s.packageFlags,
    nameCount: s.nameCount,
    importCount: imp.imports.length,
    exportCount: exp.exports.length,
    names: names.slice(0, 8192),
    imports: imp.imports,
    exports: exp.exports,
    notes,
  };
  return info;
}

// uyumluluk: isim parseUassetDeep olarak da disa acilir
export const parseUassetDeep = parseUassetDeepInfo;

export function uassetToJson(info: UassetDeepInfo): string {
  return JSON.stringify(info, null, 2);
}

// ---------------------------------------------------------------------------
// 0.7.4: mesh.ts icin acik yapisal acici (ozet + isim tablosu + import/export
// tablolari). Mesh yuruyusu property yuruyusunden SONRAKI konuma (dataPos)
// ihtiyac duydugu icin cagri tarafi once parseUassetDeepInfo calistirir; bu
// acici yalnizca taze bir buffer (asset+uexp birlesimi) uzerinden tablolari
// yeniden kurar (ayni fonksiyonlar, sifir tekrar).
// ---------------------------------------------------------------------------

export interface UassetOpenStructures {
  summary: UassetSummaryLight;
  names: string[];
  imports: UassetImportEntry[];
  exports: UassetExportEntry[];
  entrySize: number;
  notes: string[];
}

export function openUassetStructures(buf: Buffer): UassetOpenStructures | null {
  const notes: string[] = [];
  const sum = readSummary(buf);
  if (!sum) return null;
  const s = sum.s;
  notes.push(...sum.notes);
  const names: string[] = [];
  const nameOk = readNameTable(buf, s.nameOffset, s.nameCount, names, s.legacy <= -8);
  if (!nameOk && s.nameCount > 0) notes.push("isim tablosu tam okunamadi");
  const imp = parseImports(buf, s, names, notes);
  const exp = parseExports(buf, s, names, imp.imports, notes);
  if (!exp) {
    notes.push("export tablosu cozulemedi (giris boyutu turetilemedi)");
    return {
      summary: s,
      names,
      imports: imp.imports,
      exports: [],
      entrySize: 0,
      notes,
    };
  }
  return {
    summary: s,
    names,
    imports: imp.imports,
    exports: exp.exports,
    entrySize: exp.entrySize,
    notes,
  };
}

// isim cozucu: FName idx+number -> string (mesh.ts inline FName okumasi)
export function resolveUassetFname(names: string[], idx: number, num: number): string {
  return makeFname(names, idx, num);
}
