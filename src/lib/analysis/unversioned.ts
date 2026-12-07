// ----------------------------------------------------------------------------
// DumperPro Online - unversioned .uasset property yuruyusu (D-3 faz 4)
//
// PKG_UnversionedProperties bayrakli paketlerde property tag'leri (name/type/
// size basliklari) DISKE YAZILMAZ; yerine her property listesi icin bir
// FUnversionedHeader (16-bit fragment akisi + zero bitmaskesi) yazilir ve
// hangi property'nin hangi tipte/yayilimda oldugu .usmap semasindan cikarilir.
//
// UAssetAPI (MIT) DAVRANISI referans alinmistir (kod kopyalamasi yok); birebir
// kaynak dogrulamasi upstream master'dan yapildi (0.7.3):
//   - UAssetAPI/Unversioned/FUnversionedHeader.cs (Read/LoadZeroMaskData)
//     -> Epic UnversionedPropertySerialization.cpp baglantisi dosyada yorumlu
//   - UAssetAPI/Unversioned/FFragment.cs (Unpack: 16-bit pack alanlari)
//   - UAssetAPI/MainSerializer.cs Read(...) unversioned kolunu:
//       while (propIndex > frag.LastNum): bIsLast -> son; degilse sonraki
//       fragment (propIndex = frag.FirstNum)
//       practicing index schema.PropCount'u asarsa super semaya inilir
//       isZero: frag.bHasAnyZeroes ise ZeroMask[propIdx] biti (1 = sifir,
//       veri YAZILMAZ - InitializeZero veri tuketmez)
//   - Property degerleri (tag yok): BoolPropertyData (ReadBooleanByte),
//     BytePropertyData (usmap enum -> FName, yoksa 1B), MapPropertyData
//     (numKeysToRemove + entries - unversioned'da da okunur),
//     OptionalPropertyData (ReadBooleanInt i32 0/1 + inner),
//     SoftObjectPropertyData (yalnizca FString), StructPropertyData (custom
//     struct -> ham alanlar; diger -> yeni header + NTPL yuruyusu),
//     ArrayPropertyData (unversioned struct elemanlarindan HER BIRI icin
//     yeni header; ShouldSerializeStructsDifferently yalnizca tagged),
//     FieldPathPropertyData -> FFieldPath (i32 count + FName'ler + i32 owner),
//     TextPropertyData (flags u32 + historyType i8 + tarih tipine gore)
//
// BIT FORMATI (FFragment.Unpack; u16 LE):
//   SkipNum       = v & 0x7F        (0..127)
//   bHasAnyZeroes = (v & 0x80) != 0
//   bIsLast       = (v & 0x100) != 0
//   ValueNum      = (v >> 9) & 0x7F (0..127)
//   FirstNum = onceki FirstNum + SkipNum (ilk fragmentta 0)
//   LastNum  = FirstNum + ValueNum - 1
// Zero maskesi: bHasAnyZeroes'lu fragmentlarin ValueNum toplami kadar bit;
//   <=8 bit -> 1B, <=16 bit -> 2B, aksi halde ceil(bits/32) adet u32 (LE).
//   Bit erisimi LSB-first: bit i = (b[i>>3] >> (i & 7)) & 1.
//
// SINIRLAR (durst):
//   1) Yazma yok - sadece okuma/gosterim.
//   2) Semada olmayan struct/property -> yuruyus kesilir + note (kisim).
//   3) Asla throw etmez; her basarisizlik notla durdurulur.
//   4) Kepenler: export basina prop, toplam prop, derinlik, text/tarih
//      elemanlari. Bilinmeyen usmap tipleri -> kes (boyut bilgisi olmadigindan
//      atlasama GUVENSIZ - tag yok).
// ----------------------------------------------------------------------------

import type {
  UassetExportEntry,
  UassetImportEntry,
  UassetPropNode,
  UsmapInfo,
  UsmapProp,
  UsmapStruct,
} from "./types";

// --- imlec (ueasset.ts ile ayni semantik) -------------------------------------

export interface UnvCur {
  buf: Buffer;
  p: number;
  end: number;
}

function u8(c: UnvCur): number | null {
  if (c.p + 1 > c.end) return null;
  return c.buf[c.p++];
}
function i8(c: UnvCur): number | null {
  const v = u8(c);
  return v === null ? null : (v << 24) >> 24;
}
function i16v(c: UnvCur): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readInt16LE(c.p);
  c.p += 2;
  return v;
}
function u16v(c: UnvCur): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readUInt16LE(c.p);
  c.p += 2;
  return v;
}
function i32v(c: UnvCur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readInt32LE(c.p);
  c.p += 4;
  return v;
}
function u32v(c: UnvCur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readUInt32LE(c.p);
  c.p += 4;
  return v;
}
function i64v(c: UnvCur): number | null {
  if (c.p + 8 > c.end) return null;
  const v = Number(c.buf.readBigInt64LE(c.p));
  c.p += 8;
  return v;
}
function f32v(c: UnvCur): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readFloatLE(c.p);
  c.p += 4;
  return v;
}
function f64v(c: UnvCur): number | null {
  if (c.p + 8 > c.end) return null;
  const v = c.buf.readDoubleLE(c.p);
  c.p += 8;
  return v;
}
function rawBytes(c: UnvCur, n: number): Buffer | null {
  if (n < 0 || c.p + n > c.end) return null;
  const b = c.buf.subarray(c.p, c.p + n);
  c.p += n;
  return b;
}

// FString: i32 boyut + utf8 (pozitif) / utf16le (negatif); null sonlandirici dahil
function fstring(c: UnvCur): string | null {
  const len = i32v(c);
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

// FName: i32 mapIdx + u32 number
function makeFname(names: string[], mapIdx: number, num: number): string {
  const base = mapIdx >= 0 && mapIdx < names.length ? names[mapIdx] : `?FName${mapIdx}?`;
  return num > 0 ? `${base}_${num - 1}` : base;
}
function fname(c: UnvCur, names: string[]): string | null {
  const idx = i32v(c);
  const num = u32v(c);
  return idx === null || num === null ? null : makeFname(names, idx, num);
}

// --- kepenkler ---------------------------------------------------------------

const CAP_MAX_FRAGMENTS = 4096;
const CAP_MAX_TOTAL_PROPS = 200_000;
const CAP_MAX_PROPS_PER_BAG = 5_000;
const CAP_MAX_DEPTH = 12;
const CAP_MAX_ARRAY = 1_000_000;
const CAP_MAX_ARRAY_SHOW = 4096;
const CAP_MAX_MAP_SHOW = 2048;
const CAP_MAX_DELEGATE = 4096;
const CAP_MAX_TEXT_ARGS = 64;
const CAP_MAX_SOFT_PATHS = 100_000;

// --- header -------------------------------------------------------------------

interface Fragment {
  skip: number;
  valueNum: number;
  hasZeroes: boolean;
  isLast: boolean;
  firstNum: number;
  lastNum: number;
}

interface UnvHeader {
  fragments: Fragment[];
  zeroMask: Buffer | null; // ham baytlar; bit i = (b[i>>3] >> (i&7)) & 1
  zeroMaskNum: number;
  zeroMaskIndex: number;
  fragIndex: number;
  propIndex: number;
}

function readHeader(c: UnvCur): UnvHeader | null {
  const fragments: Fragment[] = [];
  let zeroMaskNum = 0;
  let firstNum = 0;
  for (;;) {
    if (fragments.length >= CAP_MAX_FRAGMENTS) return null;
    const w = u16v(c);
    if (w === null) return null;
    const frag: Fragment = {
      skip: w & 0x7f,
      hasZeroes: (w & 0x80) !== 0,
      isLast: (w & 0x100) !== 0,
      valueNum: (w >> 9) & 0x7f,
      firstNum: 0,
      lastNum: 0,
    };
    frag.firstNum = firstNum + frag.skip;
    frag.lastNum = frag.firstNum + frag.valueNum - 1;
    firstNum = frag.firstNum + frag.valueNum;
    fragments.push(frag);
    if (frag.hasZeroes) zeroMaskNum += frag.valueNum;
    if (frag.isLast) break;
  }
  let zeroMask: Buffer | null = null;
  if (zeroMaskNum > 0) {
    if (zeroMaskNum <= 8) {
      zeroMask = rawBytes(c, 1);
    } else if (zeroMaskNum <= 16) {
      zeroMask = rawBytes(c, 2);
    } else {
      const numWords = Math.ceil(zeroMaskNum / 32);
      zeroMask = rawBytes(c, numWords * 4);
    }
    if (zeroMask === null) return null;
  }
  return { fragments, zeroMask, zeroMaskNum, zeroMaskIndex: 0, fragIndex: 0, propIndex: fragments[0].firstNum };
}

function maskBit(h: UnvHeader, i: number): boolean {
  if (!h.zeroMask || i >= h.zeroMaskNum) return false;
  return ((h.zeroMask[i >> 3] >> (i & 7)) & 1) === 1;
}

// --- sema index ---------------------------------------------------------------

export interface UnvSchemaIndex {
  byName: Map<string, UsmapStruct>;
  propsOf: Map<string, UsmapProp[]>;
}

export function buildSchemaIndex(usmap: UsmapInfo): UnvSchemaIndex {
  const byName = new Map<string, UsmapStruct>();
  const propsOf = new Map<string, UsmapProp[]>();
  for (const st of usmap.structs) {
    if (!byName.has(st.name)) byName.set(st.name, st);
  }
  for (const st of usmap.structs) {
    if (propsOf.has(st.name)) continue;
    // index sirali dizi: usmap girdilerinin u16 "index" alanina gore yerlesim
    let maxIdx = -1;
    for (const pr of st.props) if (pr.index > maxIdx) maxIdx = pr.index;
    if (maxIdx >= 0 && maxIdx < 4096) {
      const arr: (UsmapProp | null)[] = new Array(maxIdx + 1).fill(null);
      for (const pr of st.props) if (arr[pr.index] === null) arr[pr.index] = pr;
      propsOf.set(st.name, arr.filter((x): x is UsmapProp => x !== null));
    } else {
      // bozuk/absurt index'ler: sirali yaklasim (0.7.3 durust notu gezgin tarafindan)
      propsOf.set(st.name, st.props.slice());
    }
  }
  return { byName, propsOf };
}

// --- yardimci: package index -> ad ---------------------------------------------

export interface UnvCtx {
  buf: Buffer;
  names: string[];
  imports: UassetImportEntry[];
  exports: UassetExportEntry[];
  schemas: UnvSchemaIndex;
  ue5?: number;
  softPaths: string[] | null; // ozet SoftObjectPathList (sadelestirilmis)
  totalProps: { n: number };
  notes: string[];
  unversionedRuns: { n: number };
}

function pkgIndexToStr(ctx: UnvCtx, idx: number): string | null {
  if (idx === 0) return "null";
  if (idx < 0) {
    const i = -idx - 1;
    const imp = ctx.imports[i];
    return imp ? imp.objectName : `?import${i}?`;
  }
  const e = ctx.exports[idx - 1];
  return e ? e.name : `?export${idx - 1}?`;
}

// --- ozel struct formatlari (UAssetAPI HasCustomStructSerialization kapsami) --

type StructReader = (c: UnvCur) => string | null;

function floats(c: UnvCur, n: number): string | null {
  const parts: string[] = [];
  for (let i = 0; i < n; i++) {
    const v = f32v(c);
    if (v === null) return null;
    parts.push(String(Math.round(v * 1e5) / 1e5));
  }
  return `(${parts.join(", ")})`;
}
function ints(c: UnvCur, n: number): string | null {
  const parts: string[] = [];
  for (let i = 0; i < n; i++) {
    const v = i32v(c);
    if (v === null) return null;
    parts.push(String(v));
  }
  return `(${parts.join(", ")})`;
}

const CUSTOM_STRUCTS: Record<string, StructReader> = {
  Vector: (c) => floats(c, 3),
  Rotator: (c) => floats(c, 3),
  Quat: (c) => floats(c, 4),
  Vector2D: (c) => floats(c, 2),
  Vector2f: (c) => floats(c, 2),
  Vector4: (c) => floats(c, 4),
  Vector4f: (c) => floats(c, 4),
  Plane: (c) => floats(c, 4),
  Matrix: (c) => floats(c, 16),
  LinearColor: (c) => floats(c, 4),
  TwoVectors: (c) => floats(c, 6),
  Box: (c) => {
    const min = floats(c, 3);
    const max = floats(c, 3);
    const valid = u8(c);
    return min === null || max === null || valid === null ? null : `${min}..${max} ${valid !== 0 ? "gecerli" : "gecersiz"}`;
  },
  Color: (c) => {
    const v = u32v(c);
    if (v === null) return null;
    const b = v & 0xff;
    const g = (v >>> 8) & 0xff;
    const r = (v >>> 16) & 0xff;
    const a = (v >>> 24) & 0xff;
    return `#${r.toString(16).padStart(2, "0")}${g.toString(16).padStart(2, "0")}${b.toString(16).padStart(2, "0")}${a.toString(16).padStart(2, "0")}`;
  },
  Guid: (c) => {
    const b = rawBytes(c, 16);
    if (b === null) return null;
    const h = (n: number) => Array.from(b.subarray(n, n + 4)).map((x) => x.toString(16).padStart(2, "0")).join("");
    return `${h(0)}-${h(4)}-${h(8)}-${h(12).slice(0, 4)}`;
  },
  DateTime: (c) => {
    const v = i64v(c);
    return v === null ? null : `ticks=${v}`;
  },
  Timespan: (c) => {
    const v = i64v(c);
    return v === null ? null : `ticks=${v}`;
  },
  FrameNumber: (c) => ints(c, 1),
  FrameRate: (c) => {
    const num = i32v(c);
    const den = i32v(c);
    return num === null || den === null ? null : `${num}/${den}`;
  },
  IntPoint: (c) => ints(c, 2),
  IntVector: (c) => ints(c, 3),
  IntVector4: (c) => ints(c, 4),
  FloatRange: (c) => floats(c, 2),
  DoubleRange: (c) => {
    const a = f64v(c);
    const b = f64v(c);
    return a === null || b === null ? null : `(${Math.round(a * 1e9) / 1e9}, ${Math.round(b * 1e9) / 1e9})`;
  },
  Int32Range: (c) => ints(c, 2),
};

// FSoftObjectPath: index (liste varsa i32) / UE5.1+: FName+FName+FString /
// UE4: FName+FString (UAssetAPI FSoftObjectPath ctoru)
function readSoftObjectPath(ctx: UnvCtx, c: UnvCur): string | null {
  if (ctx.softPaths && ctx.softPaths.length > 0) {
    const idx = i32v(c);
    if (idx === null) return null;
    return idx >= 0 && idx < ctx.softPaths.length ? ctx.softPaths[idx] : `?softPath${idx}?`;
  }
  let assetPath: string;
  if (ctx.ue5 !== undefined && ctx.ue5 >= 1004) {
    // FSOFTOBJECTPATH_REMOVE_ASSET_PATH_FNAMES: TopLevelAssetPath = 2 FName
    const pkg = fname(c, ctx.names);
    const obj = fname(c, ctx.names);
    if (pkg === null || obj === null) return null;
    assetPath = pkg && obj ? `${pkg}.${obj}` : pkg || obj;
  } else {
    const a = fname(c, ctx.names);
    if (a === null) return null;
    assetPath = a;
  }
  const sub = fstring(c);
  if (sub === null) return null;
  return sub ? `${assetPath}:${sub}` : assetPath;
}

// --- FText (TextPropertyData.Read modern kol; >= VER_UE4_FTEXT_HISTORY) -------

// FFormatArgumentValue: 1B tip + degere gore (Int=i64! UInt=u64, Float=f32,
// Double=f64, Text=icice FText)
function readFormatArgValue(ctx: UnvCtx, c: UnvCur, depth: number): string | null {
  const t = u8(c);
  if (t === null) return null;
  switch (t) {
    case 0: {
      const v = i64v(c);
      return v === null ? null : String(v);
    }
    case 1: {
      // UInt: u64
      if (c.p + 8 > c.end) return null;
      const u = c.buf.readBigUInt64LE(c.p);
      c.p += 8;
      return String(u);
    }
    case 2: {
      const v = f32v(c);
      return v === null ? null : String(Math.round(v * 1e5) / 1e5);
    }
    case 3: {
      const v = f64v(c);
      return v === null ? null : String(Math.round(v * 1e9) / 1e9);
    }
    case 4:
      return readTextInner(ctx, c, depth + 1);
    case 5: {
      const v = i8(c);
      return v === null ? null : `gender=${v}`;
    }
    default:
      return null;
  }
}

// FText govdesi (namespace + key yok; sadece flags + history) - OrderedFormat
// icinde SourceFmt olarak tekrar kullanim
function readTextInner(ctx: UnvCtx, c: UnvCur, depth: number): string | null {
  if (depth > CAP_MAX_DEPTH) return null;
  const flags = u32v(c);
  if (flags === null) return null;
  const hist = i8(c);
  if (hist === null) return null;
  switch (hist) {
    case -1: {
      // None + culture-invariant flag (best-effort: i32; 1 ise FString)
      const p0 = c.p;
      const v = i32v(c);
      if (v === null) return null;
      if (v === 1) {
        const s = fstring(c);
        if (s === null) {
          c.p = p0;
          return "(text/none)";
        }
        return s;
      }
      return "(text/none)";
    }
    case 0: {
      // Base: Namespace + Key + SourceString (3 FString)
      const ns = fstring(c);
      const key = fstring(c);
      const src = fstring(c);
      if (ns === null || key === null || src === null) return null;
      return src || key || ns;
    }
    case 11: {
      // StringTableEntry: FName tableId + FString
      const tid = fname(c, ctx.names);
      const k = fstring(c);
      if (tid === null || k === null) return null;
      return `[${tid}] ${k}`;
    }
    case 12: {
      const v = fstring(c);
      return v === null ? null : v;
    }
    case 2: {
      // OrderedFormat: icice FText + i32 argCount + FFormatArgumentValue*
      const src = readTextInner(ctx, c, depth + 1);
      if (src === null) return null;
      const n = i32v(c);
      if (n === null || n < 0 || n > CAP_MAX_TEXT_ARGS) return null;
      const parts: string[] = [];
      for (let i = 0; i < n; i++) {
        const a = readFormatArgValue(ctx, c, depth);
        if (a === null) return null;
        parts.push(a);
      }
      return `${src} -> {${parts.join(", ")}}`;
    }
    case 3: {
      // ArgumentFormat: icice FText + i32 argCount + FFormatArgumentData
      // (FString ad + FFormatArgumentValue)
      const src = readTextInner(ctx, c, depth + 1);
      if (src === null) return null;
      const n = i32v(c);
      if (n === null || n < 0 || n > CAP_MAX_TEXT_ARGS) return null;
      const parts: string[] = [];
      for (let i = 0; i < n; i++) {
        const nm = fstring(c);
        if (nm === null) return null;
        const val = readFormatArgValue(ctx, c, depth);
        if (val === null) return null;
        parts.push(`${nm}=${val}`);
      }
      return `${src} -> {${parts.join(", ")}}`;
    }
    case 10: {
      // Transform: icice FText + transformType 1B
      const src = readTextInner(ctx, c, depth + 1);
      const tt = u8(c);
      if (src === null || tt === null) return null;
      return `${src} (donusum #${tt})`;
    }
    case 4: {
      // AsNumber: FFormatArgumentValue + i32 bool + [FNumberFormattingOptions
      // 6x i32] + FString culture
      const v = readFormatArgValue(ctx, c, depth);
      if (v === null) return null;
      const hasFmt = i32v(c);
      if (hasFmt === null) return null;
      if (hasFmt === 1) {
        if (c.p + 24 > c.end) return null;
        c.p += 24; // 6 x i32 formatting options
      }
      const cult = fstring(c);
      if (cult === null) return null;
      return v;
    }
    default:
      return null; // AsPercent/AsCurrency/AsDate/... (5..9) farkli serilestirme - desteklenmez
  }
}

function readTextProperty(ctx: UnvCtx, c: UnvCur): string | null {
  const ns = fstring(c);
  const key = fstring(c);
  if (ns === null || key === null) return null;
  void ns;
  void key;
  const v = readTextInner(ctx, c, 0);
  return v;
}

// --- tip yuruyusu ---------------------------------------------------------------

function readScalarByKind(
  ctx: UnvCtx,
  c: UnvCur,
  kind: string,
  structType: string | undefined,
  enumName: string | undefined,
): { value: string | number | boolean | null; children?: UassetPropNode[] } | null {
  switch (kind) {
    case "BoolProperty": {
      const v = u8(c);
      if (v === null) return null;
      if (v !== 0 && v !== 1) return null;
      return { value: v === 1 };
    }
    case "Int8Property": {
      const v = i8(c);
      return v === null ? null : { value: v };
    }
    case "Int16Property": {
      const v = i16v(c);
      return v === null ? null : { value: v };
    }
    case "UInt16Property": {
      const v = u16v(c);
      return v === null ? null : { value: v };
    }
    case "IntProperty": {
      const v = i32v(c);
      return v === null ? null : { value: v };
    }
    case "UInt32Property": {
      const v = u32v(c);
      return v === null ? null : { value: v };
    }
    case "Int64Property": {
      const v = i64v(c);
      return v === null ? null : { value: v };
    }
    case "UInt64Property": {
      if (c.p + 8 > c.end) return null;
      const v = Number(c.buf.readBigUInt64LE(c.p));
      c.p += 8;
      return { value: v };
    }
    case "FloatProperty": {
      const v = f32v(c);
      return v === null ? null : { value: Math.round(v * 1e5) / 1e5 };
    }
    case "DoubleProperty": {
      const v = f64v(c);
      return v === null ? null : { value: Math.round(v * 1e9) / 1e9 };
    }
    case "ByteProperty": {
      // UAssetAPI BytePropertyData: usmap enum -> FName, yoksa 1B
      if (enumName) {
        const v = fname(c, ctx.names);
        return v === null ? null : { value: v };
      }
      const v = u8(c);
      return v === null ? null : { value: v };
    }
    case "EnumProperty": {
      const v = fname(c, ctx.names);
      return v === null ? null : { value: v };
    }
    case "NameProperty": {
      const v = fname(c, ctx.names);
      return v === null ? null : { value: v };
    }
    case "StrProperty":
    case "Utf8StrProperty":
    case "AnsiStrProperty": {
      const v = fstring(c);
      return v === null ? null : { value: v };
    }
    case "ObjectProperty":
    case "WeakObjectProperty":
    case "LazyObjectProperty":
    case "AssetObjectProperty":
    case "InterfaceProperty":
    case "ClassProperty": {
      const v = i32v(c);
      return v === null ? null : { value: pkgIndexToStr(ctx, v) };
    }
    case "SoftObjectProperty": {
      const v = fstring(c);
      return v === null ? null : { value: v };
    }
    case "DelegateProperty": {
      const obj = i32v(c);
      const fn = fname(c, ctx.names);
      if (obj === null || fn === null) return null;
      return { value: `${pkgIndexToStr(ctx, obj)} -> ${fn}` };
    }
    case "MulticastDelegateProperty":
    case "MulticastInlineDelegateProperty":
    case "MulticastSparseDelegateProperty": {
      const cnt = i32v(c);
      if (cnt === null || cnt < 0 || cnt > CAP_MAX_DELEGATE) return null;
      const parts: string[] = [];
      const max = Math.min(cnt, 64);
      for (let i = 0; i < max; i++) {
        const obj = i32v(c);
        const fn = fname(c, ctx.names);
        if (obj === null || fn === null) return null;
        parts.push(`${pkgIndexToStr(ctx, obj)} -> ${fn}`);
      }
      return { value: parts.join("; ") };
    }
    case "FieldPathProperty": {
      // FFieldPath: i32 count + FName'ler + i32 resolvedOwner
      const n = i32v(c);
      if (n === null || n < 0 || n > 64) return null;
      const parts: string[] = [];
      for (let i = 0; i < n; i++) {
        const f = fname(c, ctx.names);
        if (f === null) return null;
        parts.push(f);
      }
      const owner = i32v(c);
      if (owner === null) return null;
      return { value: `${parts.join(".") || "(bos)"} @ ${pkgIndexToStr(ctx, owner)}` };
    }
    case "TextProperty": {
      const v = readTextProperty(ctx, c);
      return v === null ? null : { value: v };
    }
    case "SoftObjectPath": {
      const v = readSoftObjectPath(ctx, c);
      return v === null ? null : { value: v };
    }
    case "StructProperty":
    case "RawStructProperty": {
      // ozel struct formatlari; degilse property-bag (yeni header)
      if (structType) {
        const custom = CUSTOM_STRUCTS[structType];
        if (custom) {
          const v = custom(c);
          return v === null ? null : { value: v };
        }
      }
      return null; // yuruyusu walkUnversionedProps icinde ozel isliyoruz
    }
    default:
      return null;
  }
}

// dizi/set elemanlari (unversioned: struct elemanlardan her biri kendi
// header'ini tasir - UAssetAPI ArrayPropertyData else kolu)
function readArrayElements(
  ctx: UnvCtx,
  c: UnvCur,
  cnt: number,
  innerKind: string,
  innerStructType: string | undefined,
  innerEnumName: string | undefined,
  depth: number,
): UassetPropNode[] | null {
  const children: UassetPropNode[] = [];
  const isStructInner = innerKind === "StructProperty";
  if (isStructInner) {
    if (innerStructType) {
      const custom = CUSTOM_STRUCTS[innerStructType];
      if (custom) {
        for (let i = 0; i < Math.min(cnt, CAP_MAX_ARRAY_SHOW); i++) {
          const v = custom(c);
          if (v === null) return children.length > 0 ? children : null;
          children.push({ name: `[${i}]`, type: "StructProperty", structType: innerStructType, value: v });
        }
        return children;
      }
    }
    for (let i = 0; i < Math.min(cnt, CAP_MAX_ARRAY_SHOW); i++) {
      const kids = walkUnversionedProps(ctx, c, innerStructType ?? "", depth + 1);
      if (kids === null) return children.length > 0 ? children : null;
      children.push({ name: `[${i}]`, type: "StructProperty", structType: innerStructType, value: null, children: kids });
    }
    return children;
  }
  for (let i = 0; i < Math.min(cnt, CAP_MAX_ARRAY_SHOW); i++) {
    const el = readScalarByKind(ctx, c, innerKind, innerStructType, innerEnumName);
    if (el === null) return children.length > 0 ? children : null;
    children.push({ name: `[${i}]`, type: innerKind, value: el.value, children: el.children });
  }
  return children;
}

// schema adina gozden gecirme: ad eslesmezse super zinciri (ziyaret seti ile
// dongu korumasi)
function resolveSchemaProps(
  ctx: UnvCtx,
  schemaName: string,
  practicing: number,
): { props: UsmapProp[]; localIndex: number } | null {
  let cur: UsmapStruct | null = ctx.schemas.byName.get(schemaName) ?? null;
  const visited = new Set<string>();
  let idx = practicing;
  while (cur) {
    if (visited.has(cur.name)) return null;
    visited.add(cur.name);
    const props = ctx.schemas.propsOf.get(cur.name);
    if (props && idx < props.length) return { props, localIndex: idx };
    idx -= props ? props.length : 0;
    if (idx < 0) return null;
    if (!cur.superName) return null;
    cur = ctx.schemas.byName.get(cur.superName) ?? null;
    if (idx >= CAP_MAX_PROPS_PER_BAG * 4) return null;
  }
  return null;
}

// tek property bag yuruyusu (bir FUnversionedHeader + deger akisi)
export function walkUnversionedProps(
  ctx: UnvCtx,
  c: UnvCur,
  schemaName: string,
  depth: number,
): UassetPropNode[] | null {
  if (depth > CAP_MAX_DEPTH) return null;
  const h = readHeader(c);
  if (h === null) return null;
  const out: UassetPropNode[] = [];
  let guard = CAP_MAX_PROPS_PER_BAG;

  for (;;) {
    // fragment ilerletme (MainSerializer.Read birebir)
    while (h.propIndex > h.fragments[h.fragIndex].lastNum) {
      if (h.fragments[h.fragIndex].isLast) return out;
      h.fragIndex += 1;
      if (h.fragIndex >= h.fragments.length) return out;
      h.propIndex = h.fragments[h.fragIndex].firstNum;
    }
    if (out.length >= CAP_MAX_PROPS_PER_BAG || guard-- <= 0) {
      ctx.notes.push(`unversioned prop kepeni (bag "${schemaName}")`);
      return out;
    }
    if (ctx.totalProps.n >= CAP_MAX_TOTAL_PROPS) return out;
    ctx.totalProps.n++;

    const resolved = resolveSchemaProps(ctx, schemaName, h.propIndex);
    if (resolved === null) {
      ctx.notes.push(`semada property yok: "${schemaName}"[${h.propIndex}] - yuruyus kesildi`);
      return out;
    }
    const prop = resolved.props[resolved.localIndex];
    if (!prop) {
      ctx.notes.push(`sema girisi bos: "${schemaName}"[${h.propIndex}]`);
      return out;
    }
    h.propIndex += 1;

    // isZero: bHasAnyZeroes'lu fragmentta maske biti (1 = sifir, veri yok)
    let isZero = false;
    const curFrag = h.fragments[h.fragIndex];
    if (curFrag.hasZeroes) {
      isZero = maskBit(h, h.zeroMaskIndex);
      h.zeroMaskIndex += 1;
    }

    if (isZero) {
      const z: UassetPropNode = { name: prop.name, type: prop.kind, value: "(sifir)", size: 0 };
      if (prop.structType) z.structType = prop.structType;
      out.push(z);
      continue;
    }

    // StructProperty: ozel struct ya da icice property-bag (yeni header)
    if (prop.kind === "StructProperty") {
      const st = prop.structType ?? "";
      const custom = CUSTOM_STRUCTS[st];
      if (custom) {
        const v = custom(c);
        if (v === null) {
          ctx.notes.push(`ozel struct "${st}" okunamadi (prop "${prop.name}")`);
          return out;
        }
        const node: UassetPropNode = { name: prop.name, type: "StructProperty", structType: st, value: v };
        out.push(node);
        continue;
      }
      const kids = walkUnversionedProps(ctx, c, st, depth + 1);
      if (kids === null) {
        ctx.notes.push(`struct yuruyusu kesildi: "${prop.name}" (${st})`);
        return out;
      }
      const node: UassetPropNode = { name: prop.name, type: "StructProperty", structType: st, value: null, children: kids };
      out.push(node);
      continue;
    }

    // Array/Set/Map/Optional: usmap ic tipleriyle deger akisi
    if (prop.kind === "ArrayProperty" || prop.kind === "SetProperty") {
      const cnt = i32v(c);
      if (cnt === null || cnt < 0 || cnt > CAP_MAX_ARRAY) {
        ctx.notes.push(`array sayisi gecersiz: "${prop.name}"`);
        return out;
      }
      const kids = readArrayElements(ctx, c, cnt, prop.innerKind ?? "ObjectProperty", prop.innerStructType, prop.innerEnumName, depth);
      if (kids === null) {
        ctx.notes.push(`array elemanlari kesildi: "${prop.name}"`);
        return out;
      }
      const node: UassetPropNode = {
        name: prop.name,
        type: prop.kind,
        structType: prop.innerStructType,
        value: `${prop.kind}(${prop.innerKind ?? "?"})[${cnt}]`,
        children: kids,
      };
      if (cnt > CAP_MAX_ARRAY_SHOW) ctx.notes.push(`array gosterim kepeni (${cnt} > ${CAP_MAX_ARRAY_SHOW})`);
      out.push(node);
      continue;
    }
    if (prop.kind === "MapProperty") {
      const rmv = i32v(c);
      if (rmv === null || rmv < 0 || rmv > CAP_MAX_ARRAY) {
        ctx.notes.push(`map keysToRemove sayisi gecersiz: "${prop.name}"`);
        return out;
      }
      // keysToRemove girdileri (MapPropertyData birebir: tip basina deger akisi)
      for (let i = 0; i < Math.min(rmv, 256); i++) {
        const k = readScalarByKind(ctx, c, prop.innerKind ?? "ObjectProperty", prop.innerStructType, prop.innerEnumName);
        if (k === null) {
          ctx.notes.push(`map keysToRemove okunamadi: "${prop.name}"`);
          return out;
        }
      }
      const cnt = i32v(c);
      if (cnt === null || cnt < 0 || cnt > CAP_MAX_ARRAY) {
        ctx.notes.push(`map girdi sayisi gecersiz: "${prop.name}"`);
        return out;
      }
      const kids: UassetPropNode[] = [];
      const max = Math.min(cnt, CAP_MAX_MAP_SHOW);
      for (let i = 0; i < max; i++) {
        const k = readScalarByKind(ctx, c, prop.innerKind ?? "ObjectProperty", prop.innerStructType, prop.innerEnumName);
        const v = readScalarByKind(ctx, c, prop.valueKind ?? "ObjectProperty", prop.innerStructType, undefined);
        if (k === null || v === null) {
          ctx.notes.push(`map ciftleri kesildi: "${prop.name}"`);
          if (kids.length > 0) {
            out.push({ name: prop.name, type: "MapProperty", value: `Map[${cnt}] (kisim)`, children: kids });
            return out;
          }
          return null;
        }
        kids.push({
          name: `[${i}]`,
          type: "Pair",
          value: null,
          children: [
            { name: "anahtar", type: prop.innerKind ?? "ObjectProperty", value: k.value, children: k.children },
            { name: "deger", type: prop.valueKind ?? "ObjectProperty", value: v.value, children: v.children },
          ],
        });
      }
      const node: UassetPropNode = {
        name: prop.name,
        type: "MapProperty",
        structType: prop.innerStructType,
        value: `Map(${prop.innerKind ?? "?"}->${prop.valueKind ?? "?"})[${cnt}]`,
        children: kids,
      };
      out.push(node);
      continue;
    }
    if (prop.kind === "OptionalProperty") {
      const set = i32v(c); // ReadBooleanInt (i32, 0/1)
      if (set === null) {
        ctx.notes.push(`optional bayragi okunamadi: "${prop.name}"`);
        return out;
      }
      if (set !== 0 && set !== 1) {
        ctx.notes.push(`optional bayragi gecersiz (${set}): "${prop.name}"`);
        return out;
      }
      if (set === 0) {
        out.push({ name: prop.name, type: "OptionalProperty", structType: prop.innerStructType, value: "(bos)" });
        continue;
      }
      if (prop.innerKind === "StructProperty") {
        const st = prop.innerStructType ?? "";
        const custom = CUSTOM_STRUCTS[st];
        if (custom) {
          const v = custom(c);
          if (v === null) {
            ctx.notes.push(`optional struct okunamadi: "${prop.name}"`);
            return out;
          }
          out.push({ name: prop.name, type: "OptionalProperty", structType: st, value: v });
          continue;
        }
        const kids = walkUnversionedProps(ctx, c, st, depth + 1);
        if (kids === null) {
          ctx.notes.push(`optional struct yuruyusu kesildi: "${prop.name}"`);
          return out;
        }
        out.push({ name: prop.name, type: "OptionalProperty", structType: st, value: null, children: kids });
        continue;
      }
      const v = readScalarByKind(ctx, c, prop.innerKind ?? "ObjectProperty", prop.innerStructType, prop.innerEnumName);
      if (v === null) {
        ctx.notes.push(`optional degeri okunamadi: "${prop.name}" (${prop.innerKind})`);
        return out;
      }
      out.push({ name: prop.name, type: "OptionalProperty", structType: prop.innerStructType, value: v.value, children: v.children });
      continue;
    }

    // diger skalerler
    const v = readScalarByKind(ctx, c, prop.kind, prop.structType, prop.enumName);
    if (v === null) {
      ctx.notes.push(`property okunamadi: "${prop.name}" (${prop.kind})`);
      return out;
    }
    const node: UassetPropNode = { name: prop.name, type: prop.kind, value: v.value, children: v.children };
    if (prop.structType) node.structType = prop.structType;
    if (prop.enumName) node.structType = node.structType ?? prop.enumName;
    out.push(node);
  }
}

// --- ozet SoftObjectPathList (tagged+unversioned ortak; UE5.0+) ---------------
// Ozette SoftObjectPathsCount/Offset alanlari; listede her girdi FSoftObjectPath.

export function readSoftObjectPathList(
  buf: Buffer,
  count: number,
  offset: number,
  names: string[],
  ue5: number | undefined,
  notes: string[],
): string[] | null {
  if (count <= 0 || offset <= 0 || offset >= buf.length) return null;
  if (count > CAP_MAX_SOFT_PATHS) {
    notes.push(`SoftObjectPathList kepeni (${count})`);
    return null;
  }
  const out: string[] = [];
  const c: UnvCur = { buf, p: offset, end: buf.length };
  for (let i = 0; i < count; i++) {
    let assetPath: string;
    if (ue5 !== undefined && ue5 >= 1004) {
      const pkg = fname(c, names);
      const obj = fname(c, names);
      if (pkg === null || obj === null) return out.length > 0 ? out : null;
      assetPath = pkg && obj ? `${pkg}.${obj}` : pkg || obj;
    } else {
      const a = fname(c, names);
      if (a === null) return out.length > 0 ? out : null;
      assetPath = a;
    }
    const sub = fstring(c);
    if (sub === null) return out.length > 0 ? out : null;
    out.push(sub ? `${assetPath}:${sub}` : assetPath);
  }
  return out;
}
