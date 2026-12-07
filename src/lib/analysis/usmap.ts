// ----------------------------------------------------------------------------
// DumperPro Online - .usmap (unversioned tip esleme) okuyucu (0.7.2, D-3 faz 3)
//
// CUE4Parse (MIT) UsmapParser DAVRANISI referans alinmistir (kod kopyalamasi
// yok); format upstream kaynak incelemesiyle dogrulandi
// (CUE4Parse/MappingsProvider/Usmap/{UsmapParser,UsmapProperties,EPropertyType,
// EUsmapVersion,EUsmapCompressionMethod}.cs):
//
//   KONTAYNER:
//     u16 magic = 0x30C4
//     u8  version (EUsmapVersion: 0 Initial, 1 PackageVersioning, 2 LongFName,
//         3 LargeEnums, 4 ExplicitEnumValues, 5 EngineVersioning)
//     if version >= 1: u8 hasVersioning
//       if hasVersioning:
//         if version >= 5: FEngineVersion (u16 major, u16 minor, u16 patch,
//             u32 changelist, FString branch)
//         i32 ue4 FileVersion, i32 ue5 FileVersion (FPackageFileVersion)
//         custom versionlar: i32 count + countx(16B guid + i32 version)
//         u32 netCL
//     u8 compression (0 None, 1 Oodle, 2 Brotli, 3 ZStandard, 0xFF Unknown)
//     u32 compSize, u32 decompSize
//     payload: None => ham compSize bayt; Oodle/Brotli/Zstd => compSize bayt
//       sikistirilmis (TS tarafinda zlib brotli/zstd kullanilir; Oodle
//       cozucumuz yok - durust not)
//   PAYLOAD:
//     u32 nameCount; her isim: (version>=2 ? u16 : u8) uzunluk + utf8 bayt
//         (null-terminator YOK)
//     u32 enumCount; her enum: i32 nameIdx (LUT; -1 = null),
//         (version>=3 ? u16 : u8) enumNamesSize,
//         her girdi: version>=4 => u64 deger + i32 nameIdx; degilse i32 nameIdx
//         (deger = j)
//     u32 structCount; her struct: i32 nameIdx, i32 superIdx, u16 propertyCount,
//         u16 serializablePropertyCount,
//         her prop: u16 index, u8 arrayDim, i32 nameIdx, tip (aşagida)
//   TIP (EPropertyType u8 ordinal + tip-basina ek):
//     0 Byte, 1 Bool, 2 Int, 3 Float, 4 Object, 5 Name, 6 Delegate, 7 Double,
//     8 Array, 9 Struct, 10 Str, 11 Text, 12 Interface, 13 MulticastDelegate,
//     14 WeakObject, 15 LazyObject, 16 AssetObject, 17 SoftObject, 18 UInt64,
//     19 UInt32, 20 UInt16, 21 Int64, 22 Int16, 23 Int8, 24 Map, 25 Set,
//     26 Enum, 27 FieldPath, 28 Optional, 29 Utf8Str, 30 AnsiStr, 31 Class,
//     32 MulticastInlineDelegate, 33 SoftClass, 34 VerseString,
//     35 VerseDynamic, 36 VerseFunction, 253/254 Custom, 255 Unknown
//     EnumProperty: inner tip + i32 enumNameIdx
//     StructProperty: i32 structTypeIdx
//     Array/Set/Optional: inner tip
//     Map: inner tip + value tip
//
// SINIRLAR (durst):
//   1) Oodle-sikistirilmis usmap cozulmez (not yazilir; payload yok).
//   2) Kepenler: isim LUT 200k, enum 50k, struct 100k, prop/export kepenleri -
//      asla throw etmez; uyumsuzlukta valid=false + notes.
//   3) Unversioned .uasset + .usmap ESLESMESI (schema tabanli property yuruyusu)
//      bu fazda YOK - yalnizca sema goruntuleme + JSON disa aktarma.
// ----------------------------------------------------------------------------

import * as nodeZlib from "node:zlib";
import type { UsmapEnum, UsmapInfo, UsmapProp, UsmapStruct } from "./types";

const USMAP_MAGIC = 0x30c4;

const USMAP_VERSION_NAMES = ["Initial", "PackageVersioning", "LongFName", "LargeEnums", "ExplicitEnumValues", "EngineVersioning"];

// CUE4Parse EPropertyType ordinal -> ad
const PROP_KIND_NAMES: Record<number, string> = {
  0: "ByteProperty",
  1: "BoolProperty",
  2: "IntProperty",
  3: "FloatProperty",
  4: "ObjectProperty",
  5: "NameProperty",
  6: "DelegateProperty",
  7: "DoubleProperty",
  8: "ArrayProperty",
  9: "StructProperty",
  10: "StrProperty",
  11: "TextProperty",
  12: "InterfaceProperty",
  13: "MulticastDelegateProperty",
  14: "WeakObjectProperty",
  15: "LazyObjectProperty",
  16: "AssetObjectProperty",
  17: "SoftObjectProperty",
  18: "UInt64Property",
  19: "UInt32Property",
  20: "UInt16Property",
  21: "Int64Property",
  22: "Int16Property",
  23: "Int8Property",
  24: "MapProperty",
  25: "SetProperty",
  26: "EnumProperty",
  27: "FieldPathProperty",
  28: "OptionalProperty",
  29: "Utf8StrProperty",
  30: "AnsiStrProperty",
  31: "ClassProperty",
  32: "MulticastInlineDelegateProperty",
  33: "SoftClassProperty",
  34: "VerseStringProperty",
  35: "VerseDynamicProperty",
  36: "VerseFunctionProperty",
  253: "CustomProperty_FD",
  254: "CustomProperty_FE",
  255: "Unknown",
};

// kepenkler
const CAP_MAX_NAMES = 200_000;
const CAP_MAX_ENUMS = 50_000;
const CAP_MAX_STRUCTS = 100_000;
const CAP_MAX_PROPS = 2_000; // struct basina
const CAP_MAX_ENUM_PAIRS = 4_096;
const CAP_MAX_DECOMP = 128 * 1024 * 1024;
const CAP_MAX_NAME = 4096;

interface RC {
  buf: Buffer;
  p: number;
  end: number;
  version: number;
}

function u8(c: RC): number | null {
  if (c.p + 1 > c.end) return null;
  return c.buf[c.p++];
}
function u16(c: RC): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readUInt16LE(c.p);
  c.p += 2;
  return v;
}
function i32(c: RC): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readInt32LE(c.p);
  c.p += 4;
  return v;
}
function u32(c: RC): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readUInt32LE(c.p);
  c.p += 4;
  return v;
}
function u64(c: RC): number | null {
  if (c.p + 8 > c.end) return null;
  const v = c.buf.readBigUInt64LE(c.p);
  c.p += 8;
  return Number(v);
}

// LUT'li isim referansi (ReadNameEntry: i32; -1 = null)
function readNameRef(c: RC, lut: string[]): string | null {
  const idx = i32(c);
  if (idx === null) return null;
  if (idx === -1) return "";
  if (idx < 0 || idx >= lut.length) return `?isim${idx}?`;
  return lut[idx];
}

function readNameEntry(c: RC): number | null {
  return i32(c);
}

function readPropType(c: RC, lut: string[], depth: number): Omit<UsmapProp, "name" | "index" | "arrayDim"> | null {
  if (depth > 8) return null;
  const kindByte = u8(c);
  if (kindByte === null) return null;
  const kind = PROP_KIND_NAMES[kindByte] ?? `tip#${kindByte}`;
  const out: Omit<UsmapProp, "name" | "index" | "arrayDim"> = { kind };

  switch (kindByte) {
    case 26: {
      // EnumProperty: inner + enumName
      const inner = readPropType(c, lut, depth + 1);
      const enumName = readNameRef(c, lut);
      if (inner === null || enumName === null) return null;
      out.innerKind = inner.kind;
      if (inner.structType) out.innerStructType = inner.structType;
      if (inner.enumName) out.innerEnumName = inner.enumName;
      out.enumName = enumName;
      break;
    }
    case 9: {
      const structType = readNameRef(c, lut);
      if (structType === null) return null;
      if (structType) out.structType = structType;
      break;
    }
    case 8:
    case 25:
    case 28: {
      const inner = readPropType(c, lut, depth + 1);
      if (inner === null) return null;
      out.innerKind = inner.kind;
      if (inner.structType) out.innerStructType = inner.structType;
      if (inner.enumName) out.innerEnumName = inner.enumName;
      break;
    }
    case 24: {
      const inner = readPropType(c, lut, depth + 1);
      const val = readPropType(c, lut, depth + 1);
      if (inner === null || val === null) return null;
      out.innerKind = inner.kind;
      if (inner.structType) out.innerStructType = inner.structType;
      if (inner.enumName) out.innerEnumName = inner.enumName;
      out.valueKind = val.kind;
      break;
    }
    default:
      break;
  }
  return out;
}

function readStruct(c: RC, lut: string[], notes: string[]): UsmapStruct | null {
  const nameIdx = readNameEntry(c);
  const superIdx = readNameEntry(c);
  const propertyCount = u16(c);
  const serializableCount = u16(c);
  if (nameIdx === null || superIdx === null || propertyCount === null || serializableCount === null) return null;
  const name = nameIdx === -1 ? "(isimsiz)" : nameIdx >= 0 && nameIdx < lut.length ? lut[nameIdx] : `?isim${nameIdx}?`;
  const superName = superIdx === -1 ? "" : superIdx >= 0 && superIdx < lut.length ? lut[superIdx] : `?isim${superIdx}?`;
  const props: UsmapProp[] = [];
  const cnt = Math.min(serializableCount, CAP_MAX_PROPS);
  if (serializableCount > CAP_MAX_PROPS) notes.push(`struct "${name}" prop kepeni (${serializableCount} > ${CAP_MAX_PROPS})`);
  for (let i = 0; i < cnt; i++) {
    const index = u16(c);
    const arrayDim = u8(c);
    const propNameIdx = readNameEntry(c);
    if (index === null || arrayDim === null || propNameIdx === null) return null;
    const type = readPropType(c, lut, 0);
    if (type === null) return null;
    const propName = propNameIdx === -1 ? "(isimsiz)" : propNameIdx >= 0 && propNameIdx < lut.length ? lut[propNameIdx] : `?isim${propNameIdx}?`;
    props.push({ name: propName, index, arrayDim, ...type });
  }
  return { name, superName, propertyCount, props };
}

function readPayload(payload: Buffer, version: number): UsmapInfo | null {
  const notes: string[] = [];
  const c: RC = { buf: payload, p: 0, end: payload.length, version };
  const nameCount = u32(c);
  if (nameCount === null || nameCount > CAP_MAX_NAMES) {
    notes.push("isim LUT sayisi gecersiz");
    return null;
  }
  const lut: string[] = [];
  const longNames = version >= 2; // LongFName
  for (let i = 0; i < nameCount; i++) {
    const len = longNames ? u16(c) : u8(c);
    if (len === null || len > CAP_MAX_NAME || c.p + len > c.end) {
      notes.push(`isim LUT ${i}. girisi okunamadi`);
      break;
    }
    lut.push(c.buf.toString("utf8", c.p, c.p + len));
    c.p += len;
  }
  if (lut.length !== nameCount) notes.push(`isim LUT kisim okundu (${lut.length}/${nameCount})`);

  const enums: UsmapEnum[] = [];
  const enumCount = u32(c);
  if (enumCount === null || enumCount > CAP_MAX_ENUMS) {
    notes.push("enum sayisi gecersiz");
    return null;
  }
  for (let i = 0; i < enumCount; i++) {
    const name = readNameRef(c, lut);
    if (name === null) {
      notes.push(`enum ${i} okunamadi`);
      break;
    }
    const pairCount = version >= 3 ? u16(c) : u8(c); // LargeEnums
    if (pairCount === null) {
      notes.push(`enum "${name}" girdi sayisi okunamadi`);
      break;
    }
    const pairs: { key: string; value: string }[] = [];
    const cnt = Math.min(pairCount, CAP_MAX_ENUM_PAIRS);
    if (pairCount > CAP_MAX_ENUM_PAIRS) notes.push(`enum "${name}" girdi kepeni (${pairCount})`);
    for (let j = 0; j < cnt; j++) {
      if (version >= 4) {
        // ExplicitEnumValues: u64 deger + isim
        const val = u64(c);
        const nm = readNameRef(c, lut);
        if (val === null || nm === null) {
          notes.push(`enum "${name}" ${j}. girdisi okunamadi`);
          break;
        }
        pairs.push({ key: String(val), value: nm || `(bos${j})` });
      } else {
        const nm = readNameRef(c, lut);
        if (nm === null) {
          notes.push(`enum "${name}" ${j}. girdisi okunamadi`);
          break;
        }
        pairs.push({ key: String(j), value: nm || `(bos${j})` });
      }
    }
    enums.push({ name: name || `(bos${i})`, pairs });
  }

  const structs: UsmapStruct[] = [];
  const structCount = u32(c);
  if (structCount === null || structCount > CAP_MAX_STRUCTS) {
    notes.push("struct sayisi gecersiz");
    return null;
  }
  let broken = false;
  for (let i = 0; i < structCount; i++) {
    const s = readStruct(c, lut, notes);
    if (s === null) {
      notes.push(`struct ${i} okunamadi (kalan ${structCount - i} struct atlandi)`);
      broken = true;
      break;
    }
    structs.push(s);
  }
  if (broken) notes.push("struct tablosu kisim okundu");

  return {
    kind: "usmap",
    valid: !broken && enums.length === enumCount && structs.length === structCount,
    compressed: "none",
    version,
    hasVersioning: false,
    versionUE4: undefined,
    versionUE5: undefined,
    netCL: undefined,
    enumCount,
    structCount,
    nameCount,
    enums,
    structs,
    notes,
  };
}

// --- konteyner acma ------------------------------------------------------------

function tryDecompress(method: string, comp: Buffer, decompSize: number, notes: string[]): Buffer | null {
  if (method === "none") return comp;
  if (method === "brotli") {
    try {
      const out = nodeZlib.brotliDecompressSync(comp);
      return out;
    } catch {
      notes.push("brotli cozumleme basarisiz");
      return null;
    }
  }
  if (method === "zstd") {
    const zstdFn = (nodeZlib as unknown as { zstdDecompressSync?: (b: Buffer) => Buffer }).zstdDecompressSync;
    if (typeof zstdFn === "function") {
      try {
        return zstdFn(comp);
      } catch {
        notes.push("zstd cozumleme basarisiz");
        return null;
      }
    }
    notes.push("bu calisma ortaminda zstd cozucu yok");
    return null;
  }
  notes.push(`${method} sikistirmasi bu surumde cozulmuyor`);
  return null;
}

// --- ana giris ----------------------------------------------------------------

export function parseUsmap(buf: Buffer): UsmapInfo | null {
  const notes: string[] = [];
  if (buf.length < 8) return null;
  if (buf.readUInt16LE(0) !== USMAP_MAGIC) return null;
  let p = 2;
  const version = buf[p];
  p += 1;
  if (version > 5) {
    notes.push(`bilinmeyen usmap surumu (${version}) - kisim parse`);
    return {
      kind: "usmap",
      valid: false,
      compressed: "none",
      version,
      hasVersioning: false,
      enumCount: 0,
      structCount: 0,
      nameCount: 0,
      enums: [],
      structs: [],
      notes: [...notes, "surum > 5: payload cozulmedi"],
      error: `bilinmeyen usmap surumu ${version}`,
    };
  }
  let hasVersioning = false;
  let versionUE4: number | undefined;
  let versionUE5: number | undefined;
  let engineVersion: string | undefined;
  let netCL: number | undefined;
  if (version >= 1) {
    hasVersioning = buf[p] !== 0;
    p += 1;
    if (hasVersioning) {
      if (version >= 5) {
        // FEngineVersion: u16 major + u16 minor + u16 patch + u32 changelist +
        // FString branch (i32 len + utf8, null dahil)
        if (p + 10 > buf.length) return null;
        const major = buf.readUInt16LE(p);
        const minor = buf.readUInt16LE(p + 2);
        const patch = buf.readUInt16LE(p + 4);
        const changelist = buf.readUInt32LE(p + 6);
        p += 10;
        const blen = buf.readInt32LE(p);
        p += 4;
        let branch = "";
        if (blen !== 0) {
          const abs = Math.abs(blen);
          if (abs > 1024 || p + abs > buf.length) return null;
          branch = buf.toString("utf8", p, p + abs).replace(/\0+$/, "");
          p += abs;
        }
        engineVersion = `${major}.${minor}.${patch} CL${changelist}${branch ? ` (${branch})` : ""}`;
      }
      if (p + 12 > buf.length) return null;
      versionUE4 = buf.readInt32LE(p);
      versionUE5 = buf.readInt32LE(p + 4);
      p += 8;
      // custom versionlar: i32 count + countx(16B guid + i32 version)
      const cvCount = buf.readInt32LE(p);
      p += 4;
      if (cvCount < 0 || cvCount > 4096 || p + cvCount * 20 > buf.length) {
        notes.push("custom version tablosu gecersiz - atlandi");
        return null;
      }
      p += cvCount * 20;
      netCL = buf.readUInt32LE(p);
      p += 4;
    }
  }
  if (p + 10 > buf.length) return null;
  const compByte = buf[p];
  p += 1;
  const method = compByte === 0 ? "none" : compByte === 1 ? "oodle" : compByte === 2 ? "brotli" : compByte === 3 ? "zstd" : `bilinmeyen(${compByte})`;
  const compSize = buf.readUInt32LE(p);
  const decompSize = buf.readUInt32LE(p + 4);
  p += 8;
  if (compSize > buf.length - p || decompSize > CAP_MAX_DECOMP) {
    notes.push("payload boyutlari gecersiz");
    return null;
  }
  const comp = buf.subarray(p, p + compSize);
  if (method === "none" && compSize !== decompSize) {
    notes.push(`sikistirma yok ama boyutlar eslesmiyor (${compSize} != ${decompSize})`);
  }
  const payload = tryDecompress(method, comp, decompSize, notes);
  if (!payload) {
    return {
      kind: "usmap",
      valid: false,
      compressed: method,
      version,
      hasVersioning,
      versionUE4,
      versionUE5,
      engineVersion,
      netCL,
      enumCount: 0,
      structCount: 0,
      nameCount: 0,
      enums: [],
      structs: [],
      notes: [...notes, "payload cozulemedi - sema yok"],
      error: `${method} payload cozulemedi`,
    };
  }
  if (payload.length !== decompSize) notes.push(`payload boyut farki: ${payload.length} != ${decompSize} (kabul)`);

  const info = readPayload(payload, version);
  if (!info) {
    return {
      kind: "usmap",
      valid: false,
      compressed: method,
      version,
      hasVersioning,
      versionUE4,
      versionUE5,
      engineVersion,
      netCL,
      enumCount: 0,
      structCount: 0,
      nameCount: 0,
      enums: [],
      structs: [],
      notes: [...notes, "payload sema cozumlemesi basarisiz"],
      error: "payload sema cozumlemesi basarisiz",
    };
  }
  info.compressed = method;
  info.hasVersioning = hasVersioning;
  info.versionUE4 = versionUE4;
  info.versionUE5 = versionUE5;
  info.engineVersion = engineVersion;
  info.netCL = netCL;
  if (USMAP_VERSION_NAMES[version]) {
    info.notes.push(`usmap surumu: ${version} (${USMAP_VERSION_NAMES[version]})`);
  }
  if (version < 3 && info.structs.length > 0) {
    info.notes.push("eski usmap surumu: enumlar 255 girdiyle sinirli olabilir");
  }
  return info;
}

// uyumluluk: null-guvenli sarmalayici adlar
export const usmapToJson = (info: UsmapInfo): string => JSON.stringify(info, null, 2);
