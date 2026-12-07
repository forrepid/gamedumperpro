// ----------------------------------------------------------------------------
// DumperPro Online - GPU doku cozucu + PNG gosterici veri modulu
//
// Kapsam: DDS / KTX / PVR / ASTC konteyner taramasi + blok-sikistirilmis
// formatlari (BC1/BC2/BC3/BC4/BC5/BC7/BC6H, ETC1, ETC2 RGB/RGBA, ASTC) yazilimla
// RGBA'ya cozer + minimal PNG encoder (indirme/onizleme icin).
//
// Kaynak/teyit: AssetRipper.TextureDecoder (MIT) ve bcdec (MIT) ALGORITMA
// BILGISI referans (kod kopyalamasi yok): BCn blok yapisi Microsoft BCn
// spesifikasyonundan, ETC1/ETC2 blok yapisi Khronos OpenGL ES ETC1/ETC2
// spesifikasyonundan dogrulandi. Format tabelasi:
//   BC1 (DXT1): 4x4 piksel = 8B  [c0 u16][c1 u16][32-bit indeks]
//   BC3 (DXT5): 16B [alpha 8B: a0 a1 + 48-bit indeks][renk 8B BC1]
//   BC4 (ATI1): 8B  [a0 a1 + 48-bit indeks] -> tek kanal
//   BC5 (ATI2): 16B [R kanali BC4][G kanali BC4]
//   ETC1:  8B [diff bit|flip bit|cwi1 3b|cwi2 3b|indeks 16b]
//   ETC2 RGB: benzer + T/H/Planar modlari (individual/diff olmayan 3 mod)
//   ETC2 RGBA8: 8B EAC alpha + 8B ETC2 RGB
//
// ONEMLI NOTLAR:
//   1) BC7/BC6H/ASTC cozuculer 0.7.1 ile eklendi (faz 2): BC7 tum modlar
//      (partition tablolari + P-bit + rotasyon + index secim), BC6H tum modlar
//      (delta/transform + unquantize + half cikti), ASTC LDR+HDR (void-extent,
//      ISE trit/quint agirliklar, CEM 0-15, partition, dual-plane).
//      PVRTC cozulemez (decodable:false) - tanima + boyut bilgisi verilir.
//   2) KTX2: tanima + vkFormat bilgisi; supercompression (zstd) cozulmez.
//   3) encodePng: kendi CRC32 + node:zlib deflateSync (IDAT). Filtre 0.
//   4) Asla throw etmez: truncation -> error + partial notes.
//
// Kaynak/teyit (faz 2): bcdec.h (MIT/Unlicense, iOrange) ALGORITMA SEMANTIGI
// referans (kod kopyalamasi yok): BC7/BC6H mod-bit siralari, partition
// tablolari (128+32 giris), unquantize/interpolate/finish_unquantize zinciri;
// ASTC: AssetRipper.TextureDecoder AstcDecoder.cs (MIT) semantigi referans
// (khronos ASTC spec: blockmode, CEM tablolari, ISE integer sequence encoding,
// weight infill). Tablolar upstream kaynaktan programatik cikarildi.
// ----------------------------------------------------------------------------

import { deflateSync } from "node:zlib";
import { decodeBc7Block, decodeBc6hBlock } from "./bc7";
import { decodeAstcBlock } from "./astc";

// --- tipler -----------------------------------------------------------------

export type TextureContainer = "dds" | "ktx" | "ktx2" | "pvr" | "astc" | "raw-blob" | null;

export interface TextureInfo {
  kind: Exclude<TextureContainer, null>;
  valid: boolean;
  width: number;
  height: number;
  mipCount: number;
  formatName: string;
  formatFamily: "bc" | "etc" | "astc" | "pvr" | "rgba" | "unknown";
  srgb: boolean;
  dataOffset: number;
  dataSize: number;
  blockW: number;
  blockH: number;
  decodable: boolean;
  notes: string[];
  error?: string;
}

export const TEXTURE_SUPPORTED_FORMATS = [
  "BC1",
  "BC2",
  "BC3",
  "BC4",
  "BC5",
  "BC6H",
  "BC6H_SF",
  "BC7",
  "ETC1",
  "ETC2_RGB",
  "ETC2_RGBA8",
  "RGBA8",
  "BGRA8",
  "ASTC_4x4",
  "ASTC_5x4",
  "ASTC_5x5",
  "ASTC_6x5",
  "ASTC_6x6",
  "ASTC_8x5",
  "ASTC_8x6",
  "ASTC_8x8",
  "ASTC_10x5",
  "ASTC_10x6",
  "ASTC_10x8",
  "ASTC_10x10",
  "ASTC_12x10",
  "ASTC_12x12",
];

// --- konteyner tarama --------------------------------------------------------

export function detectTexture(buf: Buffer, fileName?: string): TextureContainer {
  try {
    if (!buf || buf.length < 8) return null;
    if (buf.readUInt32LE(0) === 0x20534444) return "dds"; // "DDS "
    if (buf[0] === 0xab && buf[1] === 0x4b && buf[2] === 0x54 && buf[3] === 0x58 && buf[5] === 0x32)
      return "ktx2"; // «KTX 22» (bayt 5 = '2') - ONCE (0-3 ayni)
    if (buf[0] === 0xab && buf[1] === 0x4b && buf[2] === 0x54 && buf[3] === 0x58) return "ktx"; // «KTX 11»
    if (buf.readUInt32LE(0) === 0x03525650) return "pvr"; // "PVR\x03"
    if (buf[0] === 0x13 && buf[1] === 0xab && buf[2] === 0xa1 && buf[3] === 0x5c) return "astc";
    // dosya adi ipucu (ham blok verisi - header'siz upload'lar)
    if (fileName && /\.(dds|ktx2?|pvr|astc)$/i.test(fileName)) {
      if (/\.dds$/i.test(fileName)) return "dds";
      if (/\.ktx2$/i.test(fileName)) return "ktx2";
      if (/\.ktx$/i.test(fileName)) return "ktx";
      if (/\.pvr$/i.test(fileName)) return "pvr";
      return "astc";
    }
    return null;
  } catch {
    return null;
  }
}

// DDS fourCC / DXGI -> format adlari
function ddsFormat(fourCC: string, dxgi: number): { name: string; family: TextureInfo["formatFamily"]; decodable: boolean; blockW: number; blockH: number; bpp: number } {
  switch (fourCC) {
    case "DXT1":
      return { name: "BC1", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 4 };
    case "DXT2":
    case "DXT3":
      return { name: "BC2", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
    case "DXT4":
    case "DXT5":
      return { name: "BC3", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
    case "ATI1":
    case "BC4U":
    case "BC4S":
      return { name: "BC4", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 4 };
    case "ATI2":
    case "BC5U":
    case "BC5S":
      return { name: "BC5", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
    case "DX10": {
      switch (dxgi) {
        case 71:
          return { name: "BC1", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 4 };
        case 74:
          return { name: "BC2", family: "bc", decodable: false, blockW: 4, blockH: 4, bpp: 8 };
        case 77:
          return { name: "BC3", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
        case 80:
          return { name: "BC4", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 4 };
        case 83:
          return { name: "BC5", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
        case 95:
          return { name: "BC6H", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
        case 96:
          return { name: "BC6H_SF", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
        case 98:
        case 99:
          return { name: "BC7", family: "bc", decodable: true, blockW: 4, blockH: 4, bpp: 8 };
        case 28:
        case 29:
          return { name: "RGBA8", family: "rgba", decodable: true, blockW: 1, blockH: 1, bpp: 32 };
        default:
          return { name: `DXGI_${dxgi}`, family: "unknown", decodable: false, blockW: 1, blockH: 1, bpp: 32 };
      }
    }
    case "\0\0\0\0": {
      // RGB un sikistirilmis (DDPF ile)
      return { name: "RGBA8", family: "rgba", decodable: true, blockW: 1, blockH: 1, bpp: 32 };
    }
    default:
      return { name: fourCC.replace(/\0/g, "") || "bilinmeyen", family: "unknown", decodable: false, blockW: 4, blockH: 4, bpp: 32 };
  }
}

function glFormatToEtc(glFormat: number): { name: string; decodable: boolean; family: TextureInfo["formatFamily"] } {
  switch (glFormat) {
    case 0x8d64:
      return { name: "ETC1", decodable: true, family: "etc" };
    case 0x9274:
      return { name: "ETC2_RGB", decodable: true, family: "etc" };
    case 0x9276:
      return { name: "ETC2_RGBA1", decodable: false, family: "etc" };
    case 0x9278:
      return { name: "ETC2_RGBA8", decodable: true, family: "etc" };
    case 0x8e8c:
    case 0x8e8d:
      return { name: "BC7", decodable: true, family: "bc" };
    case 0x8e8e:
      return { name: "BC6H_SF", decodable: true, family: "bc" };
    case 0x8e8f:
      return { name: "BC6H", decodable: true, family: "bc" };
    default: {
      // ASTC ailesi: 0x93b0-0x93bd (4x4..12x12 LDR/HDR/sRGB)
      if (glFormat >= 0x93b0 && glFormat <= 0x93bd) {
        const dims = [
          [4, 4], [5, 4], [5, 5], [6, 5], [6, 6], [8, 5], [8, 6], [8, 8],
          [10, 5], [10, 6], [10, 8], [10, 10], [12, 10], [12, 12],
        ][glFormat - 0x93b0];
        return { name: `ASTC_${dims[0]}x${dims[1]}`, decodable: true, family: "astc" };
      }
      return { name: `GL_${glFormat.toString(16)}`, decodable: false, family: "unknown" };
    }
  }
}

// --- parse -------------------------------------------------------------------

export function parseTexture(buf: Buffer, fileName?: string): TextureInfo | null {
  try {
    const kind = detectTexture(buf, fileName);
    if (!kind) return null;
    const notes: string[] = [];
    if (kind === "dds") return parseDds(buf, notes);
    if (kind === "ktx" || kind === "ktx2") return parseKtx(buf, kind, notes);
    if (kind === "pvr") return parsePvr(buf, notes);
    if (kind === "astc") return parseAstc(buf, notes);
    return null;
  } catch (err) {
    return {
      kind: "dds",
      valid: false,
      width: 0,
      height: 0,
      mipCount: 0,
      formatName: "bilinmeyen",
      formatFamily: "unknown",
      srgb: false,
      dataOffset: 0,
      dataSize: 0,
      blockW: 4,
      blockH: 4,
      decodable: false,
      notes: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function parseDds(buf: Buffer, notes: string[]): TextureInfo | null {
  if (buf.length < 128) return null;
  const headerSize = buf.readUInt32LE(4);
  if (headerSize < 104) {
    notes.push(`DDS header boyutu siral disi: ${headerSize}`);
  }
  const flags = buf.readUInt32LE(8);
  const height = buf.readUInt32LE(12);
  const width = buf.readUInt32LE(16);
  const linearSize = buf.readUInt32LE(20);
  const mipCount = Math.max(1, buf.readUInt32LE(28));
  const pfOffset = 76; // DDS_PIXELFORMAT (20B offset 4+8+8+8+8+4+4+4+4)
  const pfSize = buf.readUInt32LE(pfOffset);
  const pfFlags = buf.readUInt32LE(pfOffset + 4);
  const fourCC = buf.subarray(pfOffset + 8, pfOffset + 12).toString("latin1");
  const bpp = buf.readUInt32LE(pfOffset + 16);
  let fmt = ddsFormat(fourCC, 0);
  let dataOffset = 4 + headerSize; // magic + DDS_HEADER; DX10 ext asagida
  let srgb = false;
  if (fourCC === "DX10") {
    if (buf.length < dataOffset + 20) return null;
    const dxgi = buf.readUInt32LE(dataOffset);
    const resDim = buf.readUInt32LE(dataOffset + 4);
    const miscFlag = buf.readUInt32LE(dataOffset + 12);
    srgb = (miscFlag & 0x1) !== 0; // DDS_RESOURCE_MISC_GENERATE_MIPMAPS degil; srgb bilinmiyor
    void resDim;
    fmt = ddsFormat("DX10", dxgi);
    dataOffset += 20;
  } else if (pfFlags & 0x40 && bpp === 32) {
    fmt = { name: "RGBA8", family: "rgba", decodable: true, blockW: 1, blockH: 1, bpp: 32 };
  } else if (pfFlags & 0x40 && bpp === 24) {
    fmt = { name: "RGB8", family: "rgba", decodable: false, blockW: 1, blockH: 1, bpp: 24 };
  }
  void flags;
  if (!width || !height || width > 16384 || height > 16384) {
    notes.push(`DDS boyut siral disi: ${width}x${height}`);
    return null;
  }
  const dataSize = Math.min(buf.length - dataOffset, linearSize > 0 ? linearSize : buf.length - dataOffset);
  if (!fmt.decodable) notes.push(`${fmt.name} cozucu bu surumde yok (faz 2) - yalnizca bilgiler`);
  if (bpp === 0 && fmt.family === "bc") notes.push("DDS_PIXELFORMAT bpp=0 (sikistirilmis - normal)");
  return {
    kind: "dds",
    valid: true,
    width,
    height,
    mipCount,
    formatName: fmt.name,
    formatFamily: fmt.family,
    srgb,
    dataOffset,
    dataSize,
    blockW: fmt.blockW,
    blockH: fmt.blockH,
    decodable: fmt.decodable,
    notes,
  };
}

function parseKtx(buf: Buffer, kind: "ktx" | "ktx2", notes: string[]): TextureInfo | null {
  if (kind === "ktx") {
    if (buf.length < 64) return null;
    const endianness = buf.readUInt32LE(12);
    if (endianness !== 0x04030201) {
      notes.push("KTX big-endian veya bozuk endian etiketi");
      return null;
    }
    const glFormat = buf.readUInt32LE(24);
    const width = buf.readUInt32LE(36);
    const height = buf.readUInt32LE(40);
    const mipCount = Math.max(1, buf.readUInt32LE(48));
    const kvSize = buf.readUInt32LE(56);
    let p = 64 + kvSize;
    if (kvSize > 1_000_000 || p + 8 > buf.length) return null;
    p += 8; // imageDataSize (mip0)
    const fmt = glFormatToEtc(glFormat);
    const blockDims = fmt.family === "astc" ? astcBlockDimsFromName(fmt.name) : [4, 4];
    return {
      kind: "ktx",
      valid: true,
      width,
      height,
      mipCount,
      formatName: fmt.name,
      formatFamily: fmt.family,
      srgb: false,
      dataOffset: p,
      dataSize: Math.max(0, buf.length - p),
      blockW: blockDims[0],
      blockH: blockDims[1],
      decodable: fmt.decodable,
      notes,
    };
  }
  // KTX2: baslik + vkFormat (decode faz 2)
  if (buf.length < 80) return null;
  const vkFormat = buf.readUInt32LE(24);
  const width = buf.readUInt32LE(32);
  const height = buf.readUInt32LE(36);
  const levelCount = Math.max(1, buf.readUInt32LE(52));
  notes.push("KTX2: supercompression/vkFormat cozumleme faz 2");
  return {
    kind: "ktx2",
    valid: true,
    width,
    height,
    mipCount: levelCount,
    formatName: `vkFormat_${vkFormat}`,
    formatFamily: "unknown",
    srgb: false,
    dataOffset: 0,
    dataSize: Math.max(0, buf.length - 80),
    blockW: 4,
    blockH: 4,
    decodable: false,
    notes,
  };
}

function parsePvr(buf: Buffer, notes: string[]): TextureInfo | null {
  if (buf.length < 44) return null;
  const flags = buf.readUInt32LE(4);
  const pf = buf.readUInt32LE(8); // uint veya fourCC
  const height = buf.readUInt32LE(12);
  const width = buf.readUInt32LE(16);
  const mipCount = Math.max(1, buf.readUInt32LE(20));
  let name = `PVR_${pf}`;
  let family: TextureInfo["formatFamily"] = "pvr";
  let decodable = false;
  if (pf === 0) {
    name = "PVRTC_2bpp";
  } else if (pf === 1) {
    name = "PVRTC_4bpp";
  } else if (pf === 6) {
    name = "ETC1";
    family = "etc";
    decodable = true;
  } else if (pf === 7) {
    name = "DXT1";
    family = "bc";
    decodable = true;
  } else if (pf === 22) {
    name = "DXT5";
    family = "bc";
    decodable = true;
  }
  const dataOffset = 44 + flags * 0;
  void flags;
  return {
    kind: "pvr",
    valid: true,
    width,
    height,
    mipCount,
    formatName: name,
    formatFamily: family,
    srgb: false,
    dataOffset,
    dataSize: Math.max(0, buf.length - dataOffset),
    blockW: 4,
    blockH: 4,
    decodable,
    notes,
  };
}

function parseAstc(buf: Buffer, notes: string[]): TextureInfo | null {
  if (buf.length < 16) return null;
  const blockX = buf[4];
  const blockY = buf[5];
  const width = buf.readUInt32LE(7) & 0xffffff;
  const widthFull = buf[7] | (buf[8] << 8) | (buf[9] << 16);
  const heightFull = buf[10] | (buf[11] << 8) | (buf[12] << 16);
  const mipCount = Math.max(1, buf[13] | (buf[14] << 8) | (buf[15] << 16));
  notes.push("ASTC LDR+HDR yazilim cozumu etkin (0.7.1) - void-extent/ISE/agirlik infill");
  return {
    kind: "astc",
    valid: true,
    width: widthFull,
    height: heightFull,
    mipCount,
    formatName: `ASTC_${blockX}x${blockY}`,
    formatFamily: "astc",
    srgb: false,
    dataOffset: 16,
    dataSize: Math.max(0, buf.length - 16),
    blockW: blockX,
    blockH: blockY,
    decodable: true,
    notes,
  };
}

function astcBlockDimsFromName(name: string): [number, number] {
  const m = /ASTC_(\d+)x(\d+)/.exec(name);
  return m ? [Number(m[1]), Number(m[2])] : [4, 4];
}

// --- BCn blok cozucu ---------------------------------------------------------

// RGB565 endpoint acimi
function decode565(v: number): [number, number, number] {
  const r5 = (v >> 11) & 0x1f;
  const g6 = (v >> 5) & 0x3f;
  const b5 = v & 0x1f;
  return [(r5 * 255) / 31, (g6 * 255) / 63, (b5 * 255) / 31];
}

// BC4/BC5 alpha endpoint interpolasyonu (8 agrilik)
function buildAlphaPalette(a0: number, a1: number): number[] {
  const pal = new Array<number>(8);
  pal[0] = a0;
  pal[1] = a1;
  if (a0 > a1) {
    pal[2] = (6 * a0 + 1 * a1) / 7;
    pal[3] = (5 * a0 + 2 * a1) / 7;
    pal[4] = (4 * a0 + 3 * a1) / 7;
    pal[5] = (3 * a0 + 4 * a1) / 7;
    pal[6] = (2 * a0 + 5 * a1) / 7;
    pal[7] = (1 * a0 + 6 * a1) / 7;
  } else {
    pal[2] = (4 * a0 + 1 * a1) / 5;
    pal[3] = (3 * a0 + 2 * a1) / 5;
    pal[4] = (2 * a0 + 3 * a1) / 5;
    pal[5] = (1 * a0 + 4 * a1) / 5;
    pal[6] = 0;
    pal[7] = 255;
  }
  return pal;
}

// BC1 renk blok cozumu -> rgba offset
function decodeBc1ColorBlock(
  d: Buffer,
  off: number,
  rgba: Uint8Array,
  x0: number,
  y0: number,
  w: number,
  h: number,
  hasAlpha: boolean,
): void {
  const c0 = d.readUInt16LE(off);
  const c1 = d.readUInt16LE(off + 2);
  const bits = d.readUInt32LE(off + 4);
  const [r0, g0, b0] = decode565(c0);
  const [r1, g1, b1] = decode565(c1);
  let p2: number[];
  let p3: number[];
  if (hasAlpha && c0 <= c1) {
    // DXT1a: 3 renk + seffaf siyah
    p2 = [Math.round((r0 + r1) / 2), Math.round((g0 + g1) / 2), Math.round((b0 + b1) / 2), 255];
    p3 = [0, 0, 0, 0];
  } else {
    p2 = [Math.round((2 * r0 + r1) / 3), Math.round((2 * g0 + g1) / 3), Math.round((2 * b0 + b1) / 3), 255];
    p3 = [Math.round((r0 + 2 * r1) / 3), Math.round((g0 + 2 * g1) / 3), Math.round((b0 + 2 * b1) / 3), 255];
  }
  const pal: number[][] = [
    [Math.round(r0), Math.round(g0), Math.round(b0), 255],
    [Math.round(r1), Math.round(g1), Math.round(b1), 255],
    p2,
    p3,
  ];
  for (let py = 0; py < 4; py++) {
    for (let px = 0; px < 4; px++) {
      const x = x0 + px;
      const y = y0 + py;
      if (x >= w || y >= h) continue;
      const idx = (bits >> (2 * (py * 4 + px))) & 3;
      const o = (y * w + x) * 4;
      rgba[o] = Math.round(pal[idx][0]);
      rgba[o + 1] = Math.round(pal[idx][1]);
      rgba[o + 2] = Math.round(pal[idx][2]);
      rgba[o + 3] = Math.round(pal[idx][3]);
    }
  }
}

// BC4/BC5 tek kanal blok -> indeksler
function decodeBc4Block(d: Buffer, off: number, out: Uint8Array): void {
  const a0 = d[off];
  const a1 = d[off + 1];
  const pal = buildAlphaPalette(a0, a1);
  let bits = 0;
  for (let i = 0; i < 6; i++) bits |= d[off + 2 + i] << (8 * i); // 48-bit
  for (let i = 0; i < 16; i++) {
    const code = (bits >> (3 * i)) & 7;
    out[i] = Math.round(pal[code]);
  }
}

// ETC1/ETC2 8B renk blok cozumu (ETC2 T/H/Planar modlari dahil)
// Kaynak: AssetRipper.TextureDecoder EtcDecoder.cs semantigi (blok yuruyusu,
// mod secimi: diff-bit 0 -> individual; 1 -> r/g/b tasma zinciri:
// T/H/Planar/diff; bit siralari, modifiye tablolari ve WriteOrder aynen).
function decodeEtcColorBlock(d: Buffer, off: number, out: Uint8Array, isEtc2: boolean): void {
  const i0 = d[off], i1 = d[off + 1], i2 = d[off + 2], i3 = d[off + 3];
  const i4 = d[off + 4], i5 = d[off + 5], i6 = d[off + 6], i7 = d[off + 7];
  const px = new Uint8Array(64); // 16 piksel RGBA (satir-major)
  const clamp = (v: number): number => (v < 0 ? 0 : v > 255 ? 255 : v);

  const apply = (c: number[], o: number, m: number): void => {
    const r = clamp(c[o * 3] + m);
    const g = clamp(c[o * 3 + 1] + m);
    const b = clamp(c[o * 3 + 2] + m);
    return void px.set([r, g, b, 255], 0);
  };

  // WriteOrder[i]: kolon-major tarama i -> satir-major cikis pikseli
  const WRITE_ORDER = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
  const SUBBLOCK = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1,
  ];
  const MOD = [
    2, 8, -2, -8, 5, 17, -5, -17, 9, 29, -9, -29, 13, 42, -13, -42,
    18, 60, -18, -60, 24, 80, -24, -80, 33, 106, -33, -106, 47, 183, -47, -183,
  ];
  const DIST = [3, 6, 11, 16, 23, 32, 41, 64];

  let j = (i6 << 8) | i7; // ikinci alt-blok indeks bitleri
  let k = (i4 << 8) | i5; // birinci alt-blok indeks bitleri
  const nib = (v: number): number => (v << 4) | v; // 4-bit -> 8-bit genisleme

  const setPx = (oi: number, r: number, g: number, b: number, a: number): void => {
    px[oi * 4] = clamp(r);
    px[oi * 4 + 1] = clamp(g);
    px[oi * 4 + 2] = clamp(b);
    px[oi * 4 + 3] = a;
  };

  const decodeSub = (c: number[], codeBase: [number, number], ti: number): void => {
    for (let i = 0; i < 16; i++, j >>>= 1, k >>>= 1) {
      const s = SUBBLOCK[ti + i];
      const index = ((k << 1) & 2) | (j & 1);
      const m = MOD[codeBase[s] + index];
      const o = s * 3;
      setPx(WRITE_ORDER[i], c[o] + m, c[o + 1] + m, c[o + 2] + m, 255);
    }
  };

  const c: number[] = new Array(9).fill(0);

  if ((i3 & 2) === 0) {
    // individual (ETC1 ve ETC2 ayni)
    const code: [number, number] = [(i3 >> 5) * 4, ((i3 >> 2) & 7) * 4];
    const ti = (i3 & 1) * 16;
    c[0] = (i0 & 0xf0) | (i0 >> 4);
    c[3] = (i0 & 0x0f) | ((i0 << 4) & 0xf0);
    c[1] = (i1 & 0xf0) | (i1 >> 4);
    c[4] = (i1 & 0x0f) | ((i1 << 4) & 0xf0);
    c[2] = (i2 & 0xf0) | (i2 >> 4);
    c[5] = (i2 & 0x0f) | ((i2 << 4) & 0xf0);
    decodeSub(c, code, ti);
  } else if (!isEtc2) {
    // ETC1 diff
    const code: [number, number] = [(i3 >> 5) * 4, ((i3 >> 2) & 7) * 4];
    const ti = (i3 & 1) * 16;
    const c0 = i0 & 0xf8;
    const c1 = i1 & 0xf8;
    const c2 = i2 & 0xf8;
    const dr = (i0 << 3) & 0x18 ? (i0 << 3) & 0x18 : (i0 << 3) & 0x18;
    void dr;
    const dR3 = ((i0 << 3) & 0x18) - ((i0 << 3) & 0x20);
    const dG3 = ((i1 << 3) & 0x18) - ((i1 << 3) & 0x20);
    const dB3 = ((i2 << 3) & 0x18) - ((i2 << 3) & 0x20);
    c[0] = c0 | (c0 >> 5);
    c[1] = c1 | (c1 >> 5);
    c[2] = c2 | (c2 >> 5);
    c[3] = clamp(c0 + dR3) | (clamp(c0 + dR3) >> 5);
    c[4] = clamp(c1 + dG3) | (clamp(c1 + dG3) >> 5);
    c[5] = clamp(c2 + dB3) | (clamp(c2 + dB3) >> 5);
    decodeSub(c, code, ti);
  } else {
    // ETC2: r/g/b tasma zinciri (T/H/Planar/diff)
    const r = i0 & 0xf8;
    const dr = ((i0 << 3) & 0x18) - ((i0 << 3) & 0x20);
    const g = i1 & 0xf8;
    const dg = ((i1 << 3) & 0x18) - ((i1 << 3) & 0x20);
    const b = i2 & 0xf8;
    const db = ((i2 << 3) & 0x18) - ((i2 << 3) & 0x20);
    const rOver = r + dr < 0 || r + dr > 255;
    const gOver = g + dg < 0 || g + dg > 255;
    const bOver = b + db < 0 || b + db > 255;

    if (rOver) {
      // T modu
      c[0] = ((i0 << 3) & 0xc0) | ((i0 << 4) & 0x30) | ((i0 >> 1) & 0xc) | (i0 & 3);
      c[1] = (i1 & 0xf0) | (i1 >> 4);
      c[2] = (i1 & 0x0f) | ((i1 << 4) & 0xf0);
      c[3] = (i2 & 0xf0) | (i2 >> 4);
      c[4] = (i2 & 0x0f) | ((i2 << 4) & 0xf0);
      c[5] = (i3 & 0xf0) | (i3 >> 4);
      const ti = ((i3 >> 1) & 6) | (i3 & 1);
      const dd = DIST[ti];
      for (let i = 0; i < 16; i++, j >>>= 1, k >>>= 1) {
        const index = ((k << 1) & 2) | (j & 1);
        // 0: colorA raw, 1: colorB+d, 2: colorB raw, 3: colorB-d
        if (index === 0) setPx(WRITE_ORDER[i], c[0], c[1], c[2], 255);
        else if (index === 2) setPx(WRITE_ORDER[i], c[3], c[4], c[5], 255);
        else {
          const m = index === 1 ? dd : -dd;
          setPx(WRITE_ORDER[i], c[3] + m, c[4] + m, c[5] + m, 255);
        }
      }
    } else if (gOver) {
      // H modu
      c[0] = ((i0 << 1) & 0xf0) | ((i0 >> 3) & 0xf);
      c[1] = ((i0 << 5) & 0xe0) | (i1 & 0x10);
      c[1] |= c[1] >> 4;
      c[2] = (i1 & 8) | ((i1 << 1) & 6) | (i2 >> 7);
      c[2] |= nib(c[2] & 0x0f);
      c[3] = ((i2 << 1) & 0xf0) | ((i2 >> 3) & 0xf);
      c[4] = ((i2 << 5) & 0xe0) | ((i3 >> 3) & 0x10);
      c[4] |= c[4] >> 4;
      c[5] = ((i3 << 1) & 0xf0) | ((i3 >> 3) & 0xf);
      let di = (i3 & 4) | ((i3 << 1) & 2);
      if (c[0] > c[3] || (c[0] === c[3] && (c[1] > c[4] || (c[1] === c[4] && c[2] >= c[5])))) di++;
      const dd = DIST[di];
      for (let i = 0; i < 16; i++, j >>>= 1, k >>>= 1) {
        const index = ((k << 1) & 2) | (j & 1);
        const o = index < 2 ? 0 : 3;
        const m = index === 0 || index === 2 ? dd : -dd;
        setPx(WRITE_ORDER[i], c[o] + m, c[o + 1] + m, c[o + 2] + m, 255);
      }
    } else if (bOver) {
      // Planar modu (referans byte-semantigi aynen)
      c[0] = ((i0 << 1) & 0xfc) | ((i0 >> 5) & 3);
      c[1] = ((i0 << 7) & 0x80) | (i1 & 0x7e) | (i0 & 1);
      c[2] = ((i1 << 7) & 0x80) | ((i2 << 2) & 0x60) | ((i2 << 3) & 0x18) | ((i3 >> 5) & 4);
      c[2] |= c[2] >> 6;
      c[3] = ((i3 << 1) & 0xf8) | ((i3 << 2) & 4) | ((i3 >> 5) & 3);
      c[4] = (i4 & 0xfe) | (i4 >> 7);
      c[5] = ((i4 << 7) & 0x80) | ((i5 >> 1) & 0x7c);
      c[5] |= c[5] >> 6;
      c[6] = ((i5 << 5) & 0xe0) | ((i6 >> 3) & 0x1c) | ((i5 >> 1) & 3);
      c[7] = ((i6 << 3) & 0xf8) | ((i7 >> 5) & 6) | ((i6 >> 4) & 1);
      c[8] = ((i7 << 2) & 0xff) | ((i7 >> 4) & 3);
      for (let y = 0, i = 0; y < 4; y++) {
        for (let x = 0; x < 4; x++, i++) {
          const ri = clamp((x * (c[3] - c[0]) + y * (c[6] - c[0]) + 4 * c[0] + 2) >> 2);
          const gi = clamp((x * (c[4] - c[1]) + y * (c[7] - c[1]) + 4 * c[1] + 2) >> 2);
          const bi = clamp((x * (c[5] - c[2]) + y * (c[8] - c[2]) + 4 * c[2] + 2) >> 2);
          px[i * 4] = ri;
          px[i * 4 + 1] = gi;
          px[i * 4 + 2] = bi;
          px[i * 4 + 3] = 255;
        }
      }
    } else {
      // differential
      const code: [number, number] = [(i3 >> 5) * 4, ((i3 >> 2) & 7) * 4];
      const ti = (i3 & 1) * 16;
      c[0] = r | (r >> 5);
      c[1] = g | (g >> 5);
      c[2] = b | (b >> 5);
      c[3] = clamp(r + dr) | (clamp(r + dr) >> 5);
      c[4] = clamp(g + dg) | (clamp(g + dg) >> 5);
      c[5] = clamp(b + db) | (clamp(b + db) >> 5);
      decodeSub(c, code, ti);
    }
  }
  void apply;
  // cikti: 16 piksel RGBA (satir-major)
  out.set(px.subarray(0, 64));
}

// EAC alfa 8B blok (ETC2_RGBA8 alfa yarisi; referans EtcDecoder semantigi)
const ETC2_ALPHA_MOD: number[] = [
  -3, -6, -9, -15, 2, 5, 8, 14,
  -3, -7, -10, -13, 2, 6, 9, 12,
  -2, -5, -8, -13, 1, 4, 7, 12,
  -2, -4, -6, -13, 1, 3, 5, 12,
  -3, -6, -8, -12, 2, 5, 7, 11,
  -3, -7, -9, -11, 2, 6, 8, 10,
  -4, -7, -8, -11, 3, 6, 7, 10,
  -3, -5, -8, -11, 2, 4, 7, 10,
  -2, -6, -8, -10, 1, 5, 7, 9,
  -2, -5, -8, -10, 1, 4, 7, 9,
  -2, -4, -8, -10, 1, 3, 7, 9,
  -2, -5, -7, -10, 1, 4, 6, 9,
  -3, -4, -7, -10, 2, 3, 6, 9,
  -1, -2, -3, -10, 0, 1, 2, 9,
  -4, -6, -8, -9, 3, 5, 7, 8,
  -3, -5, -7, -9, 2, 4, 6, 8,
];

function decodeEacAlphaBlock(d: Buffer, off: number, out: Uint8Array): void {
  const base = d[off];
  const data1 = d[off + 1];
  const mul = data1 >> 4;
  const table = data1 & 0xf;
  const WRITE_ORDER_REV = [15, 11, 7, 3, 14, 10, 6, 2, 13, 9, 5, 1, 12, 8, 4, 0];
  if (mul === 0) {
    for (let i = 0; i < 16; i++) out[WRITE_ORDER_REV[i]] = base;
    return;
  }
  // 48-bit indeks: bayt sirasi ters (in7|in6<<8|in5<<16|in4<<24|in3<<32|in2<<40)
  let l = 0n;
  l |= BigInt(d[off + 7]);
  l |= BigInt(d[off + 6]) << 8n;
  l |= BigInt(d[off + 5]) << 16n;
  l |= BigInt(d[off + 4]) << 24n;
  l |= BigInt(d[off + 3]) << 32n;
  l |= BigInt(d[off + 2]) << 40n;
  for (let i = 0; i < 16; i++, l >>= 3n) {
    const code = Number(l & 7n);
    const val = base + mul * ETC2_ALPHA_MOD[table * 8 + code];
    out[WRITE_ORDER_REV[i]] = val < 0 ? 0 : val > 255 ? 255 : val;
  }
}

// --- decodeTexture -----------------------------------------------------------

export function decodeTexture(
  buf: Buffer,
  info: TextureInfo,
): { rgba: Uint8Array; width: number; height: number } | null {
  try {
    if (!info.decodable || !info.valid) return null;
    const { width: w, height: h } = info;
    if (w <= 0 || h <= 0 || w > 4096 || h > 4096) return null;
    const rgba = new Uint8Array(w * h * 4);
    const d = buf;
    const off0 = info.dataOffset;

    const fillBlocks = (blockBytes: number, fn: (blockOff: number, bx: number, by: number) => void): boolean => {
      const bxN = Math.ceil(w / info.blockW);
      const byN = Math.ceil(h / info.blockH);
      for (let by = 0; by < byN; by++) {
        for (let bx = 0; bx < bxN; bx++) {
          const off = off0 + (by * bxN + bx) * blockBytes;
          if (off + blockBytes > d.length) return false;
          fn(off, bx, by);
        }
      }
      return true;
    };

    switch (info.formatName) {
      case "BC1": {
        // DXT1: c0<=c1 -> 3 renk + seffaf siyah (hasAlpha true)
        const ok = fillBlocks(8, (off, bx, by) => {
          decodeBc1ColorBlock(d, off, rgba, bx * 4, by * 4, w, h, true);
        });
        if (!ok) return null;
        return { rgba, width: w, height: h };
      }
      case "BC2": {
        // BC2: alfa 8B (4-bit alfa) + BC1 renk - basit: 16B blok
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 16;
            if (off + 16 > d.length) return null;
            // alfa: 4-bit x 16
            for (let i = 0; i < 16; i++) {
              const a = (d[off + (i >> 1)] >> ((i & 1) * 4)) & 0xf;
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) rgba[(y * w + x) * 4 + 3] = (a * 255) / 15;
            }
            decodeBc1ColorBlock(d, off + 8, rgba, bx * 4, by * 4, w, h, false);
          }
        return { rgba, width: w, height: h };
      }
      case "BC3": {
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        const alphaTmp = new Uint8Array(16);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 16;
            if (off + 16 > d.length) return null;
            decodeBc4Block(d, off, alphaTmp);
            for (let i = 0; i < 16; i++) {
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) rgba[(y * w + x) * 4 + 3] = alphaTmp[i];
            }
            decodeBc1ColorBlock(d, off + 8, rgba, bx * 4, by * 4, w, h, false);
          }
        return { rgba, width: w, height: h };
      }
      case "BC4": {
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        const tmp = new Uint8Array(16);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 8;
            if (off + 8 > d.length) return null;
            decodeBc4Block(d, off, tmp);
            for (let i = 0; i < 16; i++) {
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) {
                const o = (y * w + x) * 4;
                rgba[o] = rgba[o + 1] = rgba[o + 2] = tmp[i];
                rgba[o + 3] = 255;
              }
            }
          }
        return { rgba, width: w, height: h };
      }
      case "BC5": {
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        const rTmp = new Uint8Array(16);
        const gTmp = new Uint8Array(16);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 16;
            if (off + 16 > d.length) return null;
            decodeBc4Block(d, off, rTmp);
            decodeBc4Block(d, off + 8, gTmp);
            for (let i = 0; i < 16; i++) {
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) {
                const o = (y * w + x) * 4;
                rgba[o] = rTmp[i];
                rgba[o + 1] = gTmp[i];
                rgba[o + 2] = 0;
                rgba[o + 3] = 255;
              }
            }
          }
        return { rgba, width: w, height: h };
      }
      case "BC7": {
        const ok = fillBlocks(16, (off, bx, by) => {
          decodeBc7Block(d, off, rgba, bx * 4, by * 4, w);
        });
        if (!ok) return null;
        return { rgba, width: w, height: h };
      }
      case "BC6H":
      case "BC6H_SF": {
        // BC6H HDR -> RGBA8 kepenk politikasi (0..1 disi kepenklenir)
        const ok = fillBlocks(16, (off, bx, by) => {
          decodeBc6hBlock(d, off, rgba, bx * 4, by * 4, w, info.formatName === "BC6H_SF");
        });
        if (!ok) return null;
        return { rgba, width: w, height: h };
      }
      case "ETC1":
      case "ETC2_RGB": {
        const tmp = new Uint8Array(64); // 16 piksel RGBA
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 8;
            if (off + 8 > d.length) return null;
            decodeEtcColorBlock(d, off, tmp, info.formatName === "ETC2_RGB");
            for (let i = 0; i < 16; i++) {
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) {
                const o = (y * w + x) * 4;
                rgba[o] = tmp[i * 4];
                rgba[o + 1] = tmp[i * 4 + 1];
                rgba[o + 2] = tmp[i * 4 + 2];
                rgba[o + 3] = tmp[i * 4 + 3];
              }
            }
          }
        return { rgba, width: w, height: h };
      }
      case "ETC2_RGBA8": {
        const colorTmp = new Uint8Array(64);
        const alphaTmp = new Uint8Array(16);
        const bxN = Math.ceil(w / 4);
        const byN = Math.ceil(h / 4);
        for (let by = 0; by < byN; by++)
          for (let bx = 0; bx < bxN; bx++) {
            const off = off0 + (by * bxN + bx) * 16;
            if (off + 16 > d.length) return null;
            decodeEacAlphaBlock(d, off, alphaTmp);
            decodeEtcColorBlock(d, off + 8, colorTmp, true);
            for (let i = 0; i < 16; i++) {
              const x = bx * 4 + (i & 3);
              const y = by * 4 + (i >> 2);
              if (x < w && y < h) {
                const o = (y * w + x) * 4;
                rgba[o] = colorTmp[i * 4];
                rgba[o + 1] = colorTmp[i * 4 + 1];
                rgba[o + 2] = colorTmp[i * 4 + 2];
                rgba[o + 3] = alphaTmp[i];
              }
            }
          }
        return { rgba, width: w, height: h };
      }
      default: {
        // ASTC ailesi: ASTC_WxH (blok her zaman 16 bayt / 128 bit)
        if (info.formatName.startsWith("ASTC_")) {
          const ok = fillBlocks(16, (off, bx, by) => {
            decodeAstcBlock(d, off, rgba, bx * info.blockW, by * info.blockH, w, info.blockW, info.blockH);
          });
          if (!ok) return null;
          return { rgba, width: w, height: h };
        }
        return null;
      }
      case "RGBA8":
      case "BGRA8": {
        const stride = w * 4;
        if (off0 + stride * h > d.length) return null;
        for (let i = 0; i < w * h; i++) {
          const s = off0 + i * 4;
          const o = i * 4;
          if (info.formatName === "BGRA8") {
            rgba[o] = d[s + 2];
            rgba[o + 1] = d[s + 1];
            rgba[o + 2] = d[s];
            rgba[o + 3] = d[s + 3];
          } else {
            rgba[o] = d[s];
            rgba[o + 1] = d[s + 1];
            rgba[o + 2] = d[s + 2];
            rgba[o + 3] = d[s + 3];
          }
        }
        return { rgba, width: w, height: h };
      }
    }
  } catch {
    return null;
  }
}

// --- PNG encoder -------------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Buffer | Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "latin1");
  const crcBuf = Buffer.concat([typeBuf, data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(crcBuf), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

export function encodePng(rgba: Uint8Array, width: number, height: number): Buffer | null {
  try {
    if (!rgba || width <= 0 || height <= 0 || width > 8192 || height > 8192) return null;
    if (rgba.length < width * height * 4) return null;
    // ham scanline'lar (filtre 0) + IDAT
    const raw = Buffer.alloc((width * 4 + 1) * height);
    for (let y = 0; y < height; y++) {
      raw[y * (width * 4 + 1)] = 0; // filter none
      for (let x = 0; x < width * 4; x++) {
        raw[y * (width * 4 + 1) + 1 + x] = rgba[y * width * 4 + x];
      }
    }
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(width, 0);
    ihdr.writeUInt32BE(height, 4);
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    const idat = deflateSync(raw, { level: 6 });
    const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND", Buffer.alloc(0))]);
  } catch {
    return null;
  }
}
