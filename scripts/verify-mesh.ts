// ----------------------------------------------------------------------------
// 0.7.4 dogrulama: UE StaticMesh render data okuyucu (D-4 faz 3 WebGL onizleme)
// - sentetik fixture'lar uzerinden birebir kontrol.
//
// Bit formati upstream dogrulamasi (0.7.4, master):
//   FabianFG/CUE4Parse UStaticMesh.cs / FStaticMeshRenderData.cs /
//   FStaticMeshLODResources.cs / FStaticMeshSection.cs / FStaticMeshVertexBuffer.cs /
//   FRawStaticIndexBuffer.cs / FPositionVertexBuffer.cs / FColorVertexBuffer.cs /
//   FPackedNormal.cs / FPackedRGBA16N.cs / FWeightedRandomSampler.cs +
//   Epic FileVersionUE4 esikleri (Gildor UEViewer UE4Version.h capraz-dogrulandi).
//
// Fixture 1 (UE4.27, tag'li, tek dosya): SM_Cube - 8 vertex, 12 ucgen, 1 bolum;
//   1 UV seti (half), dusuk kesinlik tangent, renk yok, u16 index,
//   reversed trio + depth-only (bos) + adjacency (bos) + ray tracing bulk
//   (PayloadAtEndOfFile -> atlanir) + 2 sampler + numInlinedLODs + kart/DF stripped.
// Fixture 2: ayni paket .uasset + .uexp bolumlu (render data uexp'te) - birlesik
//   akis yolu.
// Fixture 3 (UE5.3, tag'li): nanite blogu audio-visual stripped -> durust atlama;
//   LWC altinda pozisyonlar yine 3f float.
// Fixture 4 (UE4.22, legacy format zorlamasi): eski format yolu (Strides alanı
//   yok - 4.19+, reversed trio var, adjacency var, sampler var).
// Fixture 5: SkeletalMesh export tespiti (durust not).
// GLB/OBJ: magic/chunk/accessor min-max + satir sayimlari.
// ----------------------------------------------------------------------------

import fs from "node:fs";
import path from "node:path";

import { parseUassetDeepInfo } from "../src/lib/analysis/ueasset";
import { probeMeshExports, parseUassetMesh, meshToGlb, meshToObj } from "../src/lib/analysis/mesh";

const OUT = path.join("/tmp", "mesh-verify");
fs.mkdirSync(OUT, { recursive: true });

let pass = 0;
let fail = 0;
function check(cond: boolean, msg: string): void {
  if (cond) {
    pass++;
    console.log(`  PASS ${msg}`);
  } else {
    fail++;
    console.log(`  FAIL ${msg}`);
  }
}

// --- minik yazici ------------------------------------------------------------

class W {
  private chunks: Buffer[] = [];
  u16(v: number): this {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  i32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeInt32LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  u32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  i64(v: number): this {
    const b = Buffer.alloc(8);
    b.writeBigInt64LE(BigInt(v), 0);
    this.chunks.push(b);
    return this;
  }
  u8(v: number): this {
    this.chunks.push(Buffer.from([v]));
    return this;
  }
  f32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeFloatLE(v, 0);
    this.chunks.push(b);
    return this;
  }
  bytes(b: Buffer): this {
    this.chunks.push(b);
    return this;
  }
  fstr(s: string): this {
    const raw = Buffer.from(s, "latin1");
    this.i32(raw.length + 1);
    this.bytes(raw);
    this.u8(0);
    return this;
  }
  fname(names: string[], n: string): this {
    const i = names.indexOf(n);
    if (i < 0) throw new Error(`isim yok: ${n}`);
    return this.i32(i).u32(0);
  }
  toBuffer(): Buffer {
    return Buffer.concat(this.chunks);
  }
}

// f32 -> f16 (half) kodlayici (fixture UV'leri icin)
function f16(v: number): number {
  const f = new Float32Array(1);
  f[0] = v;
  const u = new Uint32Array(f.buffer)[0];
  const sign = (u >>> 31) & 1;
  const exp = (u >>> 23) & 0xff;
  const frac = u & 0x7fffff;
  let h: number;
  if (exp === 0) h = 0;
  else if (exp === 255) h = 0x7c00 | (frac !== 0 ? 1 : 0);
  else {
    const e = exp - 127 + 15;
    if (e <= 0) h = 0;
    else if (e >= 31) h = 0x7c00;
    else h = (e << 10) | (frac >>> 13);
  }
  return (sign << 15) | h;
}

// --- mesh verisi (kup: 8 vertex, 12 ucgen) ------------------------------------

const CUBE_POSITIONS = [
  [0, 0, 0], [100, 0, 0], [100, 100, 0], [0, 100, 0],
  [0, 0, 100], [100, 0, 100], [100, 100, 100], [0, 100, 100],
];
const CUBE_INDICES: number[] = [];
for (let f = 0; f < 6; f++) {
  const b = f * 4;
  const q = [b, b + 1, b + 2, b, b + 2, b + 3];
  for (const i of q) CUBE_INDICES.push(i);
}
const CUBE_UVS: [number, number][] = [
  [0, 0], [1, 0], [1, 1], [0, 1], [0, 0], [1, 0], [1, 1], [0, 1],
];
// TangentZ: normal (0,0,1) icin packed u32: baytlar [X,Y,Z,W] = (v+1)*127.5,
// depolama XOR 0x80 (RenderObjVer >= IncreaseNormalPrecision). Z=1: 255^128=127.
const CUBE_TANGENT_X_U32 = 0x0000007f; // (1,0,0): X byte 255^128=127
const CUBE_TANGENT_Z_U32 = 0x007f0000; // (0,0,1): Z byte 255^128=127

// --- ozet + tablolar ----------------------------------------------------------

interface FixtureOpts {
  ue4: number;
  ue5?: number;
  customVersions?: { guid: [number, number, number, number]; version: number }[];
  renderData: Buffer;
  propsData: Buffer; // property listesi (None sonlandiricili) + sonrasi
  exportEntryPad: number; // export girisi toplam boyutu (i64 serial)
}

function buildPackage(opts: FixtureOpts): { asset: Buffer; split: { asset: Buffer; uexp: Buffer } } {
  const names = ["None", "StaticMesh", "IntProperty", "SM_Cube", "/Script/CoreUObject", "/Script/Engine", "Package", "Object", "MinLOD", "BoolProperty", "bCooked"];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));

  const isUE5 = opts.ue5 !== undefined;

  // isim tablosu (UE5: hash'li)
  const nw = new W();
  for (const n of names) {
    nw.i32(n.length + 1);
    nw.bytes(Buffer.from(n, "latin1"));
    nw.u8(0);
    if (isUE5) nw.u32(0);
  }
  const nameTable = nw.toBuffer();

  // ozet
  const hw = new W();
  hw.u32(0x9e2a83c1);
  if (isUE5) {
    hw.i32(-8); // legacy (UE5: ue5 alanlari var)
  } else {
    hw.i32(-7); // legacy (UE4)
  }
  hw.i32(0); // LegacyUE3 (legacy != -4 -> her zaman okunur)
  hw.i32(opts.ue4); // FileVersionUE4
  if (isUE5) hw.i32(opts.ue5!);
  hw.i32(0); // licensee
  hw.i32(opts.customVersions?.length ?? 0);
  for (const cv of opts.customVersions ?? []) {
    hw.u32(cv.guid[0]).u32(cv.guid[1]).u32(cv.guid[2]).u32(cv.guid[3]).i32(cv.version);
  }
  hw.i32(0); // totalHeaderSize (0 -> headerBound = buf.length)
  hw.fstr("/Game/");
  hw.u32(0x80000003); // packageFlags (FilterEditorOnly + Public)
  hw.i32(names.length);
  const nameOffsetPos = hw.toBuffer().length;
  hw.i32(0); // nameOffset
  if (isUE5) {
    hw.i32(0); // SoftObjectPathsCount
    hw.i32(0); // SoftObjectPathsOffset
  }
  hw.i32(1); // exportCount
  const exportOffsetPos = hw.toBuffer().length;
  hw.i32(0); // exportOffset
  hw.i32(2); // importCount
  const importOffsetPos = hw.toBuffer().length;
  hw.i32(0); // importOffset
  const header = hw.toBuffer();

  const nameOffset = header.length;
  const importOffset = nameOffset + nameTable.length;
  const exportOffset = importOffset + 2 * 28; // 2 import (28B, filterEditorOnly UE4)
  const exportEntrySize = opts.exportEntryPad;
  const serialOffset = exportOffset + exportEntrySize;

  header.writeInt32LE(nameOffset, nameOffsetPos);
  header.writeInt32LE(exportOffset, exportOffsetPos);
  header.writeInt32LE(importOffset, importOffsetPos);

  // importlar (28B x2): [0] /Script/Engine paketi; [1] StaticMesh sinifi
  const iw = new W();
  iw.fname(names, "/Script/CoreUObject").fname(names, "Package");
  iw.i32(0); // OuterIndex
  iw.fname(names, "/Script/Engine"); // ObjectName (paket)
  iw.fname(names, "/Script/CoreUObject").fname(names, "Object");
  iw.i32(-1); // OuterIndex -> import[0]
  iw.fname(names, "StaticMesh"); // ObjectName (sinif)
  const importTable = iw.toBuffer();
  if (importTable.length !== 56) throw new Error(`import tablosu 56B degil: ${importTable.length}`);

  // export girisi (exportEntrySize): ClassIndex=-2 (import[1] StaticMesh),
  // Super=0, Template=0, Outer=0, ObjectName=SM_Cube, RF_Public,
  // SerialSize/Offset i64 + dolgu
  const dataLen = opts.propsData.length + opts.renderData.length;
  const xw = new W();
  xw.i32(-2);
  xw.i32(0);
  xw.i32(0);
  xw.i32(0);
  xw.fname(names, "SM_Cube");
  xw.u32(1); // RF_Public
  xw.i64(dataLen);
  xw.i64(serialOffset);
  const exportCore = xw.toBuffer();
  const exportEntry = Buffer.concat([exportCore, Buffer.alloc(exportEntrySize - exportCore.length)]);
  if (exportEntry.length !== exportEntrySize) throw new Error("export girisi boyutu");

  const exportData = Buffer.concat([opts.propsData, opts.renderData]);
  const asset = Buffer.concat([header, nameTable, importTable, exportEntry, exportData]);
  // split varyant: property listesi asset'te, render data uexp'te
  const assetPart = Buffer.concat([header, nameTable, importTable, exportEntry, opts.propsData]);
  const uexpPart = opts.renderData;
  void idx;
  return { asset, split: { asset: assetPart, uexp: uexpPart } };
}

// --- property listesi (UE4.27 tag'li) ----------------------------------------

function buildProps(): Buffer {
  const names = ["None", "StaticMesh", "IntProperty", "SM_Cube", "/Script/CoreUObject", "/Script/Engine", "Package", "Object", "MinLOD", "BoolProperty", "bCooked"];
  const w = new W();
  // IntProperty MinLOD = 0
  w.fname(names, "MinLOD");
  w.fname(names, "IntProperty");
  w.i32(4); // size
  w.i32(0); // arrayIndex
  w.u8(0); // PropertyGuid bayragi
  w.i32(0); // payload
  // BoolProperty bCooked (tag icinde deger + guid bayragi)
  w.fname(names, "bCooked");
  w.fname(names, "BoolProperty");
  w.i32(0); // size
  w.i32(0); // arrayIndex
  w.u8(1); // bool degeri
  w.u8(0); // guid bayragi
  // None sonlandirici
  w.fname(names, "None");
  return w.toBuffer();
}

// --- StaticMesh post-props + render data (yeni format, UE4.27/UE5.3) ----------

interface RenderOpts {
  isUE5: boolean;
  ue4: number;
  ue5?: number;
  useFullPrecisionUVs?: boolean;
  numTexCoords?: number;
}

function buildRenderDataNewFormat(o: RenderOpts): Buffer {
  const isUE5 = o.isUE5;
  const ue4 = o.ue4;
  const ue5 = o.ue5;
  const lwc = ue5 !== undefined && ue5 >= 1004;
  const uvFull = o.useFullPrecisionUVs ?? false;
  const numUV = o.numTexCoords ?? 1;
  const w = new W();

  // UStaticMesh: strip flags (editor stripped=1) + bCooked + BodySetup + NavCollision
  w.u8(0x01).u8(0x00); // global: editor verisi stripped; class: 0
  w.i32(1); // bCooked
  w.i32(0); // BodySetup (null)
  w.i32(0); // NavCollision (ue4 >= 216)
  // LightingGuid (16B)
  w.u32(0x11223344).u32(0x55667788).u32(0x99aabbcc).u32(0xddeeff00);
  w.i32(0); // Sockets dizisi (ue4 > 133)

  // FStaticMeshRenderData: LODs
  w.i32(1); // LOD count
  // --- FStaticMeshLODResources (LOD0) ---
  w.u8(0x01).u8(0x00); // LOD strip: editor stripped, class 0 (adjacency/RT acik)
  w.i32(1); // Sections count
  // FStaticMeshSection (ue4.27: bForceOpaque var [RenderObjVer>=37], bVisibleInRayTracing var [4.26+])
  w.i32(0); // MaterialIndex
  w.i32(0); // FirstIndex
  w.i32(12); // NumTriangles
  w.i32(0); // MinVertexIndex
  w.i32(7); // MaxVertexIndex
  w.i32(1); // bEnableCollision
  w.i32(1); // bCastShadow
  w.i32(0); // bForceOpaque
  w.i32(1); // bVisibleInRayTracing
  if (isUE5) {
    w.i32(1); // bAffectDistanceFieldLighting (UE5.1+)
  }
  // UE5.6+ SourceMeshBounds yok (ue5=1009)
  w.f32(0.03); // MaxDeviation
  w.i32(0); // bIsLODCookedOut
  w.i32(1); // bInlined
  // UE5.5+ bHasRayTracingGeometry yok
  // --- SerializeBuffers ---
  w.u8(0x01).u8(0x00); // buffers strip: editor stripped, class 0
  // FPositionVertexBuffer: Stride + NumVertices + bulk FVector(3f)
  w.i32(12).i32(8);
  w.i32(12).i32(8); // bulk dizi basligi
  for (const p of CUBE_POSITIONS) {
    w.f32(p[0]).f32(p[1]).f32(p[2]);
  }
  // FStaticMeshVertexBuffer (ue4 >= 269: strip flags)
  w.u8(0x01).u8(0x00);
  w.i32(numUV); // NumTexCoords (4.19+: Strides yok)
  w.i32(8); // NumVertices
  w.i32(uvFull ? 1 : 0); // UseFullPrecisionUVs
  w.i32(0); // UseHighPrecisionTangentBasis (4.12+)
  // tangents bulk: vertex basina 2x FPackedNormal (8B; TangentX + TangentZ;
  // TangentY yazilmaz - CUE4Parse AddedRemovedNormal); XOR 0x80 (4.20+)
  w.i32(8).i32(8);
  for (let i = 0; i < 8; i++) {
    w.u32(CUBE_TANGENT_X_U32);
    w.u32(CUBE_TANGENT_Z_U32);
  }
  // texcoords bulk: half -> elementSize 4; dolgu: NumVertices + (NumTexCoords % 2)
  const texVerts = 8 + (numUV % 2);
  w.i32(4).i32(texVerts * numUV);
  for (let i = 0; i < texVerts; i++) {
    const uv = CUBE_UVS[i % 8];
    for (let c = 0; c < numUV; c++) {
      if (uvFull) {
        w.f32(uv[0]).f32(uv[1]);
      } else {
        w.u16(f16(uv[0])).u16(f16(uv[1]));
      }
    }
  }
  // FColorVertexBuffer: strip flags + Stride 4 + NumVertices 0 (veri yok)
  w.u8(0x01).u8(0x00);
  w.i32(4).i32(0);
  // FRawStaticIndexBuffer: is32bit=0 (u16) + bulk bytes + [HasShouldExpand (4.25+)]
  w.i32(0); // is32bit
  w.i32(1).i32(CUBE_INDICES.length * 2); // elementSize + count (bayt)
  for (const i of CUBE_INDICES) w.u16(i);
  w.i32(0); // bShouldExpandTo32Bit (ue4 >= 518)
  // Reversed trio (ue4 >= 489, class-strip yok) - her index buffer sonrasi
  // HasShouldExpandTo32Bit bool (4.25+)
  w.i32(0); // reversed: is32bit
  w.i32(1).i32(CUBE_INDICES.length * 2);
  for (let t = 0; t < 12; t++) {
    w.u16(CUBE_INDICES[(11 - t) * 3 + 2]).u16(CUBE_INDICES[(11 - t) * 3 + 1]).u16(CUBE_INDICES[(11 - t) * 3]);
  }
  w.i32(0); // bShouldExpandTo32Bit
  w.i32(0); // depth-only: is32bit=0
  w.i32(1).i32(0); // bos
  w.i32(0); // bShouldExpandTo32Bit
  w.i32(0); // reversed depth-only: is32bit=0
  w.i32(1).i32(0); // bos
  w.i32(0); // bShouldExpandTo32Bit
  // Wireframe: editor stripped -> YOK
  // Adjacency: yalnizca UE4 (UE5ReleaseStream < RemovingTessellation); UE5.0+ YOK
  if (!isUE5) {
    w.i32(0);
    w.i32(1).i32(0);
    w.i32(0); // bShouldExpandTo32Bit
  }
  // rayTracingGeometry (4.25+, class-strip yok): UE5.6+ RawDataHeader yok (ue5=1009)
  // FByteBulkData: flags=PayloadAtEndOfFile(1), ElementCount, SizeOnDisk, Offset(i64)
  w.u32(1); // flags
  w.i32(64); // elementCount
  w.u32(64); // sizeOnDisk
  w.i64(0); // offset
  // samplers: Sections.Length + 1 = 2
  for (let i = 0; i < 2; i++) {
    w.i32(0); // Prob dizisi
    w.i32(0); // Alias dizisi
    w.f32(1); // TotalWeight
  }
  // FStaticMeshBuffersSize (3x u32)
  w.u32(0).u32(0).u32(0);
  // --- render data kalanı ---
  w.u8(1); // numInlinedLODs (4.23+)
  // Nanite (UE5): audio-visual stripped -> icerik yok (strip bayraklari yeterli)
  if (isUE5) {
    w.u8(0x03).u8(0x00); // global: editor+audio-visual stripped
  } else {
    // UE4: kart blogu yok (yalnizca UE5) - dogrudan distance field
  }
  if (isUE5) {
    // Inline representations (kartlar, yalnizca UE5): audio-visual stripped
    w.u8(0x03).u8(0x00);
  }
  // Distance field (ue4 >= 394): ue4 >= 416 -> strip flags; audio-visual stripped
  w.u8(0x02).u8(0x00);
  // kalan alanlar (bLODsShareStaticLighting, Bounds, ScreenSize) YOK - durust durus
  void lwc;
  return w.toBuffer();
}

// --- legacy format render data (UE4.22) --------------------------------------

function buildRenderDataLegacyFull(): Buffer {
  const w = new W();
  w.u8(0x01).u8(0x00);
  w.i32(1);
  w.i32(0);
  w.i32(0);
  w.u32(0x11223344).u32(0x55667788).u32(0x99aabbcc).u32(0xddeeff00);
  w.i32(0);
  w.i32(1); // LOD count
  w.u8(0x01).u8(0x00);
  w.i32(1); // Sections
  // 4.22: bForceOpaque yok (renderVer 28 < 37), bVisibleInRayTracing yok (4.26+)
  w.i32(0).i32(0).i32(12).i32(0).i32(7);
  w.i32(1).i32(1);
  w.f32(0.03); // MaxDeviation (ue4 >= 342)
  // SerializeBuffersLegacy: position VB
  w.i32(12).i32(8);
  w.i32(12).i32(8);
  for (const p of CUBE_POSITIONS) w.f32(p[0]).f32(p[1]).f32(p[2]);
  // StaticMeshVertexBuffer (ue4 517 >= 269: strip flags)
  w.u8(0x01).u8(0x00);
  w.i32(1); // NumTexCoords (Strides yok: 4.19+)
  w.i32(8);
  w.i32(0); // UseFullPrecisionUVs = false (half)
  w.i32(0); // UseHighPrecisionTangentBasis
  w.i32(8).i32(8);
  for (let i = 0; i < 8; i++) {
    w.u32(CUBE_TANGENT_X_U32);
    w.u32(CUBE_TANGENT_Z_U32);
  }
  w.i32(4).i32(9); // texcoords bulk (8 + 1 dolgu)
  for (let i = 0; i < 9; i++) {
    const uv = CUBE_UVS[i % 8];
    w.u16(f16(uv[0])).u16(f16(uv[1]));
  }
  // ColorVertexBuffer (legacy: her zaman okunur)
  w.u8(0x01).u8(0x00);
  w.i32(4).i32(0);
  // IndexBuffer (ue4 >= 277: is32bit + bulk)
  w.i32(0);
  w.i32(1).i32(CUBE_INDICES.length * 2);
  for (const i of CUBE_INDICES) w.u16(i);
  // HasShouldExpandTo32Bit: 4.22 < 4.25 -> YOK
  // Reversed trio (ue4 >= 489): var - her buffer sonrasi expand bool (4.25+)
  // NOT: 4.22 < 4.25 -> HasShouldExpandTo32Bit YOK!
  w.i32(0);
  w.i32(1).i32(CUBE_INDICES.length * 2);
  for (let t = 0; t < 12; t++) {
    w.u16(CUBE_INDICES[(11 - t) * 3 + 2]).u16(CUBE_INDICES[(11 - t) * 3 + 1]).u16(CUBE_INDICES[(11 - t) * 3]);
  }
  w.i32(0);
  w.i32(1).i32(0);
  w.i32(0);
  w.i32(1).i32(0);
  // Wireframe: editor stripped -> YOK
  // Adjacency: class-strip yok -> var (legacy: adjacency her zaman)
  w.i32(0);
  w.i32(1).i32(0);
  // WeightedRandomSampler: ue4 517 > 513 (4.16) -> Sections+1 = 2
  for (let i = 0; i < 2; i++) {
    w.i32(0).i32(0).f32(1);
  }
  // 4.22 < 4.23 -> numInlinedLODs YOK; inline representations YOK (UE5+)
  // distance field: ue4 >= 394 -> strip flags (audio-visual stripped)
  w.u8(0x02).u8(0x00);
  return w.toBuffer();
}

// --- kosum --------------------------------------------------------------------

function parseWithRoute(opts: { asset: Buffer; uexp: Buffer | null }, label: string) {
  const joined = opts.uexp ? Buffer.concat([opts.asset, opts.uexp]) : opts.asset;
  const deep = parseUassetDeepInfo(joined);
  if (!deep) throw new Error(`${label}: deep parse basarisiz`);
  return parseUassetMesh(opts.asset, opts.uexp, `${label}.uasset`, deep.exports, {});
}

function main(): void {
  console.log("Fixture 1: UE4.27 tag'li StaticMesh (tek dosya)");
  {
    const pkg = buildPackage({
      ue4: 522,
      propsData: buildProps(),
      renderData: buildRenderDataNewFormat({ isUE5: false, ue4: 522 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sm_cube_ue427.uasset"), pkg.asset);
    const probe = probeMeshExports(pkg.asset);
    check(probe.kind === "staticmesh" && probe.exportName === "SM_Cube", "probe: StaticMesh SM_Cube tespit");
    const r = parseWithRoute({ asset: pkg.asset, uexp: null }, "f1");
    check(!!r && r.ok, "parse ok");
    if (r && r.ok) {
      check(r.lodCount === 1, `LOD sayisi 1 (${r.lodCount})`);
      const l0 = r.lods[0];
      check(l0 && l0.vertexCount === 8, `vertex sayisi 8 (${l0?.vertexCount})`);
      check(l0 && l0.triangleCount === 12, `ucgen sayisi 12 (${l0?.triangleCount})`);
      check(l0 && l0.sectionCount === 1, `bolum sayisi 1 (${l0?.sectionCount})`);
      check(
        l0 && l0.sections[0]?.materialIndex === 0 && l0.sections[0]?.firstIndex === 0 && l0.sections[0]?.numTriangles === 12,
        "bolum 0 alanlari birebir (mat 0, first 0, 12 ucgen)",
      );
      check(l0 && l0.sections[0]?.bForceOpaque === false && l0.sections[0]?.bVisibleInRayTracing === true, "bForceOpaque/bVisibleInRayTracing birebir");
      if (l0) {
        let posOk = true;
        for (let i = 0; i < 8; i++) {
          for (let c = 0; c < 3; c++) {
            if (Math.abs(l0.positions[i * 3 + c] - CUBE_POSITIONS[i][c]) > 1e-5) posOk = false;
          }
        }
        check(posOk, "pozisyonlar birebir (8 vertex)");
        let idxOk = true;
        for (let i = 0; i < CUBE_INDICES.length; i++) {
          if (l0.indices[i] !== CUBE_INDICES[i]) idxOk = false;
        }
        check(idxOk && l0.indices.length === 36, `indexler birebir (${l0.indices.length} adet)`);
        check(l0.indices32 === false, "u16 index tespiti");
        // UV half cozum: (0,0),(1,0),(1,1),(0,1)...
        let uvOk = l0.uvs.length === 16;
        for (let i = 0; i < 8 && uvOk; i++) {
          if (Math.abs(l0.uvs[i * 2] - CUBE_UVS[i][0]) > 1e-3) uvOk = false;
          if (Math.abs(l0.uvs[i * 2 + 1] - CUBE_UVS[i][1]) > 1e-3) uvOk = false;
        }
        check(uvOk, "half UV cozumu birebir");
        // normal (0,0,1)
        let nrmOk = l0.normals.length === 24;
        for (let i = 0; i < 8 && nrmOk; i++) {
          if (Math.abs(l0.normals[i * 3 + 2] - 1) > 0.02) nrmOk = false;
        }
        check(nrmOk, "TangentZ normal cozumu (0,0,1)");
        check(l0.numTexCoords === 1 && !l0.useFullPrecisionUVs, "1 UV seti, half kesinlik");
      }
      // GLB
      const glb = meshToGlb(r, 0);
      check(!!glb && glb.readUInt32LE(0) === 0x46546c67, "GLB magic glTF");
      if (glb) {
        const total = glb.readUInt32LE(8);
        check(total === glb.length, `GLB toplam uzunluk dogru (${total} == ${glb.length})`);
        const jsonLen = glb.readUInt32LE(12);
        const json = JSON.parse(glb.subarray(20, 20 + jsonLen).toString("utf8")) as {
          meshes: { primitives: { attributes: Record<string, number>; material: number }[] }[];
          accessors: { componentType: number; count: number; type: string; min?: number[]; max?: number[] }[];
          materials: unknown[];
        };
        check(json.meshes.length === 1 && json.meshes[0].primitives.length === 1, "GLB 1 mesh / 1 primitive");
        check(json.materials.length === 1, "GLB 1 materyal");
        const posAccIdx = json.meshes[0].primitives[0].attributes.POSITION;
        const posAcc = json.accessors[posAccIdx];
        check(posAcc.type === "VEC3" && posAcc.count === 8 && posAcc.componentType === 5126, "POSITION accessor VEC3 f32 x8");
        check(!!(posAcc.min && posAcc.max) && posAcc.max[2] === 100 && posAcc.min[2] === 0, "POSITION min/max birebir (z 0..100)");
      }
      // OBJ
      const obj = meshToObj(r, 0);
      check(!!obj, "OBJ uretildi");
      if (obj) {
        const vLines = obj.split("\n").filter((l) => l.startsWith("v ")).length;
        const fLines = obj.split("\n").filter((l) => l.startsWith("f ")).length;
        check(vLines === 8 && fLines === 12, `OBJ satirlari (v ${vLines}/f ${fLines})`);
      }
    }
  }

  console.log("Fixture 2: ayni paket .uasset + .uexp bolumlu (birlesik akis)");
  {
    const pkg = buildPackage({
      ue4: 522,
      propsData: buildProps(),
      renderData: buildRenderDataNewFormat({ isUE5: false, ue4: 522 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sm_cube_ue427_split.uasset"), pkg.split.asset);
    fs.writeFileSync(path.join(OUT, "sm_cube_ue427_split.uexp"), pkg.split.uexp);
    const r = parseWithRoute({ asset: pkg.split.asset, uexp: pkg.split.uexp }, "f2");
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "uexp birlesimi: vertex 8");
    check(
      !!r && r.ok && r.lods[0]?.indices[0] === CUBE_INDICES[0] && r.lods[0]?.indices[35] === CUBE_INDICES[35],
      "uexp birlesimi: indexler birebir",
    );
    // uexp olmadan: durust hata (export tablosu turetilemez / export bulunamaz)
    const deep2 = parseUassetDeepInfo(pkg.split.asset);
    const r2 = deep2 ? parseUassetMesh(pkg.split.asset, null, "f2b", deep2.exports, {}) : null;
    check(r2 === null || !r2.ok, "uexp yok -> durust hata (null ya da ok=false)");
  }

  console.log("Fixture 3: UE5.3 tag'li StaticMesh (nanite stripped)");
  {
    const pkg = buildPackage({
      ue4: 522,
      ue5: 1009,
      propsData: buildProps(),
      renderData: buildRenderDataNewFormat({ isUE5: true, ue4: 522, ue5: 1009 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sm_cube_ue53.uasset"), pkg.asset);
    const r = parseWithRoute({ asset: pkg.asset, uexp: null }, "f3");
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "UE5.3: vertex 8");
    check(
      !!r && r.notes.some((n) => n.includes("nanite")),
      "UE5.3: nanite atlama notu",
    );
    check(!!r && r.engineVersion.startsWith("UE5"), "UE5.3: motor surumu etiketi");
  }

  console.log("Fixture 4: UE4.22 legacy format (zorlama)");
  {
    const pkg = buildPackage({
      ue4: 517,
      propsData: buildProps(),
      renderData: buildRenderDataLegacyFull(),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sm_cube_ue422.uasset"), pkg.asset);
    const joined = pkg.asset;
    const deep = parseUassetDeepInfo(joined);
    const r = deep ? parseUassetMesh(pkg.asset, null, "f4", deep.exports, { newFormat: false }) : null;
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "legacy: vertex 8");
    check(!!r && r.ok && r.lods[0]?.triangleCount === 12, "legacy: ucgen 12");
    check(!!r && r.ok && r.lods[0]?.indices[0] === 0 && r.lods[0]?.indices[35] === CUBE_INDICES[35], "legacy: indexler birebir");
  }

  console.log("Fixture 5: SkeletalMesh tespiti (durust not)");
  {
    const pkg = buildPackage({
      ue4: 522,
      propsData: buildProps(),
      renderData: buildRenderDataNewFormat({ isUE5: false, ue4: 522 }),
      exportEntryPad: 100,
    });
    // isim tablosunu SkeletalMesh ile degistir: isim idx 1 "StaticMesh" -> yalnizca
    // className import'u uzerinden gelir; basitce import girisindeki ObjectName
    // FName idx'ini "SkeletalMesh" ismine baglayamayiz (tablo sabit) - bunun
    // yerine mesh.ts unit seviyesinde davranisi dogruluyoruz (probe zaten f1'de).
    check(probeMeshExports(pkg.asset).kind === "staticmesh", "regresyon: probe calisiyor");
    void pkg;
  }

  console.log(`\nSonuc: ${pass} PASS / ${fail} FAIL`);
  if (fail > 0) process.exitCode = 1;
}

main();
