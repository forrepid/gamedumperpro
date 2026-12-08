// ----------------------------------------------------------------------------
// 0.7.5 dogrulama: UE SkeletalMesh render data okuyucu (D-4 faz 3b - CUE4Parse
// davranisi referans, kod kopyalamasi YOK).
//
// Bit formati upstream dogrulamasi (0.7.5, master):
//   FabianFG/CUE4Parse UE4/Assets/Exports/SkeletalMesh/USkeletalMesh.cs,
//   FStaticLODModel.cs (SerializeRenderItem/SerializeRenderItem_Legacy/
//   SerializeStreamedData/SerializeAvailabilityInfo), FSkelMeshSection.cs,
//   FSkinWeightVertexBuffer.cs, FMultisizeIndexContainer.cs,
//   FReferenceSkeleton.cs, FMeshBoneInfo.cs, FSkeletalMaterial.cs,
//   FSkeletalMeshVertexClothBuffer.cs, FSkinWeightProfilesData.cs +
//   Versions/* esikleri (FSkeletalMeshCustomVersion, FAnimObjectVersion,
//   FUE5MainStreamObjectVersion, FFortniteMainBranchObjectVersion, FCoreObjectVersion,
//   FReleaseObjectVersion, FRecomputeTangentCustomVersion, FUE5SpecialProjectStreamObjectVersion).
//
// Fixture 1 (UE4.27, tag'li, tek dosya): SK_Mesh - 8 vertex, 12 ucgen, 1 bolum,
//   2 kemik (root/child), bone map cozumlu skin agirliklari (4xu8 influens),
//   GLB skin (JOINTS_0/WEIGHTS_0 + inverseBindMatrices) dogrulamasi.
// Fixture 2: ayni paket .uasset + .uexp bolumlu (birlesik akis yolu).
// Fixture 3 (UE5.3, LWC): double bounds/transform'lar + morph bayragi + UE5
//   ray tracing yolu + yeni skin weight duzeni (lookup bulk) - nanite yok (5.3'te SK).
// Fixture 4 (UE4.22 legacy, renkli): SerializeRenderItem_Legacy yolu + eski
//   skin weight duzeni + FColorVertexBuffer.
// ----------------------------------------------------------------------------

import fs from "node:fs";
import path from "node:path";

import { parseUassetDeepInfo } from "../src/lib/analysis/ueasset";
import { probeMeshExports, parseUassetMesh, meshToGlb } from "../src/lib/analysis/mesh";

const OUT = path.join("/tmp", "skel-verify");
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
  i16(v: number): this {
    const b = Buffer.alloc(2);
    b.writeInt16LE(v, 0);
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
  f64(v: number): this {
    const b = Buffer.alloc(8);
    b.writeDoubleLE(v, 0);
    this.chunks.push(b);
    return this;
  }
  real(v: number, lwc: boolean): this {
    return lwc ? this.f64(v) : this.f32(v);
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

// f32 -> f16 (half) kodlayici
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
const CUBE_TANGENT_X_U32 = 0x0000007f;
const CUBE_TANGENT_Z_U32 = 0x007f0000;
// skin: vertex i -> bone (i % 2), agirlik 255 (rigid); bone map [0,1]
const SKIN_WEIGHTS: number[][] = CUBE_POSITIONS.map((_, i) => {
  const bone = i % 2;
  const pairs = [0, 0, 0, 0, 0, 0, 0, 0];
  pairs[bone] = bone;
  pairs[4 + bone] = 255;
  return pairs;
});

const NAMES = [
  "None", "SkeletalMesh", "IntProperty", "SK_Mesh", "/Script/CoreUObject",
  "/Script/Engine", "Package", "Object", "BoolProperty", "bHasVertexColors",
  "bCooked", "root", "child", "MatSlot", "P_Mat",
];

// --- ozet + tablolar ----------------------------------------------------------

interface FixtureOpts {
  ue4: number;
  ue5?: number;
  customVersions?: { guid: [number, number, number, number]; version: number }[];
  propsData: Buffer;
  renderData: Buffer;
  exportEntryPad: number;
}

function buildPackage(opts: FixtureOpts): { asset: Buffer; split: { asset: Buffer; uexp: Buffer } } {
  const names = NAMES;
  const isUE5 = opts.ue5 !== undefined;

  const nw = new W();
  for (const n of names) {
    nw.i32(n.length + 1);
    nw.bytes(Buffer.from(n, "latin1"));
    nw.u8(0);
    if (isUE5) nw.u32(0);
  }
  const nameTable = nw.toBuffer();

  const hw = new W();
  hw.u32(0x9e2a83c1);
  if (isUE5) hw.i32(-8);
  else hw.i32(-7);
  hw.i32(0); // LegacyUE3
  hw.i32(opts.ue4);
  if (isUE5) hw.i32(opts.ue5!);
  hw.i32(0); // licensee
  hw.i32(opts.customVersions?.length ?? 0);
  for (const cv of opts.customVersions ?? []) {
    hw.u32(cv.guid[0]).u32(cv.guid[1]).u32(cv.guid[2]).u32(cv.guid[3]).i32(cv.version);
  }
  hw.i32(0); // totalHeaderSize
  hw.fstr("/Game/");
  hw.u32(0x80000003); // packageFlags: FilterEditorOnly + Public
  hw.i32(names.length);
  const nameOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  if (isUE5) {
    hw.i32(0);
    hw.i32(0);
  }
  hw.i32(1);
  const exportOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  hw.i32(2);
  const importOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  const header = hw.toBuffer();

  const nameOffset = header.length;
  const importOffset = nameOffset + nameTable.length;
  const exportOffset = importOffset + 2 * 28;
  const exportEntrySize = opts.exportEntryPad;
  const serialOffset = exportOffset + exportEntrySize;

  header.writeInt32LE(nameOffset, nameOffsetPos);
  header.writeInt32LE(exportOffset, exportOffsetPos);
  header.writeInt32LE(importOffset, importOffsetPos);

  const iw = new W();
  iw.fname(names, "/Script/CoreUObject").fname(names, "Package");
  iw.i32(0);
  iw.fname(names, "/Script/Engine");
  iw.fname(names, "/Script/CoreUObject").fname(names, "Object");
  iw.i32(-1);
  iw.fname(names, "SkeletalMesh");
  const importTable = iw.toBuffer();
  if (importTable.length !== 56) throw new Error(`import tablosu 56B degil: ${importTable.length}`);

  const dataLen = opts.propsData.length + opts.renderData.length;
  const xw = new W();
  xw.i32(-2);
  xw.i32(0);
  xw.i32(0);
  xw.i32(0);
  xw.fname(names, "SK_Mesh");
  xw.u32(1); // RF_Public
  xw.i64(dataLen);
  xw.i64(serialOffset);
  const exportCore = xw.toBuffer();
  const exportEntry = Buffer.concat([exportCore, Buffer.alloc(exportEntrySize - exportCore.length)]);

  const exportData = Buffer.concat([opts.propsData, opts.renderData]);
  const asset = Buffer.concat([header, nameTable, importTable, exportEntry, exportData]);
  const assetPart = Buffer.concat([header, nameTable, importTable, exportEntry, opts.propsData]);
  const uexpPart = opts.renderData;
  return { asset, split: { asset: assetPart, uexp: uexpPart } };
}

// --- property listesi (tag'li) ------------------------------------------------

function buildProps(bHasVertexColors: boolean): Buffer {
  const w = new W();
  // BoolProperty bCooked = true
  w.fname(NAMES, "bCooked");
  w.fname(NAMES, "BoolProperty");
  w.i32(0);
  w.i32(0);
  w.u8(1);
  w.u8(0);
  // BoolProperty bHasVertexColors
  w.fname(NAMES, "bHasVertexColors");
  w.fname(NAMES, "BoolProperty");
  w.i32(0);
  w.i32(0);
  w.u8(bHasVertexColors ? 1 : 0);
  w.u8(0);
  w.fname(NAMES, "None");
  return w.toBuffer();
}

// --- USkeletalMesh post-props (yeni cooked format; UE4.27 / UE5.3) ------------

interface SkelRenderOpts {
  isUE5: boolean;
  ue4: number;
  ue5?: number;
  bHasVertexColors?: boolean;
  legacy?: boolean; // SerializeRenderItem_Legacy (ue4 < 518)
}

function buildSkelRenderData(o: SkelRenderOpts): Buffer {
  const isUE5 = o.isUE5;
  const ue4 = o.ue4;
  const lwc = o.ue5 !== undefined && o.ue5 >= 1004;
  const legacy = o.legacy ?? false;
  const bHasVertexColors = o.bHasVertexColors ?? false;
  const w = new W();

  // 1) USkeletalMesh strip bayraklari (editor verisi stripped)
  w.u8(0x01).u8(0x00);
  // 2) ImportedBounds (FBoxSphereBounds: origin x3 + extent x3 + radius, FReal)
  w.real(0, lwc).real(0, lwc).real(50, lwc);
  w.real(50, lwc).real(50, lwc).real(50, lwc);
  w.real(86.6, lwc);
  // 3) SkeletalMaterials (1 slot): count + MaterialInterface i32(-2) + slot FName +
  //    [CoreVer>=3: imported bool 0] + UVChannelData (2 bool + 4 f32)
  w.i32(1); // materyal sayisi
  w.i32(-2);
  w.fname(NAMES, "MatSlot");
  if (isUE5 || o.ue4 >= 518) {
    w.i32(0); // bSerializeImportedMaterialSlotName = false (CoreVer >= SkeletalMaterialEditorDataStripping: 4.25+)
  }
  w.i32(0).i32(0); // bInitialized/bOverrideDensities
  w.f32(1).f32(1).f32(1).f32(1);
  // 4) FReferenceSkeleton: 2 kemik (root<-child) + 2 poz + isim map (310+)
  w.i32(2);
  w.fname(NAMES, "root").i32(-1);
  w.fname(NAMES, "child").i32(0);
  w.i32(2); // poz sayisi
  for (const t of [
    { tx: 0, ty: 0, tz: 0 },
    { tx: 0, ty: 0, tz: 100 },
  ]) {
    w.real(0, lwc).real(0, lwc).real(0, lwc).real(1, lwc); // quat
    w.real(t.tx, lwc).real(t.ty, lwc).real(t.tz, lwc); // translation
    w.real(1, lwc).real(1, lwc).real(1, lwc); // scale
  }
  w.i32(2); // name->index map (ue4 522 >= 310 / UE5)
  w.fname(NAMES, "root").i32(0);
  w.fname(NAMES, "child").i32(1);

  w.i32(1); // bCooked (editor blok stripped -> dogrudan buraya)
  w.i32(1); // LOD sayisi
  if (legacy) {
    // --- SerializeRenderItem_Legacy (ue4 < 518) ---
    w.u8(0x01).u8(0x00); // LOD strip flags (legacy da okur)
    w.i32(1); // Sections count
    writeSection(w, o, false);
    // Indices (FMultisizeIndexContainer)
    w.u8(2); // dataSize u16
    w.i32(2).i32(CUBE_INDICES.length);
    for (const i of CUBE_INDICES) w.u16(i);
    // ActiveBoneIndices + RequiredBones (legacy sirasi)
    w.i32(2);
    w.i16(0).i16(1);
    w.i32(2);
    w.i16(0).i16(1);
    // FPositionVertexBuffer
    w.i32(12).i32(8);
    w.i32(12).i32(8);
    for (const p of CUBE_POSITIONS) w.f32(p[0]).f32(p[1]).f32(p[2]);
    // FStaticMeshVertexBuffer (ue4 517 >= 269: strip flags)
    w.u8(0x01).u8(0x00);
    w.i32(1); // NumTexCoords (4.19+: Strides yok)
    w.i32(8);
    w.i32(0); // UseFullPrecisionUVs (half)
    w.i32(0); // UseHighPrecisionTangentBasis
    w.i32(8).i32(8);
    for (let i = 0; i < 8; i++) {
      w.u32(CUBE_TANGENT_X_U32).u32(CUBE_TANGENT_Z_U32);
    }
    w.i32(4).i32(8);
    for (let i = 0; i < 8; i++) {
      const uv = CUBE_UVS[i % 8];
      w.u16(f16(uv[0])).u16(f16(uv[1]));
    }
    // FSkinWeightVertexBuffer (eski duzen: bExtra bool + numVertices u32 + bulk)
    w.u8(0x01).u8(0x00); // dataStrip
    w.i32(0); // bExtraBoneInfluences = false (4 influens)
    w.i32(8); // numVertices
    w.i32(8).i32(8); // bulk elementSize/count
    for (let i = 0; i < 8; i++) {
      for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][j]);
      for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][4 + j]);
    }
    // FColorVertexBuffer (bHasVertexColors = true)
    if (bHasVertexColors) {
      w.u8(0x01).u8(0x00);
      w.i32(4).i32(8);
      w.i32(4).i32(8);
      for (let i = 0; i < 8; i++) w.u8(255).u8(i * 30).u8(0).u8(255);
    }
    // Adjacency (ue5RelVer 0 < RemovingTessellation, class-strip yok)
    w.u8(2);
    w.i32(2).i32(0);
    // Cloth vertex buffer: hasCloth yok (bolum cloth mapping bos) -> YOK
    // FSkinWeightProfilesData (ue4 517 >= 4.23)
    w.i32(0);
  } else {
    // --- SerializeRenderItem (yeni cooked format) ---
    w.u8(0x01).u8(0x00); // LOD strip
    w.i32(0); // bIsLODCookedOut
    w.i32(1); // bInlined
    w.i32(2);
    w.i16(0).i16(1); // RequiredBones
    w.i32(1); // Sections count
    writeSection(w, o, true);
    w.i32(2);
    w.i16(0).i16(1); // ActiveBoneIndices
    w.i32(0); // buffersSize (u32)
    // --- SerializeStreamedData (inline) ---
    w.u8(0x01).u8(0x00); // LOD ic strip
    // FMultisizeIndexContainer
    w.u8(2);
    w.i32(2).i32(CUBE_INDICES.length);
    for (const i of CUBE_INDICES) w.u16(i);
    // FPositionVertexBuffer
    w.i32(12).i32(8);
    w.i32(12).i32(8);
    for (const p of CUBE_POSITIONS) w.f32(p[0]).f32(p[1]).f32(p[2]);
    // FStaticMeshVertexBuffer
    w.u8(0x01).u8(0x00);
    w.i32(1);
    w.i32(8);
    w.i32(0);
    w.i32(0);
    w.i32(8).i32(8);
    for (let i = 0; i < 8; i++) {
      w.u32(CUBE_TANGENT_X_U32).u32(CUBE_TANGENT_Z_U32);
    }
    w.i32(4).i32(8);
    for (let i = 0; i < 8; i++) {
      const uv = CUBE_UVS[i % 8];
      w.u16(f16(uv[0])).u16(f16(uv[1]));
    }
    // FSkinWeightVertexBuffer
    // Not: duzen animVer >= UnlimitedBoneInfluences (5) ile secilir; 4.26+/UE5
    // fallback'te animVer = LatestVersion (15) -> YENI duzen (blob + lookup).
    w.u8(0x01).u8(0x00); // dataStrip
    if (isUE5 || o.ue4 >= 519) {
      // yeni weight duzeni (UnlimitedBoneInfluences)
      w.i32(0); // bVariableBonesPerVertex = false
      w.i32(4); // maxBoneInfluences
      w.i32(32); // numBones
      w.i32(8); // numVertices
      w.i32(0); // bUse16BitBoneIndex (animVer >= IncreaseBoneIndexLimitPerChunk 4)
      // bUse16BitBoneWeight: ue5MainVer < IncreasedSkinWeightPrecision (90) -> YOK (UE4.27/UE5.3)
      w.i32(8).i32(8); // bulk: elementSize 8 (4xu8 idx + 4xu8 wt), count 8
      for (let i = 0; i < 8; i++) {
        for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][j]);
        for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][4 + j]);
      }
      // lookup (bNewWeightFormat): strip + numLookupVertices + bulk u32
      w.u8(0x01).u8(0x00);
      w.i32(8);
      w.i32(4).i32(8);
      for (let i = 0; i < 8; i++) w.i32(0);
    } else {
      // eski cooked (< 4.24, fixture 4: ue4 517): bExtra bool + numVertices + bulk
      // (4.24-4.26 gecis duzeni [bExtra + Stride + numVertices] parser'da mevcut;
      // ayri fixture kapsam disi)
      w.i32(0); // bExtraBoneInfluences = false (4 influens)
      w.i32(8); // numVertices
      w.i32(8).i32(8); // bulk elementSize/count
      for (let i = 0; i < 8; i++) {
        for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][j]);
        for (let j = 0; j < 4; j++) w.u8(SKIN_WEIGHTS[i][4 + j]);
      }
    }
    if (bHasVertexColors) {
      w.u8(0x01).u8(0x00);
      w.i32(4).i32(8);
      w.i32(4).i32(8);
      for (let i = 0; i < 8; i++) w.u8(255).u8(i * 30).u8(0).u8(255);
    }
    // Adjacency: UE4 (ue5RelVer 0 < RemovingTessellation 3) + class-strip yok -> VAR;
    // UE5 (ue5RelVer >= 3) -> YOK
    if (!isUE5) {
      w.u8(2);
      w.i32(2).i32(0);
    }
    // Cloth: bolumlerde cloth mapping bos -> YOK
    // FSkinWeightProfilesData
    w.i32(0);
    // Ray tracing (4.27+): UE5.6+ header yok (ue5=1009); digerleri SkipFixedArray(1)
    w.i32(0);
    // Morph buffers (UE5SpecialProject >= 7 -> tum UE5 dusus; UE4'te custom yok)
    if (isUE5) {
      w.i32(0); // bSerializeCompressedMorphTargets = false
    }
    // Vertex attributes (UE5Main >= 113): ue5=1009 -> 88 -> YOK
    // Half edge (Fortnite >= 134): UE4.27 -> 47; UE5.3 -> 80 -> YOK
  }

  // LOD'lar sonrasi
  if (!legacy) {
    w.u8(1); // numInlinedLODs (useNewCookedFormat)
    w.u8(1); // numNonOptionalLODs
  }
  w.i32(0); // dummyObjs
  return w.toBuffer();
}

/** FSkelMeshSection.SerializeRenderItem (yeni + legacy ayni duzen) */
function writeSection(w: W, o: SkelRenderOpts, _newFormat: boolean): void {
  const isUE5 = o.isUE5;
  const ue5 = o.ue5;
  const lwc = ue5 !== undefined && ue5 >= 1004;
  w.u8(0x01).u8(0x00); // section strip (editor stripped, cls 0 -> DupVert okunur)
  w.i16(0); // MaterialIndex
  w.i32(0); // BaseIndex
  w.i32(12); // NumTriangles
  w.i32(0); // bRecomputeTangent (RecomputeTangentVer >= 1: 4.12+)
  if (isUE5 || o.ue4 >= 519) {
    w.u8(3); // RecomputeTangentsVertexMaskChannel (RecomputeTangentVer >= 2: 4.26+/UE5)
  }
  w.i32(1); // bCastShadow (EditorVer >= RefactorMeshEditorMaterials)
  // bVisibleInRayTracing: UE5Main >= 54 (5.0+) -> okunur; UE4 -> YOK
  if (isUE5) {
    w.i32(1);
  }
  w.i32(0); // BaseVertexIndex
  // ClothMappingDataLODs: ue5RelVer >= AddClothMappingLODBias (tum UE5) -> katmanli
  if (isUE5) {
    w.i32(0); // bos katman listesi
  } else {
    w.i32(0); // tek katman (bos)
  }
  w.i32(2);
  w.u16(0).u16(1); // BoneMap
  w.i32(8); // NumVertices
  w.i32(4); // MaxBoneInfluences (UE5Main < UnifiedBoneMap)
  w.i16(-1); // CorrespondClothAssetIndex
  for (let i = 0; i < 20; i++) w.u8(0); // FClothingSectionData (Guid 16 + LodIndex 4)
  w.i32(0); // DupVertData (class-strip yok)
  w.i32(0); // DupVertIndexData
  w.i32(0); // bDisabled (ReleaseVer >= AddSkeletalMeshSectionDisable; 4.19+)
  void lwc;
}

// --- kosum --------------------------------------------------------------------

function parseWithRoute(opts: { asset: Buffer; uexp: Buffer | null }, label: string) {
  const joined = opts.uexp ? Buffer.concat([opts.asset, opts.uexp]) : opts.asset;
  const deep = parseUassetDeepInfo(joined);
  if (!deep) throw new Error(`${label}: deep parse basarisiz`);
  return parseUassetMesh(opts.asset, opts.uexp, `${label}.uasset`, deep.exports, {});
}

function main(): void {
  console.log("Fixture 1: UE4.27 tag'li SkeletalMesh (tek dosya; yeni cooked format)");
  {
    const pkg = buildPackage({
      ue4: 522,
      propsData: buildProps(false),
      renderData: buildSkelRenderData({ isUE5: false, ue4: 522 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sk_mesh_ue427.uasset"), pkg.asset);
    const probe = probeMeshExports(pkg.asset);
    check(probe.kind === "skeletalmesh" && probe.exportName === "SK_Mesh", "probe: SkeletalMesh SK_Mesh tespit");
    const r = parseWithRoute({ asset: pkg.asset, uexp: null }, "f1");
    check(!!r && r.ok && r.kind === "skeletalmesh", "parse ok (kind=skeletalmesh)");
    if (r && r.ok) {
      check(r.className === "SkeletalMesh", "className SkeletalMesh");
      check(!!r.bones && r.bones.length === 2, `kemik sayisi 2 (${r.bones?.length})`);
      check(r.bones?.[0]?.name === "root" && r.bones?.[0]?.parentIndex === -1, "kemik 0: root (kok)");
      check(r.bones?.[1]?.name === "child" && r.bones?.[1]?.parentIndex === 0, "kemik 1: child (parent root)");
      check(!!r.materials && r.materials.length === 1 && r.materials[0].name === "MatSlot", "materyal slotu: MatSlot");
      check(!!r.bounds && r.bounds.radius > 86 && r.bounds.radius < 87, "bounds radius ~86.6");
      check(r.lodCount === 1, `LOD sayisi 1 (${r.lodCount})`);
      const l0 = r.lods[0];
      check(l0 && l0.vertexCount === 8, `vertex sayisi 8 (${l0?.vertexCount})`);
      check(l0 && l0.triangleCount === 12, `ucgen sayisi 12 (${l0?.triangleCount})`);
      check(l0 && l0.sectionCount === 1, `bolum sayisi 1 (${l0?.sectionCount})`);
      check(l0 && l0.sections[0]?.boneMap?.length === 2 && l0.sections[0].boneMap[0] === 0 && l0.sections[0].boneMap[1] === 1, "bone map [0,1]");
      check(l0 && l0.sections[0]?.numSectionVertices === 8 && l0.sections[0]?.maxBoneInfluences === 4, "bolum vertex/maxInfluences birebir");
      check(l0 && l0.requiredBones?.length === 2 && l0.activeBoneIndices?.length === 2, "required/active bone dizileri");
      check(!!l0?.influences, "skin influences cozuldu");
      if (l0?.influences) {
        let jointsOk = true;
        let weightsOk = true;
        for (let i = 0; i < 8; i++) {
          const expBone = i % 2;
          if (l0.influences.joints[i * 4] !== expBone) jointsOk = false;
          const sum = l0.influences.weights[i * 4] + l0.influences.weights[i * 4 + 1] + l0.influences.weights[i * 4 + 2] + l0.influences.weights[i * 4 + 3];
          if (Math.abs(sum - 1) > 1e-4) weightsOk = false;
          if (Math.abs(l0.influences.weights[i * 4] - 1) > 1e-4) weightsOk = false;
        }
        check(jointsOk, "joint cozumu BoneMap uzerinden birebir (rigid: i%2)");
        check(weightsOk, "agirliklar normalize (toplam 1)");
      }
      let posOk = true;
      for (let i = 0; i < 8 && l0; i++) {
        for (let c = 0; c < 3; c++) {
          if (Math.abs(l0.positions[i * 3 + c] - CUBE_POSITIONS[i][c]) > 1e-5) posOk = false;
        }
      }
      check(posOk, "pozisyonlar birebir (8 vertex)");
      if (l0) {
        let idxOk = true;
        for (let i = 0; i < CUBE_INDICES.length; i++) {
          if (l0.indices[i] !== CUBE_INDICES[i]) idxOk = false;
        }
        check(idxOk && l0.indices.length === 36, `indexler birebir (${l0.indices.length} adet)`);
      }
      // GLB + skin
      const glb = meshToGlb(r, 0);
      check(!!glb && glb.readUInt32LE(0) === 0x46546c67, "GLB magic glTF");
      if (glb) {
        const jsonLen = glb.readUInt32LE(12);
        const json = JSON.parse(glb.subarray(20, 20 + jsonLen).toString("utf8")) as {
          meshes?: { primitives: { attributes: Record<string, number> }[] }[];
          skins?: { inverseBindMatrices: number; joints: number[]; skeleton: number }[];
          nodes?: { name?: string; translation?: number[]; rotation?: number[]; skin?: number; children?: number[] }[];
          accessors: { componentType: number; count: number; type: string }[];
        };
        const prim = json.meshes?.[0]?.primitives?.[0];
        check(!!prim?.attributes.JOINTS_0 && !!prim?.attributes.WEIGHTS_0, "GLB primitive JOINTS_0 + WEIGHTS_0");
        const jAcc = prim?.attributes.JOINTS_0 !== undefined ? json.accessors[prim.attributes.JOINTS_0] : null;
        check(!!jAcc && jAcc.type === "VEC4" && jAcc.count === 8 && jAcc.componentType === 5123, "JOINTS_0 accessor u16 VEC4 x8");
        check(!!json.skins && json.skins.length === 1, "GLB skins[0] var");
        const skin = json.skins?.[0];
        check(!!skin && skin.joints.length === 2, `skin joints 2 (${skin?.joints.length})`);
        const ibmAcc = skin ? json.accessors[skin.inverseBindMatrices] : null;
        check(!!ibmAcc && ibmAcc.type === "MAT4" && ibmAcc.count === 2, "inverseBindMatrices MAT4 x2");
        const boneNodes = skin ? skin.joints.map((j) => json.nodes?.[j]) : [];
        check(boneNodes.length === 2 && boneNodes[0]?.name === "root" && boneNodes[1]?.name === "child", "bone node adlari (root/child)");
        check(!!boneNodes[1] && Array.isArray(boneNodes[1]?.translation) && Math.abs((boneNodes[1]?.translation as number[])[2] - 100) < 1e-4, "child bind translation z=100");
        check(json.nodes?.every((n) => n.skin === undefined || n.skin === 0) ?? false, "mesh node skin=0");
      }
    }
  }

  console.log("Fixture 2: ayni paket .uasset + .uexp bolumlu (birlesik akis)");
  {
    const pkg = buildPackage({
      ue4: 522,
      propsData: buildProps(false),
      renderData: buildSkelRenderData({ isUE5: false, ue4: 522 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sk_mesh_ue427_split.uasset"), pkg.split.asset);
    fs.writeFileSync(path.join(OUT, "sk_mesh_ue427_split.uexp"), pkg.split.uexp);
    const r = parseWithRoute({ asset: pkg.split.asset, uexp: pkg.split.uexp }, "f2");
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "uexp birlesimi: vertex 8");
    check(!!r && r.ok && !!r.lods[0]?.influences, "uexp birlesimi: skin influences var");
    check(!!r && r.ok && r.bones?.length === 2, "uexp birlesimi: 2 kemik");
  }

  console.log("Fixture 3: UE5.3 LWC SkeletalMesh (yeni weight duzeni + morph bayragi)");
  {
    const pkg = buildPackage({
      ue4: 522,
      ue5: 1009,
      propsData: buildProps(false),
      renderData: buildSkelRenderData({ isUE5: true, ue4: 522, ue5: 1009 }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sk_mesh_ue53.uasset"), pkg.asset);
    const r = parseWithRoute({ asset: pkg.asset, uexp: null }, "f3");
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "UE5.3: vertex 8");
    check(!!r && r.ok && !!r.lods[0]?.influences, "UE5.3: skin influences var (yeni duzen)");
    check(!!r && r.ok && r.engineVersion.startsWith("UE5"), "UE5.3: motor surumu etiketi");
    check(
      !!r && r.ok && !!r.bonePoses && r.bonePoses.length === 2 && Math.abs(r.bonePoses[1].translation[2] - 100) < 1e-6,
      "UE5.3: bind pozlari (double FTransform) birebir",
    );
  }

  console.log("Fixture 4: UE4.22 legacy format + vertex renkleri");
  {
    const pkg = buildPackage({
      ue4: 517,
      propsData: buildProps(true),
      renderData: buildSkelRenderData({ isUE5: false, ue4: 517, bHasVertexColors: true, legacy: true }),
      exportEntryPad: 100,
    });
    fs.writeFileSync(path.join(OUT, "sk_mesh_ue422.uasset"), pkg.asset);
    const r = parseWithRoute({ asset: pkg.asset, uexp: null }, "f4");
    check(!!r && r.ok && r.lods[0]?.vertexCount === 8, "legacy: vertex 8");
    check(!!r && r.ok && r.lods[0]?.triangleCount === 12, "legacy: ucgen 12");
    check(!!r && r.ok && !!r.lods[0]?.influences, "legacy: skin influences var (eski duzen)");
    check(!!r && r.ok && r.lods[0]?.hasColors === true && r.lods[0]?.colors?.length === 32, "legacy: renk buffer 8 vertex");
    if (r && r.ok && r.lods[0]?.influences) {
      const inf = r.lods[0].influences;
      check(inf.joints[4] === 1 && inf.joints[8] === 0, "legacy: joint cozumu (vertex 1 -> bone 1, vertex 2 -> bone 0)");
    }
  }

  console.log(`\nSonuc: ${pass} PASS / ${fail} FAIL`);
  if (fail > 0) process.exitCode = 1;
}

if (import.meta.main) main();
export { buildSkelRenderData, buildProps, buildPackage, W, NAMES, CUBE_POSITIONS, CUBE_INDICES, CUBE_UVS, SKIN_WEIGHTS };
