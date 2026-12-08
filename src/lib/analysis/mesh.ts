// ----------------------------------------------------------------------------
// DumperPro Online - UE StaticMesh render data okuyucu + GLB/OBJ disa aktarim
// (D-4 faz 3: WebGL mesh onizleme - FModel/Snooper web karsiligi)
//
// Kaynak dogrulamasi (kod kopyalamasi YOK; format davranisi referans):
//   - FabianFG/CUE4Parse (FModel'in parse katmani):
//       UE4/Assets/Exports/StaticMesh/UStaticMesh.cs          -> export sirasi
//       .../FStaticMeshRenderData.cs                          -> LOD + nanite + distance field sirasi
//       .../FStaticMeshLODResources.cs                        -> sections/buffers + yeni/eski format
//       .../FStaticMeshSection.cs, FRawStaticIndexBuffer.cs
//       UE4/Objects/Meshes/FPositionVertexBuffer.cs, FColorVertexBuffer.cs
//       UE4/Objects/RenderCore/FPackedNormal.cs, FPackedRGBA16N.cs
//       UE4/Objects/Engine/SkeletalMeshSampling.cs            -> FWeightedRandomSampler
//       UE4/Readers/FArchive.cs                               -> ReadBulkArray (elementSize header) + ReadBoolean (i32)
//   - Epic FileVersionUE4 esikleri: Gildor UEViewer Unreal/UE4Version.h +
//     CUE4Parse ObjectVersion.cs + UAssetAPI UE4VersionToObjectVersion.cs
//     capraz-dogrulandi (ayni tablo; 0.7.4'te ueasset.ts esikleri de duzeltildi)
//   - Custom version GUID'leri (FRenderingObjectVersion vb.) paket ozetinden
//     okunur (Ar.CustomVer birebir); unversioned paketlerde surum->release
//     dusus tablosu kullanilir (UAssetAPI UE4VersionToObjectVersion)
//
// KAPSAM: yalnizca generic Epic yolu (GAME_UE4_x/GAME_UE5_x). Oyun-ozel dallar
// (PUBG/Borderlands3/TheFinals vb. CUE4Parse override'lari) desteklenmez;
// sapmada durust not + kisim parse. SkeletalMesh tam serilestirme ayri tur
// (faz 3b); burada yalnizca tespit edilir.
//
// ONEMLI SINIRLAR:
//   1) OKUMA-ONLY. Mesh render data, export'un property yuruyusu bittikten
//      sonraki konumdan (dataPos) baslar; kesin bosluk yok (uasset+uexp birlesik
//      akis - UAssetAPI yaklasimi).
//   2) Nanite: UE5 paketlerinde nanite blogu strip bayraklariyla atlanir
//      (audio-visual stripped -> icerik yok); stripped degilse durust durus.
//   3) Distance field / Lumen kartlari / bounds / screen size: goruntuleme
//      icin GEREKLI DEGIL - LOD verisi alindiktan sonra durust durus (not).
//   4) Asla throw etmez: her kesme notes'a yazilir, elimize gecen vertex/index
//      verisi doner.
// ----------------------------------------------------------------------------

import { openUassetStructures, resolveUassetFname, type UassetSummaryLight } from "./ueasset";
import type { UassetExportEntry } from "./types";

// --- kepenkler ---------------------------------------------------------------

const CAP_MAX_LODS = 8;
const CAP_MAX_SECTIONS = 512;
const CAP_MAX_VERTICES = 4_000_000; // parse ust siniri (butun LOD'lar toplami)
const CAP_MAX_INDICES = 12_000_000;
const CAP_MAX_BULK_BYTES = 512 * 1024 * 1024;

// --- Epic FileVersionUE4 esikleri (0.7.4 tablosu - ueasset.ts ile ayni) ------

const VER_REMOVED_STRIP_DATA = 130; // strip bayraklari (2B) bu surumden itibaren
const VER_BULKDATA_AT_LARGE_OFFSETS = 198; // bulk offset i64
const VER_STATIC_MESH_REFACTOR = 201; // bCooked bool (pratikte her zaman)
const VER_STATIC_MESH_STORE_NAV_COLLISION = 216; // NavCollision pkg index
const VER_DEPRECATED_THUMBNAIL = 242; // thumbnail blogu (editor-only; cooked'ta yok)
const VER_STATIC_SKELETAL_MESH_SER_FIX = 269; // vertex buffer ic strip bayraklari
const VER_SUPPORT_32BIT_INDICES = 277; // index buffer 32-bit yolu
const VER_FTEXT_HISTORY = 368; // legacy distance field (LOD ici)
const VER_RENAME_CROUCHMOVESCHARACTERDOWN = 394; // distance field blogu (render data)
const VER_RENAME_WIDGET_VISIBILITY = 416; // distance field strip bayraklari v2
const VER_SOUND_CONCURRENCY_PACKAGE = 489; // Reversed+DepthOnly+ReversedDepth trio
const VER_4_12 = 504; // UseHighPrecisionTangentBasis bool
const VER_4_14 = 508; // SpeedTree + StaticMaterials
const VER_4_19 = 516; // Strides alani kaldirildi + normal XOR (RenderingObject es)
const VER_4_23 = 517; // UseNewCookedFormat + numInlinedLODs (4.21-4.23 ortak: 517!)
const VER_4_25 = 518; // HasRayTracingGeometry + HasShouldExpandTo32Bit + bForceOpaque
const VER_4_26 = 519; // HasVisibleInRayTracing
const VER_4_27 = 522;

// UE5: 5.0=1004 (LWC), 5.1=1008, 5.2/5.3=1009, 5.4=1012, 5.5=1013, 5.6=1017
const UE5_LWC = 1004;
const UE5_1 = 1008;
const UE5_5 = 1013;
const UE5_6 = 1017;

// --- custom version GUID'leri (CUE4Parse Versions/*.cs birebir) --------------

const GUID_RENDERING_OBJECT: [number, number, number, number] = [0x12f88b9f, 0x88754afc, 0xa67cd90c, 0x383abd29];
const GUID_EDITOR_OBJECT: [number, number, number, number] = [0xe4b068ed, 0xf49442e9, 0xa231da0b, 0x2e46bb41];
const GUID_UE5_RELEASE_STREAM: [number, number, number, number] = [0xd89b5e42, 0x24bd4d46, 0x8412aca8, 0xdf641779];

// FRenderingObjectVersion.Type (enum indeksleri - CUE4Parse birebir)
const RENDER_TEXSTREAM_UVCHANNEL_DATA = 10; // 4.13 ve alti: 36B streaming faktorleri
const RENDER_STATIC_MESH_SECTION_FORCE_OPAQUE = 37; // 4.25+
const RENDER_INCREASE_NORMAL_PRECISION = 26; // 4.20+ packed normal XOR

// FEditorObjectVersion.Type
const EDITOR_REFACTOR_MESH_EDITOR_MATERIALS = 3; // StaticMaterials (4.14+; fallback)

// FUE5ReleaseStreamObjectVersion.Type
const UE5REL_REMOVING_TESSELLATION = 3; // adjacency index buffer (5.0'da kalkti)

// --- surum->release dusus tablosu (Epic FileVersionUE4; UAssetAPI birebir) ---

const UE4_RELEASE_VERSIONS: number[] = [
  342, 352, 363, 382, 385, 401, 413, 434, 451, 482, 482, 498, 504, 505, 508,
  510, 513, 513, 514, 516, 516, 517, 517, 517, 518, 518, 519, 522, // 4.0..4.27
];

// --- public tipler -----------------------------------------------------------

export interface MeshSectionInfo {
  materialIndex: number;
  firstIndex: number;
  numTriangles: number;
  minVertexIndex: number;
  maxVertexIndex: number;
  bEnableCollision: boolean;
  bCastShadow: boolean;
  bForceOpaque?: boolean;
  bVisibleInRayTracing?: boolean;
  bAffectDistanceFieldLighting?: boolean;
}

export interface MeshLodInfo {
  lodIndex: number;
  vertexCount: number;
  triangleCount: number;
  indexCount: number;
  sectionCount: number;
  maxDeviation?: number;
  numTexCoords: number;
  useFullPrecisionUVs: boolean;
  useHighPrecisionTangents: boolean;
  hasColors: boolean;
  indices32: boolean;
  // ham akis (0.7.4: viewer + GLB/OBJ bunlari kullanir)
  positions: Float32Array; // 3*N
  normals: Float32Array; // 3*N (TangentZ - packed cozumlu; yoksa boş)
  uvs: Float32Array; // 2*N (ilk UV seti; yoksa boş)
  colors?: Uint8Array; // 4*N
  indices: Uint32Array;
  sections: MeshSectionInfo[];
}

export interface MeshParseResult {
  ok: boolean;
  engineVersion: string;
  exportName: string;
  className: string;
  lodCount: number;
  lods: MeshLodInfo[];
  totalVertices: number;
  totalTriangles: number;
  complete: boolean; // render data yuruyusu plana gore tamamlandi mi
  notes: string[];
  error?: string;
}

// --- alt duzey okuyucu -------------------------------------------------------

class MeshReader {
  buf: Buffer;
  p: number;
  end: number;
  names: string[];
  notes: string[];
  failed = false;

  constructor(buf: Buffer, p: number, end: number, names: string[], notes: string[]) {
    this.buf = buf;
    this.p = p;
    this.end = end;
    this.names = names;
    this.notes = notes;
  }

  fail(msg: string): false {
    if (!this.failed) {
      this.failed = true;
      this.notes.push(msg);
    }
    return false;
  }

  get left(): number {
    return Math.max(0, this.end - this.p);
  }

  u8(): number | null {
    if (this.p + 1 > this.end) return null;
    return this.buf[this.p++];
  }

  i32(): number | null {
    if (this.p + 4 > this.end) return null;
    const v = this.buf.readInt32LE(this.p);
    this.p += 4;
    return v;
  }

  u32(): number | null {
    if (this.p + 4 > this.end) return null;
    const v = this.buf.readUInt32LE(this.p);
    this.p += 4;
    return v;
  }

  i64(): number | null {
    if (this.p + 8 > this.end) return null;
    const v = Number(this.buf.readBigInt64LE(this.p));
    this.p += 8;
    return v;
  }

  f32(): number | null {
    if (this.p + 4 > this.end) return null;
    const v = this.buf.readFloatLE(this.p);
    this.p += 4;
    return v;
  }

  f64(): number | null {
    if (this.p + 8 > this.end) return null;
    const v = this.buf.readDoubleLE(this.p);
    this.p += 8;
    return v;
  }

  bytes(n: number): Buffer | null {
    if (n < 0 || this.p + n > this.end) return null;
    const b = this.buf.subarray(this.p, this.p + n);
    this.p += n;
    return b;
  }

  skip(n: number): boolean {
    if (n < 0 || this.p + n > this.end) return false;
    this.p += n;
    return true;
  }

  /** CUE4Parse ReadBoolean: i32 0/1 (sahicilik: diger degerler hatadir) */
  boolean(): boolean | null {
    const v = this.i32();
    if (v === null) return null;
    if (v !== 0 && v !== 1) {
      this.fail(`gecersiz bool degeri (${v}) - akis sapmis olabilir`);
      return null;
    }
    return v === 1;
  }

  /** FReal: LWC (UE5.0+) double, UE4 float */
  freal(lwc: boolean): number | null {
    return lwc ? this.f64() : this.f32();
  }

  /** FVector: her zaman 3 float (render buffer'da LWC olmaz - CUE4Parse Read<FVector>) */
  vec3f(): [number, number, number] | null {
    const x = this.f32();
    const y = this.f32();
    const z = this.f32();
    if (x === null || y === null || z === null) return null;
    return [x, y, z];
  }

  /** FBoxSphereBounds: origin + extent (FReal) + radius (FReal) */
  boxSphereBounds(lwc: boolean): { origin: [number, number, number]; extent: [number, number, number]; radius: number } | null {
    const origin = this.frealTriple(lwc);
    const extent = this.frealTriple(lwc);
    const radius = this.freal(lwc);
    if (!origin || !extent || radius === null) return null;
    return { origin, extent, radius };
  }

  frealTriple(lwc: boolean): [number, number, number] | null {
    const x = this.freal(lwc);
    const y = this.freal(lwc);
    const z = this.freal(lwc);
    if (x === null || y === null || z === null) return null;
    return [x, y, z];
  }

  /** FName (cooked): i32 idx + i32 number -> isim tablosu cozumu */
  fname(): string | null {
    const idx = this.i32();
    const num = this.u32();
    if (idx === null || num === null) return null;
    return resolveUassetFname(this.names, idx, num);
  }

  /**
   * ReadArray(getter): i32 count + ogeler.
   */
  arrayN<T>(max: number, label: string, getter: (i: number, n: number) => T | null): T[] | null {
    const n = this.i32();
    if (n === null) return null;
    if (n < 0) {
      this.fail(`${label}: negatif dizi sayisi (${n})`);
      return null;
    }
    if (n > max) {
      this.fail(`${label}: dizi sayisi kepenk asti (${n} > ${max})`);
      return null;
    }
    const out: T[] = [];
    for (let i = 0; i < n; i++) {
      const item = getter(i, n);
      if (item === null) return null;
      out.push(item);
    }
    return out;
  }

  /**
   * ReadBulkArray: i32 elementSize + i32 elementCount + data (UE3
   * ADDED_BULKSERIALIZE_SANITY_CHECKING sonrasi - UE4'te her zaman bu duzen).
   */
  bulkArrayMeta(): { elementSize: number; count: number } | null {
    const elementSize = this.i32();
    const count = this.i32();
    if (elementSize === null || count === null) return null;
    if (elementSize < 0 || count < 0) {
      this.fail(`bulk dizi basligi gecersiz (size=${elementSize}, count=${count})`);
      return null;
    }
    return { elementSize, count };
  }

  /** Okunan bulk ogeleri icin kepenkli bayt kontrolu */
  bulkBytes(meta: { elementSize: number; count: number }, label: string): Buffer | null {
    const need = meta.elementSize * meta.count;
    if (need > CAP_MAX_BULK_BYTES) {
      this.fail(`${label}: bulk veri kepenk asti (${need} B)`);
      return null;
    }
    const b = this.bytes(need);
    if (!b) {
      this.fail(`${label}: bulk veri kesik (${need} B gerek, ${this.left} B kaldi)`);
      return null;
    }
    return b;
  }
}

// --- strip bayraklari --------------------------------------------------------

interface StripFlags {
  global: number;
  cls: number;
}

function readStripFlags(r: MeshReader, beforeVersion: number): StripFlags {
  // CUE4Parse FStripDataFlags: VER_REMOVED_STRIP_DATA (130) sonrasi 2 bayt
  if (beforeVersion >= VER_REMOVED_STRIP_DATA) {
    const g = r.u8();
    const c = r.u8();
    if (g === null || c === null) {
      r.fail("strip bayraklari kesik");
      return { global: 0, cls: 0 };
    }
    return { global: g, cls: c };
  }
  return { global: 0, cls: 0 };
}

// --- bulk data basligi (FByteBulkDataHeader birebir) -------------------------

interface BulkHeader {
  flags: number;
  elementCount: number;
  sizeOnDisk: number;
  inline: boolean; // inline payload dogrudan akista mi
  separateFile: boolean;
  atEndOfFile: boolean;
}

function readBulkHeader(r: MeshReader, summary: UassetSummaryLight): BulkHeader | null {
  const flags = r.u32();
  if (flags === null) {
    r.fail("bulk basligi kesik (flags)");
    return null;
  }
  const FLAG_Size64Bit = 1 << 13;
  const FLAG_ForceInline = 1 << 6;
  const FLAG_LazyLoadable = 1 << 18;
  const FLAG_None = 0;
  const FLAG_SeparateFile = 1 << 8;
  const FLAG_AtEnd = 1 << 0;
  const FLAG_BadDataVersion = 1 << 15;
  const FLAG_Duplicate = 1 << 14;
  const FLAG_Unused = 1 << 5;

  let elementCount: number;
  let sizeOnDisk: number;
  if (flags & FLAG_Size64Bit) {
    elementCount = r.i64() ?? -1;
    sizeOnDisk = r.i64() ?? -1;
  } else {
    elementCount = r.i32() ?? -1;
    sizeOnDisk = r.u32() ?? 0xffffffff;
  }
  if (elementCount < 0 || sizeOnDisk < 0 || sizeOnDisk > CAP_MAX_BULK_BYTES) {
    r.fail(`bulk basligi sahicilik hatasi (elementCount=${elementCount}, sizeOnDisk=${sizeOnDisk})`);
    return null;
  }
  // offset (i64 UE4.198+ / i32) - payload konumu icin; okunup atlanir
  const off = (summary.ue4 >= VER_BULKDATA_AT_LARGE_OFFSETS || summary.ue5 !== undefined ? r.i64() : r.i32());
  if (off === null) {
    r.fail("bulk basligi kesik (offset)");
    return null;
  }
  if (flags & FLAG_BadDataVersion) r.skip(2); // u16
  if (flags & FLAG_Duplicate) {
    r.skip(4); // duplicate flags
    r.skip(flags & FLAG_Size64Bit ? 8 : 4); // duplicate size
    r.skip(summary.ue4 >= VER_BULKDATA_AT_LARGE_OFFSETS || summary.ue5 !== undefined ? 8 : 4); // duplicate offset
  }

  const inline =
    summary.ue4 >= 342 &&
    ((flags & FLAG_ForceInline) !== 0 || flags === FLAG_None || (flags & FLAG_LazyLoadable) !== 0);

  return {
    flags,
    elementCount,
    sizeOnDisk,
    inline,
    separateFile: (flags & FLAG_SeparateFile) !== 0,
    atEndOfFile: (flags & FLAG_AtEnd) !== 0 && !inline,
  };
}

/** Bulk veriyi atla: inline ise boyut kadar ilerle; ayri dosya/son-da ise sadece baslik. */
function skipBulkData(r: MeshReader, h: BulkHeader, label: string): void {
  if (h.sizeOnDisk === 0 || (h.flags & (1 << 5)) !== 0) return; // Unused
  if (h.inline) {
    if (!r.skip(h.sizeOnDisk)) {
      r.fail(`${label}: inline bulk veri kesik (${h.sizeOnDisk} B)`);
    }
  } else {
    // payload .ubulk / dosya sonunda -> bizim akisimizda degil; atla (notsuz)
    r.notes.push(`${label}: bulk veri dosya sonu/ayri dosyada (${h.sizeOnDisk} B) - atlandi`);
  }
}

// --- paket ici custom version cozumu ----------------------------------------

function lookupCustomVersion(summary: UassetSummaryLight, guid: [number, number, number, number]): number | null {
  for (const cv of summary.customVersions) {
    if (cv.guid[0] === guid[0] && cv.guid[1] === guid[1] && cv.guid[2] === guid[2] && cv.guid[3] === guid[3]) {
      return cv.version;
    }
  }
  return null;
}

/** UE4 release indeksi 0..27 (4.0..4.27); tespit edilemezse -1 */
function ue4ReleaseIndex(ue4: number): number {
  let rel = -1;
  for (let i = 0; i < UE4_RELEASE_VERSIONS.length; i++) {
    if (ue4 >= UE4_RELEASE_VERSIONS[i]) rel = i;
  }
  return rel;
}

// --- FStaticMeshSection ------------------------------------------------------

function parseMeshSection(
  r: MeshReader,
  gates: MeshVersionGates,
  renderVer: number,
): MeshSectionInfo | null {
  const materialIndex = r.i32();
  const firstIndex = r.i32();
  const numTriangles = r.i32();
  const minVertexIndex = r.i32();
  const maxVertexIndex = r.i32();
  const bEnableCollision = r.boolean();
  const bCastShadow = r.boolean();
  if (materialIndex === null || firstIndex === null || numTriangles === null || minVertexIndex === null || maxVertexIndex === null || bEnableCollision === null || bCastShadow === null) {
    r.fail("bolum alanlari kesik");
    return null;
  }
  const sec: MeshSectionInfo = {
    materialIndex,
    firstIndex,
    numTriangles,
    minVertexIndex,
    maxVertexIndex,
    bEnableCollision,
    bCastShadow,
  };
  // bForceOpaque: FRenderingObjectVersion >= 37 (custom version ya da 4.25+ dusus)
  if (renderVer >= RENDER_STATIC_MESH_SECTION_FORCE_OPAQUE) {
    sec.bForceOpaque = r.boolean() ?? false;
  }
  // bVisibleInRayTracing: 4.26+ (yoksa varsayilan true)
  if (gates.hasVisibleInRayTracing) {
    sec.bVisibleInRayTracing = r.boolean() ?? true;
  }
  // bAffectDistanceFieldLighting: UE5.1+
  if (gates.bAffectDistanceFieldLighting) {
    sec.bAffectDistanceFieldLighting = r.boolean() ?? false;
  }
  if (numTriangles < 0 || firstIndex < 0) {
    r.fail(`bolum sahicilik hatasi (firstIndex=${firstIndex}, numTriangles=${numTriangles})`);
    return null;
  }
  return sec;
}

// --- FStaticMeshVertexBuffer (tangents + texcoords) --------------------------

interface VertexBufferResult {
  numTexCoords: number;
  numVertices: number;
  useFullPrecisionUVs: boolean;
  useHighPrecisionTangents: boolean;
  // ham akislar
  tangents: Buffer | null; // vertex basina 2 packed normal (8B dusuk / 16B yuksek)
  tangentStride: number;
  texcoords: Buffer | null;
  texCoordStride: number;
  texCoordVerts: number; // dolgu dahil okunan vertex sayisi
}

function parseStaticMeshVertexBuffer(
  r: MeshReader,
  gates: MeshVersionGates,
  lwc: boolean,
  strip: StripFlags,
): VertexBufferResult | null {
  const out: VertexBufferResult = {
    numTexCoords: 0,
    numVertices: 0,
    useFullPrecisionUVs: true,
    useHighPrecisionTangents: false,
    tangents: null,
    tangentStride: 0,
    texcoords: null,
    texCoordStride: 0,
    texCoordVerts: 0,
  };
  // strip bayraklari: UE4.269+ (STATIC_SKELETAL_MESH_SERIALIZATION_FIX)
  if (gates.ue4 >= VER_STATIC_SKELETAL_MESH_SER_FIX || gates.isUE5) {
    strip = readStripFlags(r, gates.ue4);
  }
  const numTexCoords = r.i32();
  if (gates.rel4 >= 0 && gates.rel4 < 19) {
    r.i32(); // Strides (UE4.19'da kalkti)
  }
  const numVertices = r.i32();
  const useFullPrecisionUVs = r.boolean();
  const useHighPrecisionTangents = gates.rel4 >= 12 || gates.isUE5 ? r.boolean() : false;
  if (numTexCoords === null || numVertices === null || useFullPrecisionUVs === null) {
    r.fail("vertex buffer metaverisi kesik");
    return null;
  }
  if (numTexCoords < 0 || numTexCoords > 8 || numVertices < 0) {
    r.fail(`vertex buffer sahicilik hatasi (UV=${numTexCoords}, vert=${numVertices})`);
    return null;
  }
  out.numTexCoords = numTexCoords;
  out.numVertices = numVertices;
  out.useFullPrecisionUVs = useFullPrecisionUVs;
  out.useHighPrecisionTangents = useHighPrecisionTangents === true;

  const audioVisualStripped = (strip.global & 2) !== 0;
  if (audioVisualStripped) {
    r.notes.push("vertex buffer icigi audio-visual stripped - akislar yok");
    return out;
  }

  // UE4.19+ bulk serilestirme: tangents bulk + texcoords bulk
  // (dusuk kesinlik: vertex basina 2x FPackedNormal = 8B; yuksek: 2x FPackedRGBA16N = 16B)
  const tangentStride = out.useHighPrecisionTangents ? 16 : 8;
  out.tangentStride = tangentStride;
  const tMeta = r.bulkArrayMeta();
  if (!tMeta) return null;
  if (tMeta.count !== numVertices) {
    r.fail(`tangent vertex sayisi uyusmuyor (${tMeta.count} != ${numVertices})`);
    return null;
  }
  if (tMeta.elementSize !== tangentStride) {
    r.notes.push(`tangent elementSize sapmasi (${tMeta.elementSize}, beklenen ${tangentStride}) - ongorulen boyut kullanilacak`);
  }
  const tBytes = r.bulkBytes({ elementSize: tangentStride, count: tMeta.count }, "tangents");
  if (!tBytes) return null;
  out.tangents = tBytes;

  // texcoords: dolgu kurali (StaticMeshVertexBuffer.cpp): itemCount ==
  // NumVertices*NumTexCoords ise NumVertices; degilse NumVertices + (NumTexCoords % 2)
  const uvStride = numTexCoords * (out.useFullPrecisionUVs ? 8 : 4);
  out.texCoordStride = uvStride;
  const uvMeta = r.bulkArrayMeta();
  if (!uvMeta) return null;
  let texCoordVerts: number;
  if (uvMeta.count === numVertices * numTexCoords) {
    texCoordVerts = numVertices;
  } else {
    texCoordVerts = numVertices + (numTexCoords % 2);
  }
  out.texCoordVerts = texCoordVerts;
  if (uvMeta.count !== texCoordVerts * numTexCoords) {
    r.fail(`texcoord ogeleri uyusmuyor (${uvMeta.count} != ${texCoordVerts}x${numTexCoords})`);
    return null;
  }
  if (uvMeta.elementSize !== (out.useFullPrecisionUVs ? 8 : 4)) {
    r.notes.push(`texcoord elementSize sapmasi (${uvMeta.elementSize}) - kesinlik bayragi izlenecek`);
  }
  const uvBytes = r.bulkBytes({ elementSize: uvMeta.elementSize, count: uvMeta.count }, "texcoords");
  if (!uvBytes) return null;
  out.texcoords = uvBytes;
  void lwc;
  return out;
}

// --- FRawStaticIndexBuffer ---------------------------------------------------

interface IndexBufferResult {
  indices: Uint32Array;
  is32: boolean;
  count: number;
}

function parseRawStaticIndexBuffer(r: MeshReader, gates: MeshVersionGates, label: string): IndexBufferResult | null {
  if (gates.ue4 < VER_SUPPORT_32BIT_INDICES && !gates.isUE5) {
    // yalnizca 16-bit bulk dizi
    const meta = r.bulkArrayMeta();
    if (!meta) return null;
    const bytes = r.bulkBytes(meta, label);
    if (!bytes) return null;
    const n = Math.floor(bytes.length / 2);
    const idx = new Uint32Array(n);
    for (let i = 0; i < n; i++) idx[i] = bytes.readUInt16LE(i * 2);
    return { indices: idx, is32: false, count: n };
  }
  const is32 = r.boolean();
  if (is32 === null) {
    r.fail(`${label}: 32-bit bayragi kesik`);
    return null;
  }
  const meta = r.bulkArrayMeta();
  if (!meta) return null;
  const bytes = r.bulkBytes(meta, label);
  if (!bytes) return null;
  if (gates.hasShouldExpandTo32Bit) {
    r.boolean(); // bShouldExpandTo32Bit (bayrak sadece okunur)
  }
  const n = is32 ? Math.floor(bytes.length / 4) : Math.floor(bytes.length / 2);
  const idx = new Uint32Array(n);
  for (let i = 0; i < n; i++) idx[i] = is32 ? bytes.readUInt32LE(i * 4) : bytes.readUInt16LE(i * 2);
  return { indices: idx, is32, count: n };
}

// --- FWeightedRandomSampler (Prob[] + Alias[] + TotalWeight) -----------------

function skipWeightedRandomSampler(r: MeshReader, label: string): boolean {
  const p1 = r.i32();
  if (p1 === null || p1 < 0 || p1 > 4_000_000) {
    r.fail(`${label}: sampler Prob sayisi sahicilik disi (${p1})`);
    return false;
  }
  if (!r.skip(p1 * 4)) {
    r.fail(`${label}: sampler Prob kesik`);
    return false;
  }
  const p2 = r.i32();
  if (p2 === null || p2 < 0 || p2 > 4_000_000) {
    r.fail(`${label}: sampler Alias sayisi sahicilik disi (${p2})`);
    return false;
  }
  if (!r.skip(p2 * 4)) {
    r.fail(`${label}: sampler Alias kesik`);
    return false;
  }
  if (r.f32() === null) {
    r.fail(`${label}: sampler TotalWeight kesik`);
    return false;
  }
  return true;
}

// --- surum esikleri paketi ---------------------------------------------------

interface MeshVersionGates {
  ue4: number;
  ue5: number | undefined;
  rel4: number; // 0..27 (4.0..4.27); tespit edilemediyse -1
  isUE5: boolean;
  lwc: boolean;
  useNewCookedFormat: boolean;
  hasRayTracingGeometry: boolean;
  hasVisibleInRayTracing: boolean;
  hasShouldExpandTo32Bit: boolean;
  bAffectDistanceFieldLighting: boolean;
  nanite: boolean;
  renderVer: number; // FRenderingObjectVersion (custom version ya da dusus)
  editorVer: number; // FEditorObjectVersion
  ue5RelVer: number; // FUE5ReleaseStreamObjectVersion
}

function buildVersionGates(summary: UassetSummaryLight): MeshVersionGates {
  const ue4 = summary.ue4 >= 0 ? summary.ue4 : 0;
  const ue5 = summary.ue5;
  const isUE5 = ue5 !== undefined;
  const rel4 = isUE5 ? -1 : ue4ReleaseIndex(ue4);
  const lwc = ue5 !== undefined && ue5 >= UE5_LWC;

  // custom version (paket ozetinden) ya da release dususu (CUE4Parse Get() birebir)
  const renderCustom = lookupCustomVersion(summary, GUID_RENDERING_OBJECT);
  const renderVer = renderCustom !== null ? renderCustom : (() => {
    if (ue5 !== undefined) {
      if (ue5 < 1010) return 45; // 4.27..5.2 -> VirtualTexturedLightmapsV3
      if (ue5 < 1012) return 47; // 5.3 -> NaniteForceMaterialUsage
      if (ue5 < 1013) return 48; // 5.4 -> AddedMaterialExpressionIncludesHash
      return 49; // LatestVersion (5.5+; DeprecatedHighResSourceMesh)
    }
    if (rel4 < 0) return 0;
    if (rel4 < 12) return 0; // < 4.12 Before
    if (rel4 < 13) return 2; // 4.12
    if (rel4 < 14) return 4; // 4.13
    if (rel4 < 16) return 12; // 4.14/4.15
    if (rel4 < 17) return 15; // 4.16
    if (rel4 < 18) return 19; // 4.17
    if (rel4 < 19) return 20; // 4.18
    if (rel4 < 20) return 25; // 4.19
    if (rel4 < 21) return 26; // 4.20
    if (rel4 < 22) return 27; // 4.21
    if (rel4 < 23) return 28; // 4.22
    if (rel4 < 24) return 31; // 4.23
    if (rel4 < 25) return 36; // 4.24
    if (rel4 < 26) return 43; // 4.25
    if (rel4 < 27) return 44; // 4.26
    return 45; // 4.27 (LatestVersion -1; 4.27'de 45+)
  })();
  const editorCustom = lookupCustomVersion(summary, GUID_EDITOR_OBJECT);
  const editorVer = editorCustom !== null ? editorCustom : (() => {
    if (ue5 !== undefined) return 27; // LatestVersion
    if (rel4 < 0) return 0;
    if (rel4 < 12) return 0;
    if (rel4 < 13) return 1; // GatheredTextPackageCacheFixesV1
    if (rel4 < 14) return 2; // SplineComponentCurvesInStruct
    if (rel4 < 15) return 3; // 4.13 -> RefactorMeshEditorMaterials esigi tam
    return 28; // 4.14+ ilerisi
  })();
  const ue5RelCustom = lookupCustomVersion(summary, GUID_UE5_RELEASE_STREAM);
  const ue5RelVer = ue5RelCustom !== null ? ue5RelCustom : (() => {
    if (ue5 === undefined) return 0; // UE4 -> BeforeCustomVersionWasAdded
    if (ue5 < 1008) return 36; // 5.0 -> SerializeFloatPinDefaultValues...
    if (ue5 < 1012) return 41; // 5.1/5.2 -> LinkedAnimGraphMemberReference
    if (ue5 < 1013) return 47; // 5.3 -> OpenColorIODisabled...
    if (ue5 < 1017) return 50; // 5.4/5.5 -> OrthographicAutoNearFarPlane
    return 60; // 5.6+ ilerisi
  })();

  // 4.21/4.22/4.23 ayni dosya surumune oturur (517) - yeni format tercih edilir,
  // uyumsuzlukta eski format denemesi route katmaninda yapilir.
  const useNewCookedFormat = isUE5 || rel4 >= 23;
  return {
    ue4,
    ue5,
    rel4,
    isUE5,
    lwc,
    useNewCookedFormat,
    hasRayTracingGeometry: isUE5 || rel4 >= 25,
    hasVisibleInRayTracing: isUE5 || rel4 >= 26,
    hasShouldExpandTo32Bit: isUE5 || rel4 >= 25,
    bAffectDistanceFieldLighting: ue5 !== undefined && ue5 >= UE5_1,
    nanite: isUE5,
    renderVer,
    editorVer,
    ue5RelVer,
  };
}

// --- FStaticMeshLODResources -------------------------------------------------

interface ParsedBuffers {
  positionCount: number;
  positionData: Buffer;
  vbo: VertexBufferResult;
  colorCount: number;
  colorData: Buffer | null;
  indexBuffer: IndexBufferResult;
  depthOnly: IndexBufferResult | null;
}

function parseLodResources(
  r: MeshReader,
  gates: MeshVersionGates,
  summary: UassetSummaryLight,
  lodIndex: number,
  totalVerts: { n: number },
  newFormat: boolean,
): MeshLodInfo | null {
  const notes: string[] = [];
  const lodStrip = readStripFlags(r, gates.ue4);

  const sections = r.arrayN(CAP_MAX_SECTIONS, `LOD${lodIndex} bolumleri`, () => parseMeshSection(r, gates, gates.renderVer));
  if (!sections) return null;

  // UE5.6+: SourceMeshBounds (FBoxSphereBounds) - goruntuleme icin gerekli degil
  if (summary.ue5 !== undefined && summary.ue5 >= UE5_6) {
    if (!r.boxSphereBounds(gates.lwc)) {
      r.fail("SourceMeshBounds kesik");
      return null;
    }
  }
  const maxDeviation = gates.isUE5 || summary.ue4 >= 342 ? r.f32() : null;
  if (maxDeviation === null) {
    r.fail("MaxDeviation kesik");
    return null;
  }

  let buffers: ParsedBuffers | null = null;
  let complete = true;

  const parseBuffers = (reader: MeshReader, withLeadingStrip: boolean): ParsedBuffers | null => {
    // Yeni format (SerializeBuffers): bastaki strip bayraklari (ReversedIndexBuffer
    // vb. class-strip denetimleri icin). Eski format (SerializeBuffersLegacy):
    // bastaki strip YOK (yalnizca VB/renk ctor'larindaki 269+ bayraklari).
    const bufStrip = withLeadingStrip ? readStripFlags(reader, gates.ue4) : lodStrip;
    // FPositionVertexBuffer: Stride i32 + NumVertices i32 + bulk FVector(3f)
    const pStride = reader.i32();
    const pCount = reader.i32();
    if (pStride === null || pCount === null) {
      reader.fail("pozisyon buffer metaverisi kesik");
      return null;
    }
    if (pStride < 0 || pStride > 64 || pCount < 0 || pCount > CAP_MAX_VERTICES) {
      reader.fail(`pozisyon buffer sahicilik hatasi (stride=${pStride}, vert=${pCount})`);
      return null;
    }
    const pMeta = reader.bulkArrayMeta();
    if (!pMeta) return null;
    if (pMeta.count !== pCount) {
      reader.fail(`pozisyon vertex sayisi uyusmuyor (${pMeta.count} != ${pCount})`);
      return null;
    }
    if (pMeta.elementSize !== 12) {
      reader.notes.push(`pozisyon elementSize ${pMeta.elementSize} (12 beklenirdi)`);
    }
    const positionData = reader.bulkBytes({ elementSize: 12, count: pMeta.count }, "pozisyonlar");
    if (!positionData) return null;

    // FStaticMeshVertexBuffer
    const vbo = parseStaticMeshVertexBuffer(reader, gates, gates.lwc, bufStrip);
    if (!vbo) return null;

    // FColorVertexBuffer: kendi strip bayraklari + Stride i32 + NumVertices i32 + [bulk FColor]
    const cStrip = readStripFlags(reader, gates.ue4);
    const cStride = reader.i32();
    const cCount = reader.i32();
    if (cStride === null || cCount === null) {
      reader.fail("renk buffer metaverisi kesik");
      return null;
    }
    let colorData: Buffer | null = null;
    if (cCount > 0 && cCount <= CAP_MAX_VERTICES && (cStrip.global & 2) === 0) {
      const cMeta = reader.bulkArrayMeta();
      if (!cMeta) return null;
      if (cMeta.count !== cCount) {
        reader.fail(`renk vertex sayisi uyusmuyor (${cMeta.count} != ${cCount})`);
        return null;
      }
      colorData = reader.bulkBytes({ elementSize: 4, count: cMeta.count }, "renkler");
      if (!colorData) return null;
    }

    // FRawStaticIndexBuffer (ana)
    const indexBuffer = parseRawStaticIndexBuffer(reader, gates, "ana index");
    if (!indexBuffer) return null;

    // Reversed trio (UE4.489+/class-strip'e bagli) + DepthOnly
    if ((lodStrip.cls & 4) === 0 && (gates.ue4 >= VER_SOUND_CONCURRENCY_PACKAGE || gates.isUE5)) {
      const reversed = parseRawStaticIndexBuffer(reader, gates, "reversed index");
      if (!reversed) return null;
      void reversed;
      const depthOnly = parseRawStaticIndexBuffer(reader, gates, "depth-only index");
      if (!depthOnly) return null;
      const reversedDepth = parseRawStaticIndexBuffer(reader, gates, "reversed depth-only index");
      if (!reversedDepth) return null;
      void reversedDepth;
    } else if ((lodStrip.cls & 4) !== 0) {
      const depthOnly = parseRawStaticIndexBuffer(reader, gates, "depth-only index");
      if (!depthOnly) return null;
      void depthOnly;
    }

    // Wireframe: editor-only (cooked'ta editor verisi stripped -> yok)
    if ((lodStrip.global & 1) === 0) {
      const wireframe = parseRawStaticIndexBuffer(reader, gates, "wireframe index");
      if (!wireframe) return null;
      void wireframe;
    }

    // Adjacency: UE5Release < RemovingTessellation (UE4.23/4.24; UE5.0'da kalkti)
    if (gates.ue5RelVer < UE5REL_REMOVING_TESSELLATION && (lodStrip.cls & 1) === 0) {
      const adjacency = parseRawStaticIndexBuffer(reader, gates, "adjacency index");
      if (!adjacency) return null;
      void adjacency;
    }

    // rayTracingGeometry: 4.25+/class-strip'e bagli (bulk data)
    if (gates.hasRayTracingGeometry && (lodStrip.cls & 8) === 0) {
      if (summary.ue5 !== undefined && summary.ue5 >= UE5_6) {
        if (!reader.skip(24)) {
          reader.fail("ray tracing RawDataHeader kesik");
          return null;
        }
      }
      const h = readBulkHeader(reader, summary);
      if (!h) return null;
      skipBulkData(reader, h, "rayTracingGeometry");
    }

    // areaWeightedSectionSamplers (Sections.Length) + areaWeightedSampler
    for (let i = 0; i < sections.length + 1; i++) {
      if (!skipWeightedRandomSampler(reader, `sampler ${i}`)) return null;
    }

    return {
      positionCount: pCount,
      positionData,
      vbo,
      colorCount: cCount,
      colorData,
      indexBuffer,
      depthOnly: null,
    };
  };

  if (newFormat) {
    const bIsLODCookedOut = r.boolean();
    const bInlined = r.boolean();
    if (bIsLODCookedOut === null || bInlined === null) {
      r.fail("LOD cooked-out/inlined bayraklari kesik");
      return null;
    }
    if ((lodStrip.global & 2) !== 0) {
      notes.push("LOD audio-visual stripped - buffer'lar yok");
      complete = false;
    } else if (!bIsLODCookedOut) {
      if (summary.ue5 !== undefined && summary.ue5 >= UE5_5) {
        r.skip(4); // bHasRayTracingGeometry
      }
      if (bInlined) {
        buffers = parseBuffers(r, true);
        if (!buffers) return null;
      } else {
        // non-inlined: FByteBulkData (payload inline ise cozulur; degilse metadata atlanir)
        const h = readBulkHeader(r, summary);
        if (!h) return null;
        if (h.inline && h.sizeOnDisk > 0) {
          const data = r.bytes(h.sizeOnDisk);
          if (!data) {
            r.fail("non-inlined LOD inline payload kesik");
            return null;
          }
          const sub = new MeshReader(data, 0, data.length, r.names, r.notes);
          buffers = parseBuffers(sub, true);
          if (!buffers) return null;
        } else {
          skipBulkData(r, h, "LOD buffer'lari");
          notes.push("LOD buffer'lari inline degil (.ubulk/dosya sonu) - yalnizca bolum bilgisi alindi");
          // metadata atlama: DepthOnlyNumTriangles + packed (8B) + buffer basliklari
          // (CUE4Parse birebir: 4*4+2*4+2*4+5*2*4 = 72B) - ama bu atlama buyuk
          // tahmine dayandigindan durust durus: yalnizca +12B FStaticMeshBuffersSize
          complete = false;
        }
      }
      // FStaticMeshBuffersSize (3x u32) - her iki yol icin
      if (!r.skip(12)) {
        r.fail("FStaticMeshBuffersSize kesik");
        complete = false;
      }
    }
  } else {
    // Eski format (< 4.23): dogrudan SerializeBuffersLegacy
    if ((lodStrip.global & 2) !== 0) {
      notes.push("LOD audio-visual stripped - buffer'lar yok");
      complete = false;
    } else {
      buffers = parseBuffers(r, false);
      if (!buffers) return null;
    }
  }

  const positionCount = buffers?.positionCount ?? 0;
  const positionData = buffers?.positionData ?? null;
  const vbo = buffers?.vbo ?? null;
  const colorCount = buffers?.colorCount ?? 0;
  const colorData = buffers?.colorData ?? null;
  const indexBuffer = buffers?.indexBuffer ?? null;

  // vertex/index kepenk denetimi
  if (indexBuffer && totalVerts.n + positionCount > CAP_MAX_VERTICES) {
    r.fail("vertex kepenk asti (kalan LOD'lar atlanir)");
    return null;
  }
  const idxCount = indexBuffer?.count ?? 0;
  if (totalVerts.n + idxCount > CAP_MAX_INDICES) {
    r.fail("index kepenk asti (kalan LOD'lar atlanir)");
    return null;
  }
  totalVerts.n += positionCount + idxCount;

  // MeshLodInfo kur
  const lod: MeshLodInfo = {
    lodIndex,
    vertexCount: positionCount,
    triangleCount: idxCount >= 3 ? Math.floor(idxCount / 3) : 0,
    indexCount: idxCount,
    sectionCount: sections.length,
    maxDeviation,
    numTexCoords: vbo?.numTexCoords ?? 0,
    useFullPrecisionUVs: vbo?.useFullPrecisionUVs ?? true,
    useHighPrecisionTangents: vbo?.useHighPrecisionTangents ?? false,
    hasColors: colorCount > 0 && colorData !== null,
    indices32: indexBuffer?.is32 ?? false,
    positions: new Float32Array(0),
    normals: new Float32Array(0),
    uvs: new Float32Array(0),
    indices: indexBuffer?.indices ?? new Uint32Array(0),
    sections,
  };
  if (colorData && colorCount > 0) {
    lod.colors = new Uint8Array(colorData.length);
    colorData.copy(lod.colors, 0);
  }

  if (positionData && positionCount > 0) {
    const positions = new Float32Array(positionCount * 3);
    for (let i = 0; i < positionCount; i++) {
      positions[i * 3] = positionData.readFloatLE(i * 12);
      positions[i * 3 + 1] = positionData.readFloatLE(i * 12 + 4);
      positions[i * 3 + 2] = positionData.readFloatLE(i * 12 + 8);
    }
    lod.positions = positions;
  }

  // normal + uv cozumu (ham akislardan)
  if (vbo) decodeNormalsAndUVs(lod, vbo, gates);

  if (notes.length > 0) {
    for (const n of notes) r.notes.push(n);
  }
  return lod;
}

function emptyLod(lodIndex: number): MeshLodInfo {
  return {
    lodIndex,
    vertexCount: 0,
    triangleCount: 0,
    indexCount: 0,
    sectionCount: 0,
    numTexCoords: 0,
    useFullPrecisionUVs: true,
    useHighPrecisionTangents: false,
    hasColors: false,
    indices32: false,
    positions: new Float32Array(0),
    normals: new Float32Array(0),
    uvs: new Float32Array(0),
    indices: new Uint32Array(0),
    sections: [],
  };
}

// --- packed normal + texcoord cozumu ----------------------------------------

function decodeNormalsAndUVs(lod: MeshLodInfo, vbo: VertexBufferResult, gates: MeshVersionGates): void {
  const n = lod.vertexCount;
  if (n <= 0) return;

  // TangentZ (vertex basina 2. packed normal) -> normal (x,y,z)
  if (vbo.tangents && vbo.tangentStride > 0) {
    const normals = new Float32Array(n * 3);
    const xorMask = gates.renderVer >= RENDER_INCREASE_NORMAL_PRECISION || gates.isUE5;
    for (let i = 0; i < n; i++) {
      const base = i * vbo.tangentStride;
      if (base + vbo.tangentStride > vbo.tangents.length) break;
      if (vbo.useHighPrecisionTangents) {
        // FPackedRGBA16N: 4x u16 (X,Y,Z,W); UE4.20+ XOR 0x8000
        const off = base + 8; // ikinci normal (TangentZ)
        for (let c = 0; c < 3; c++) {
          let v = vbo.tangents.readUInt16LE(off + c * 2);
          if (xorMask) v ^= 0x8000;
          normals[i * 3 + c] = (v - 32767.5) / 32767.5;
        }
      } else {
        // FPackedNormal: 4 bayt (X,Y,Z,W); UE4.20+ XOR 0x80 her bayt
        const off = base + 4; // ikinci normal (TangentZ)
        for (let c = 0; c < 3; c++) {
          let b = vbo.tangents[off + c];
          if (xorMask) b ^= 0x80;
          normals[i * 3 + c] = b / 127.5 - 1;
        }
      }
    }
    lod.normals = normals;
  }

  // ilk UV seti -> Float32 (half ise cozum)
  if (vbo.texcoords && vbo.numTexCoords > 0 && vbo.texCoordStride > 0) {
    const uvs = new Float32Array(n * 2);
    const verts = Math.min(n, vbo.texCoordVerts);
    for (let i = 0; i < verts; i++) {
      const base = i * vbo.texCoordStride;
      if (vbo.useFullPrecisionUVs) {
        if (base + 8 > vbo.texcoords.length) break;
        uvs[i * 2] = vbo.texcoords.readFloatLE(base);
        uvs[i * 2 + 1] = vbo.texcoords.readFloatLE(base + 4);
      } else {
        if (base + 4 > vbo.texcoords.length) break;
        uvs[i * 2] = decodeHalf(vbo.texcoords.readUInt16LE(base));
        uvs[i * 2 + 1] = decodeHalf(vbo.texcoords.readUInt16LE(base + 2));
      }
    }
    lod.uvs = uvs;
  }
}

/** IEEE-754 half -> float */
function decodeHalf(h: number): number {
  const sign = h & 0x8000 ? -1 : 1;
  const exp = (h >> 10) & 0x1f;
  const frac = h & 0x3ff;
  if (exp === 0) return sign * frac * Math.pow(2, -24);
  if (exp === 31) return sign * (frac === 0 ? Infinity : NaN);
  return sign * (1 + frac / 1024) * Math.pow(2, exp - 15);
}

// --- FStaticMeshRenderData ---------------------------------------------------

function parseRenderData(
  r: MeshReader,
  summary: UassetSummaryLight,
  gates: MeshVersionGates,
  newFormat: boolean,
): MeshLodInfo[] | null {
  // KeepMobileMinLODSettingOnDesktop: CUE4Parse'da false (atlanir)
  const totalVerts = { n: 0 };
  const lods = r.arrayN(CAP_MAX_LODS, "LOD listesi", (i) => parseLodResources(r, gates, summary, i, totalVerts, newFormat));
  if (!lods) return null;

  const stopNotes: string[] = [];
  let complete = true;

  // UE4.23+: numInlinedLODs (1 bayt)
  if (newFormat && (gates.isUE5 || gates.rel4 >= 23)) {
    const b = r.u8();
    if (b === null) {
      stopNotes.push("numInlinedLODs kesik");
      complete = false;
    }
  }

  // UE5.0+: Nanite kaynaklari - strip bayraklariyla atlanir
  if (complete && gates.nanite) {
    const strip = readStripFlags(r, gates.ue4);
    if ((strip.global & 2) !== 0) {
      stopNotes.push("nanite kaynaklari audio-visual stripped (atlandi)");
    } else {
      stopNotes.push("nanite kaynaklari cozulmedi (goruntuleme icin gerekli degil) - yuruyus burada durduruldu");
      complete = false;
      // NOTE: nanite verisini atlamak icin guvenli bir atlama yolu yok (degisken
      // dizi yapis); LOD verisi zaten alindi -> durust durus.
    }
  }

  // Inline representations (kartlar): yalnizca UE5.0+ (CUE4Parse
  // SerializeInlineDataRepresentations UE5 kolunda; UE4'te bu blok yok)
  if (complete && gates.isUE5) {
    const strip = readStripFlags(r, gates.ue4);
    if ((strip.global & 2) !== 0 || (strip.cls & 2) !== 0) {
      stopNotes.push("Lumen kart verisi stripped (atlandi)");
    } else {
      for (let i = 0; i < lods.length; i++) {
        const v = r.boolean();
        if (v === null) {
          stopNotes.push("kart bayragi kesik - yuruyus durduruldu");
          complete = false;
          break;
        }
        if (v) {
          stopNotes.push("Lumen kart verisi mevcut (cozulmedi) - yuruyus burada durduruldu; mesh verisi tamam");
          complete = false;
          break;
        }
      }
    }
  }

  // Distance field: UE4.394+ (RENAME_CROUCHMOVESCHARACTERDOWN)
  if (complete && (gates.isUE5 || gates.ue4 >= VER_RENAME_CROUCHMOVESCHARACTERDOWN)) {
    let stripped = false;
    if (gates.isUE5 || gates.ue4 >= VER_RENAME_WIDGET_VISIBILITY) {
      const strip = readStripFlags(r, gates.ue4);
      stripped = (strip.global & 2) !== 0 || (strip.cls & 1) !== 0;
    }
    if (!stripped) {
      for (let i = 0; i < lods.length; i++) {
        const v = r.boolean();
        if (v === null) {
          stopNotes.push("distance field bayragi kesik - yuruyus durduruldu");
          complete = false;
          break;
        }
        if (v) {
          stopNotes.push("distance field verisi mevcut (cozulmedi) - yuruyus burada durduruldu; mesh verisi tamam");
          complete = false;
          break;
        }
      }
    } else {
      stopNotes.push("distance field stripped (atlandi)");
    }
  }

  if (stopNotes.length > 0) r.notes.push(...stopNotes);
  // kalan alanlar (bLODsShareStaticLighting, Bounds, ScreenSize) goruntuleme
  // icin gerekli degil - bilerek okunmaz (not:)
  r.notes.push("bounds/screen-size alanlari atlandi (goruntuleme icin gerekli degil)");
  void complete;
  return lods;
}

// --- export hucreyi arama + ana giris ---------------------------------------

const MESH_EXPORT_CLASSES = new Set(["StaticMesh"]);
const SKELETAL_EXPORT_CLASSES = new Set(["SkeletalMesh"]);

export interface UassetMeshProbe {
  kind: "staticmesh" | "skeletalmesh" | "none";
  exportName?: string;
  exportIndex?: number;
  notes: string[];
}

/** Hafif tarama: export tablosunda StaticMesh/SkeletalMesh var mi (parse yok) */
export function probeMeshExports(buf: Buffer): UassetMeshProbe {
  const notes: string[] = [];
  const opened = openUassetStructures(buf);
  if (!opened) return { kind: "none", notes: ["uasset yapisi acilamadi"] };
  const staticMesh = opened.exports.find((e) => MESH_EXPORT_CLASSES.has(e.className));
  const skeletal = opened.exports.find((e) => SKELETAL_EXPORT_CLASSES.has(e.className));
  if (staticMesh) {
    return { kind: "staticmesh", exportName: staticMesh.name, exportIndex: staticMesh.index, notes };
  }
  if (skeletal) {
    notes.push("SkeletalMesh tespit edildi - tam serilestirme ayri tur (faz 3b)");
    return { kind: "skeletalmesh", exportName: skeletal.name, exportIndex: skeletal.index, notes };
  }
  return { kind: "none", notes };
}

export interface MeshParseOptions {
  exportIndex?: number; // StaticMesh export secimi (varsayilan: ilk StaticMesh)
  newFormat?: boolean; // format zorlamasi (4.21-4.23 belirsizligi icin)
}

/**
 * StaticMesh render data tam cozumu.
 * @param asset .uasset buffer
 * @param uexp kardes .uexp buffer (null olabilir; cooked'ta gereklidir)
 * @param fileName yalnizca notlar icin
 */
export function parseUassetMesh(
  asset: Buffer,
  uexp: Buffer | null,
  fileName: string,
  deepExports: UassetExportEntry[],
  opts: MeshParseOptions = {},
): MeshParseResult | null {
  const notes: string[] = [];
  // cooked: export verisi .uexp'e tasanbilir -> birlesik akis (UAssetAPI yonetimi)
  const buf = uexp ? Buffer.concat([asset, uexp]) : asset;
  const opened = openUassetStructures(buf);
  if (!opened) return null;
  notes.push(...opened.notes);
  const summary = opened.summary;

  const skeletal = deepExports.find((e) => SKELETAL_EXPORT_CLASSES.has(e.className));
  if (skeletal) {
    notes.push(`SkeletalMesh export "${skeletal.name}" tespit edildi (serilestirme faz 3b - su an yalnizca StaticMesh)`);
  }

  let target: UassetExportEntry | undefined;
  if (opts.exportIndex !== undefined) {
    target = deepExports[opts.exportIndex];
  } else {
    target = deepExports.find((e) => MESH_EXPORT_CLASSES.has(e.className));
  }
  if (!target) {
    notes.push("StaticMesh export bulunamadi");
    return null;
  }
  if (target.className !== "StaticMesh") {
    notes.push(`export "${target.name}" StaticMesh degil (${target.className})`);
    return null;
  }
  if (target.dataPos === undefined) {
    notes.push("export property yuruyusu tamamlanmadi (dataPos yok) - .uexp eksik olabilir");
    return { ...emptyResult(target.name, summary.engineVersion), notes, error: "property yuruyusu tamamlanmadi" };
  }

  const gates = buildVersionGates(summary);
  notes.push(
    `surum esikleri: UE${gates.isUE5 ? `5 (v${summary.ue5})` : `4 (v${summary.ue4}, release${gates.rel4 >= 0 ? ` 4.${gates.rel4}` : "?"})`}` +
      `, yeniFormat=${gates.useNewCookedFormat}, renderVer=${gates.renderVer}`,
  );

  // format belirsizligi (ue4 == 517): newFormat bayragi ya da varsayilan
  const newFormat = opts.newFormat ?? gates.useNewCookedFormat;

  const r = new MeshReader(buf, target.dataPos, buf.length, opened.names, notes);

  // --- UStaticMesh post-props onlu (CUE4Parse UStaticMesh.Deserialize birebir) ---
  // 1) strip bayraklari (ue4 >= 130); cooked'ta editor verisi stripped (bit0)
  const meshStrip = readStripFlags(r, gates.ue4);
  // 2) bCooked bool (ue4 >= STATIC_MESH_REFACTOR 201; pratikte her zaman)
  const bCooked = gates.ue4 >= VER_STATIC_MESH_REFACTOR || gates.isUE5 ? r.boolean() : null;
  if (bCooked === null) {
    r.fail("bCooked bayragi okunamadi");
  }
  // 3) eski UE4 surumlerinde editor bounds blok (cooked'ta editor stripped -> yok)
  if ((meshStrip.global & 1) === 0 && gates.ue4 < VER_STATIC_MESH_REFACTOR && !gates.isUE5) {
    r.boxSphereBounds(gates.lwc); // eski paketler icin bounds atlama (float/double)
  }
  // 4) BodySetup FPackageIndex
  r.i32();
  // 5) NavCollision FPackageIndex (ue4 >= 216)
  if (gates.ue4 >= VER_STATIC_MESH_STORE_NAV_COLLISION || gates.isUE5) {
    r.i32();
  }
  // 6) thumbnail + HighResSourceMesh: editor-only (cooked'ta stripped -> yok)
  // 7) LightingGuid FGuid 16B (UE3 INTEGRATED_LIGHTMASS sonrasi - her zaman)
  r.skip(16);
  // 8) Sockets: FPackageIndex dizisi (ue4 > STATIC_MESH_SOCKETS 133)
  if (gates.ue4 > 133 || gates.isUE5) {
    const sockets = r.arrayN(256, "socketlar", (i) => {
      const v = r.i32();
      return v === null ? null : v;
    });
    if (sockets === null) {
      return {
        ...emptyResult(target.name, summary.engineVersion),
        notes,
        error: "socket listesi okunamadi",
      };
    }
    void sockets;
  }
  // (UE3 yollari n/a; IsFilterEditorOnly=false durumunda durus - cooked devam)

  const lods = bCooked ? parseRenderData(r, summary, gates, newFormat) : null;
  if (!lods || r.failed) {
    return {
      ...emptyResult(target.name, summary.engineVersion),
      notes,
      error: r.failed ? "render data yuruyusu basarisiz" : bCooked === false ? "bCooked=false (editor mesh) - render data yok" : "render data cozulemedi",
    };
  }

  const totalVertices = lods.reduce((a, l) => a + l.vertexCount, 0);
  const totalTriangles = lods.reduce((a, l) => a + l.triangleCount, 0);
  if (lods.length > 0) {
    notes.push(
      `LOD ozeti: ${lods.map((l) => `L${l.lodIndex}:${l.vertexCount}v/${l.triangleCount}t/${l.sectionCount}s`).join(", ")}`,
    );
  }
  void fileName;

  return {
    ok: true,
    engineVersion: summary.engineVersion,
    exportName: target.name,
    className: target.className,
    lodCount: lods.length,
    lods,
    totalVertices,
    totalTriangles,
    complete: lods.length > 0 && lods.some((l) => l.vertexCount > 0),
    notes,
  };
}

function emptyResult(exportName: string, engineVersion: string): Omit<MeshParseResult, "notes" | "error"> {
  return {
    ok: false,
    engineVersion,
    exportName,
    className: "StaticMesh",
    lodCount: 0,
    lods: [],
    totalVertices: 0,
    totalTriangles: 0,
    complete: false,
  };
}

// ---------------------------------------------------------------------------
// GLB (binary glTF 2.0) yazici - sifir bagimlilik. Her LOD bir node/mesh;
// bolumler primitive (material index bagli). POSITION + NORMAL + TEXCOORD_0 +
// indices. Accessor min/max glTF zorunlulugu: POSITION icin hesaplanir.
// ---------------------------------------------------------------------------

const GLB_MAX_VERTICES = 4_000_000;

export function meshToGlb(result: MeshParseResult, lodFilter?: number): Buffer | null {
  const lods = lodFilter !== undefined ? result.lods.filter((l) => l.lodIndex === lodFilter) : result.lods;
  const usable = lods.filter((l) => l.vertexCount > 0 && l.indices.length >= 3);
  if (usable.length === 0) return null;
  const totalVerts = usable.reduce((a, l) => a + l.vertexCount, 0);
  if (totalVerts > GLB_MAX_VERTICES) return null;

  // --- bin chunk olusturma ---
  const binChunks: Buffer[] = [];
  const bufferViews: Record<string, unknown>[] = [];
  const accessors: Record<string, unknown>[] = [];

  const pushView = (data: Buffer, target?: number): number => {
    // 4-bayt hiza getir
    const pad = (4 - (data.length % 4)) % 4;
    const padded = pad > 0 ? Buffer.concat([data, Buffer.alloc(pad)]) : data;
    const offset = binChunks.reduce((a, b) => a + b.length, 0);
    binChunks.push(padded);
    const view: Record<string, unknown> = { buffer: 0, byteOffset: offset, byteLength: data.length };
    if (target) view.target = target;
    bufferViews.push(view);
    return bufferViews.length - 1;
  };

  const pushAccessor = (
    view: number,
    componentType: number,
    count: number,
    type: string,
    minMax?: { min: number[]; max: number[] },
  ): number => {
    const acc: Record<string, unknown> = { bufferView: view, componentType, count, type };
    if (minMax) {
      acc.min = minMax.min;
      acc.max = minMax.max;
    }
    accessors.push(acc);
    return accessors.length - 1;
  };

  interface PrimitiveJson {
    attributes: Record<string, number>;
    indices: number;
    material: number;
    mode: number;
  }
  const meshes: { name: string; primitives: PrimitiveJson[] }[] = [];
  const materials: Record<string, unknown>[] = [];
  const nodes: Record<string, unknown>[] = [];
  let materialCount = 0;

  for (const lod of usable) {
    const posBuf = Buffer.from(lod.positions.buffer, lod.positions.byteOffset, lod.positions.byteLength);
    const min = [Infinity, Infinity, Infinity];
    const max = [-Infinity, -Infinity, -Infinity];
    for (let i = 0; i < lod.vertexCount; i++) {
      for (let c = 0; c < 3; c++) {
        const v = lod.positions[i * 3 + c];
        if (v < min[c]) min[c] = v;
        if (v > max[c]) max[c] = v;
      }
    }
    const posView = pushView(posBuf, 34962); // ARRAY_BUFFER
    const posAcc = pushAccessor(posView, 5126, lod.vertexCount, "VEC3", { min, max });

    const attributes: Record<string, number> = { POSITION: posAcc };
    if (lod.normals.length === lod.vertexCount * 3) {
      const nrmView = pushView(Buffer.from(lod.normals.buffer, lod.normals.byteOffset, lod.normals.byteLength), 34962);
      attributes.NORMAL = pushAccessor(nrmView, 5126, lod.vertexCount, "VEC3");
    }
    if (lod.uvs.length === lod.vertexCount * 2) {
      const uvView = pushView(Buffer.from(lod.uvs.buffer, lod.uvs.byteOffset, lod.uvs.byteLength), 34962);
      attributes.TEXCOORD_0 = pushAccessor(uvView, 5126, lod.vertexCount, "VEC2");
    }

    const idxComponent = lod.indices32 ? 5125 : 5123; // u32 / u16
    let idxData: Buffer;
    if (lod.indices32) {
      idxData = Buffer.alloc(lod.indices.length * 4);
      for (let i = 0; i < lod.indices.length; i++) idxData.writeUInt32LE(lod.indices[i], i * 4);
    } else {
      idxData = Buffer.alloc(lod.indices.length * 2);
      for (let i = 0; i < lod.indices.length; i++) idxData.writeUInt16LE(lod.indices[i] & 0xffff, i * 2);
    }
    const idxView = pushView(idxData, 34963); // ELEMENT_ARRAY_BUFFER
    const idxAcc = pushAccessor(idxView, idxComponent, lod.indices.length, "SCALAR");

    const primitives: PrimitiveJson[] = [];
    const secList = lod.sections.length > 0 ? lod.sections : [{ materialIndex: 0, firstIndex: 0, numTriangles: Math.floor(lod.indices.length / 3) }];
    for (const sec of secList) {
      if (sec.numTriangles <= 0) continue;
      const mi = Math.max(0, sec.materialIndex);
      while (materials.length <= mi) {
        materials.push({
          name: `Material_${materials.length}`,
          pbrMetallicRoughness: { baseColorFactor: [0.72, 0.73, 0.75, 1], metallicFactor: 0.1, roughnessFactor: 0.75 },
          doubleSided: true,
        });
      }
      materialCount = Math.max(materialCount, mi + 1);
      primitives.push({
        attributes,
        indices: idxAcc,
        material: mi,
        mode: 4, // TRIANGLES
      });
    }
    if (primitives.length === 0) continue;
    const meshIdx = meshes.length;
    meshes.push({ name: `${result.exportName}_LOD${lod.lodIndex}`, primitives });
    nodes.push({ mesh: meshIdx, name: `LOD${lod.lodIndex}` });
  }

  if (meshes.length === 0) return null;

  const gltf = {
    asset: { version: "2.0", generator: "DumperPro Online - UE StaticMesh export" },
    scene: 0,
    scenes: [{ nodes: nodes.map((_, i) => i) }],
    nodes,
    meshes,
    materials: materials.slice(0, Math.max(1, materialCount)),
    accessors,
    bufferViews,
    buffers: [{ byteLength: binChunks.reduce((a, b) => a + b.length, 0) }],
  };

  const jsonBuf = Buffer.from(JSON.stringify(gltf), "utf8");
  const jsonPad = (4 - (jsonBuf.length % 4)) % 4;
  const jsonPadded = jsonPad > 0 ? Buffer.concat([jsonBuf, Buffer.alloc(jsonPad, 0x20)]) : jsonBuf;
  const binBuf = Buffer.concat(binChunks);
  const binPad = (4 - (binBuf.length % 4)) % 4;
  const binPadded = binPad > 0 ? Buffer.concat([binBuf, Buffer.alloc(binPad)]) : binBuf;

  const total = 12 + 8 + jsonPadded.length + 8 + binPadded.length;
  const glb = Buffer.alloc(total);
  glb.writeUInt32LE(0x46546c67, 0); // magic "glTF"
  glb.writeUInt32LE(2, 4); // version
  glb.writeUInt32LE(total, 8); // length
  glb.writeUInt32LE(jsonPadded.length, 12);
  glb.writeUInt32LE(0x4e4f534a, 16); // "JSON"
  jsonPadded.copy(glb, 20);
  const binOffset = 20 + jsonPadded.length;
  glb.writeUInt32LE(binPadded.length, binOffset);
  glb.writeUInt32LE(0x004e4942, binOffset + 4); // "BIN\0"
  binPadded.copy(glb, binOffset + 8);
  return glb;
}

// ---------------------------------------------------------------------------
// OBJ yazici - Wavefront metin formati (v/vt/vn + f v/vt/vn, 1-tabanli)
// ---------------------------------------------------------------------------

export function meshToObj(result: MeshParseResult, lodFilter?: number): string | null {
  const lods = lodFilter !== undefined ? result.lods.filter((l) => l.lodIndex === lodFilter) : result.lods;
  const usable = lods.filter((l) => l.vertexCount > 0 && l.indices.length >= 3);
  if (usable.length === 0) return null;
  const lines: string[] = [];
  lines.push("# DumperPro Online - UE StaticMesh OBJ disa aktarim");
  lines.push(`# kaynak: ${result.exportName} (${result.engineVersion})`);
  for (const lod of usable) {
    lines.push(`o ${result.exportName}_LOD${lod.lodIndex}`);
    for (let i = 0; i < lod.vertexCount; i++) {
      lines.push(`v ${lod.positions[i * 3].toFixed(6)} ${lod.positions[i * 3 + 1].toFixed(6)} ${lod.positions[i * 3 + 2].toFixed(6)}`);
    }
    for (let i = 0; i < lod.vertexCount; i++) {
      if (lod.uvs.length === lod.vertexCount * 2) {
        lines.push(`vt ${lod.uvs[i * 2].toFixed(6)} ${lod.uvs[i * 2 + 1].toFixed(6)}`);
      } else {
        lines.push("vt 0 0");
      }
    }
    for (let i = 0; i < lod.vertexCount; i++) {
      if (lod.normals.length === lod.vertexCount * 3) {
        lines.push(`vn ${lod.normals[i * 3].toFixed(4)} ${lod.normals[i * 3 + 1].toFixed(4)} ${lod.normals[i * 3 + 2].toFixed(4)}`);
      } else {
        lines.push("vn 0 0 1");
      }
    }
    const secList = lod.sections.length > 0 ? lod.sections : [{ firstIndex: 0, numTriangles: Math.floor(lod.indices.length / 3), materialIndex: 0 }];
    for (let s = 0; s < secList.length; s++) {
      const sec = secList[s];
      if (sec.numTriangles <= 0) continue;
      lines.push(`g ${result.exportName}_LOD${lod.lodIndex}_S${s}`);
      lines.push(`usemtl Material_${Math.max(0, sec.materialIndex)}`);
      for (let t = 0; t < sec.numTriangles; t++) {
        const i0 = lod.indices[sec.firstIndex + t * 3];
        const i1 = lod.indices[sec.firstIndex + t * 3 + 1];
        const i2 = lod.indices[sec.firstIndex + t * 3 + 2];
        // OBJ 1-tabanli; v/vt/vn ayni indeksle
        lines.push(`f ${i0 + 1}/${i0 + 1}/${i0 + 1} ${i1 + 1}/${i1 + 1}/${i1 + 1} ${i2 + 1}/${i2 + 1}/${i2 + 1}`);
      }
    }
  }
  return lines.join("\n") + "\n";
}
