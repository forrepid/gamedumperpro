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
// sapmada durust not + kisim parse. SkeletalMesh tam serilestirme FAZ 3B ile
// (0.7.5) eklendi: parseSkeletalRenderData + skin weights + GLB skin (asagida).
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
import type { UassetExportEntry, UassetPropNode } from "./types";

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
const UE5REL_ADD_CLOTH_MAPPING_LOD_BIAS = 15; // cloth mapping LOD bias alanı (tum UE5)

// --- faz 3b: SkeletalMesh serilestirme esikleri (0.7.5) ----------------------
// Kaynak dogrulamasi (kod kopyalamasi YOK; format davranisi referans):
//   FabianFG/CUE4Parse: UE4/Assets/Exports/SkeletalMesh/USkeletalMesh.cs,
//   FStaticLODModel.cs (SerializeRenderItem / SerializeRenderItem_Legacy /
//   SerializeStreamedData / SerializeAvailabilityInfo), FSkelMeshSection.cs,
//   FSkinWeightVertexBuffer.cs, FSkinWeightInfo.cs, FMultisizeIndexContainer.cs,
//   FReferenceSkeleton.cs, FMeshBoneInfo.cs, FSkeletalMaterial.cs,
//   FMeshToMeshVertData.cs, FClothingSectionData.cs, FSkeletalMeshVertexClothBuffer.cs,
//   FMorphTargetVertexInfoBuffers.cs, FSkeletalMeshAttributeVertexBuffer.cs,
//   FSkeletalMeshHalfEdgeBuffer.cs, FRuntimeSkinWeightProfileData.cs,
//   FSkinWeightProfilesData.cs + Versions/* (surum esikleri birebir)

// EUnrealEngineObjectUE4Version (ObjectVersion.cs birebir)
const VER_KEEP_SKEL_MESH_INDEX_DATA = 283; // multisize index: bOldNeedsCPUAccess kalkti
const VER_REFERENCE_SKELETON_REFACTOR = 310; // name->index map + FColor kaldirildi
const VER_FIXUP_ROOTBONE_PARENT = 312;
const VER_STORE_BONE_EXPORT_NAMES = 370; // editor-only export names
const VER_SKINWEIGHT_PROFILE_LAYOUT_CHANGES = 519; // FSkinWeightProfileData yeni duzen

// FSkeletalMeshCustomVersion (GUID D78A4A00-...; CUE4Parse Get() dususleri birebir)
const GUID_SKELETAL_MESH_CUSTOM: [number, number, number, number] = [0xd78a4a00, 0xe8584697, 0xbaa819b5, 0x487d46b4];
const SKEL_COMBINE_SECTION_WITH_CHUNK = 1;
const SKEL_USE_SHARED_COLOR_BUFFER_FORMAT = 6;
const SKEL_USE_SEPARATE_SKIN_WEIGHT_BUFFER = 7;
const SKEL_COMPACT_CLOTH_VERTEX_BUFFER = 10;
const SKEL_SPLIT_MODEL_AND_RENDER_DATA = 12; // 4.19+: FSkeletalMeshRenderData yolu

// FAnimObjectVersion (GUID AF43A65D-...)
const GUID_ANIM_OBJECT: [number, number, number, number] = [0xaf43a65d, 0x7fd34947, 0x98733e8e, 0xd9c1bb05];
const ANIM_INCREASE_BONE_INDEX_LIMIT_PER_CHUNK = 4;
const ANIM_UNLIMITED_BONE_INFLUENCES = 5; // 4.26+: yeni skin weight formati

// FUE5MainStreamObjectVersion (GUID 697DD581-...)
const GUID_UE5_MAIN_STREAM: [number, number, number, number] = [0x697dd581, 0xe64f41ab, 0xaa4a51ec, 0xbeb7b628];
const UE5MAIN_SKELMESH_SECTION_VIS_RT = 54; // bVisibleInRayTracing bool (5.0+)
const UE5MAIN_INCREASED_SKIN_WEIGHT_PRECISION = 90; // bUse16BitBoneWeight (5.2+)
const UE5MAIN_SKELETAL_VERTEX_ATTRIBUTES = 113; // vertex attribute map (5.3+)
const UE5MAIN_UNIFIED_BONE_MAP = 123; // packed MaxBoneInfluences (5.8+)

// FFortniteMainBranchObjectVersion (GUID 601D1886-...)
const GUID_FORTNITE_MAIN: [number, number, number, number] = [0x601d1886, 0xac644f84, 0xaa16d3de, 0x0deac7d6];
const FORT_ALLOW_SKELETAL_REDUCE_BASE_LOD = 22; // editor reduce blok strip bayragi
const FORT_SKELETAL_HALF_EDGE_DATA = 134; // half edge buffer (5.4+)
const FORT_MESH_MATERIAL_SLOT_OVERLAY = 196; // overlay material (yalnizca custom ver)

// FReleaseObjectVersion (GUID 9C54D522-...)
const GUID_RELEASE_OBJECT: [number, number, number, number] = [0x9c54d522, 0xa8264fbe, 0x94210746, 0x61b482d0];
const REL_ADD_SKELETAL_MESH_SECTION_DISABLE = 12; // bDisabled bool (4.19+)

// FRecomputeTangentCustomVersion (GUID 5579F886-...)
const GUID_RECOMPUTE_TANGENT: [number, number, number, number] = [0x5579f886, 0x933a4c1f, 0x83ba087b, 0x6361b92f];
const RECOMPUTE_RUNTIME = 1; // bRecomputeTangent bool (4.12+)
const RECOMPUTE_VERTEX_COLOR_MASK = 2; // mask channel byte (4.26+)

// FCoreObjectVersion (GUID 375EC13C-...)
const GUID_CORE_OBJECT: [number, number, number, number] = [0x375ec13c, 0x06e448fb, 0xb50084f0, 0x262a717e];
const CORE_SKELETAL_MATERIAL_EDITOR_DATA_STRIPPING = 3; // imported slot name bool (4.25+)

// FUE5SpecialProjectStreamObjectVersion (GUID 59DA5D52-...)
const GUID_UE5_SPECIAL_PROJECT: [number, number, number, number] = [0x59da5d52, 0x12324948, 0xb8785978, 0x70b8e98b];
const SPECIAL_MORPH_TARGET_RENDER_DATA = 7; // morph vertex info buffers (tum UE5 dusus)

const CAP_MAX_BONES = 16384;
const CAP_MAX_MATERIALS = 256;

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
  // faz 3b (SkeletalMesh): chunk bilgisi section'a tasinmis (4.13+ CombineSectionWithChunk)
  baseVertexIndex?: number;
  boneMap?: number[]; // section yerel -> ref-skeleton bone index
  numSectionVertices?: number;
  maxBoneInfluences?: number;
  bDisabled?: boolean;
  bRecomputeTangent?: boolean;
  hasCloth?: boolean;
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
  // faz 3b (SkeletalMesh): skin agirliklari - joint ref-skeleton index (BoneMap
  // uzerinden cozulmus), vertex basina 4 slot (agirliklar 0..1 normalize)
  influences?: SkinInfluences;
  requiredBones?: number[];
  activeBoneIndices?: number[];
}

export interface SkinInfluences {
  joints: Uint16Array; // 4*N
  weights: Float32Array; // 4*N (0..1)
}

export interface MeshBoneInfoX {
  name: string;
  parentIndex: number; // -1 = kok
}

export interface MeshBonePoseX {
  rotation: [number, number, number, number]; // quaternion x,y,z,w
  translation: [number, number, number];
  scale: [number, number, number];
}

export interface MeshMaterialSlotInfo {
  name: string | null;
  importedName: string | null;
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
  // faz 3b (SkeletalMesh): ref-skeleton + materyal slotlari + bounds
  kind?: "staticmesh" | "skeletalmesh";
  bones?: MeshBoneInfoX[];
  bonePoses?: MeshBonePoseX[];
  materials?: MeshMaterialSlotInfo[];
  bounds?: { origin: [number, number, number]; extent: [number, number, number]; radius: number };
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

  i16(): number | null {
    if (this.p + 2 > this.end) return null;
    const v = this.buf.readInt16LE(this.p);
    this.p += 2;
    return v;
  }

  u16(): number | null {
    if (this.p + 2 > this.end) return null;
    const v = this.buf.readUInt16LE(this.p);
    this.p += 2;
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
  // faz 3b (SkeletalMesh):
  skelCustom: number; // FSkeletalMeshCustomVersion
  animVer: number; // FAnimObjectVersion
  ue5MainVer: number; // FUE5MainStreamObjectVersion
  fortniteVer: number; // FFortniteMainBranchObjectVersion
  releaseObjVer: number; // FReleaseObjectVersion
  recomputeVer: number; // FRecomputeTangentCustomVersion
  coreVer: number; // FCoreObjectVersion
  specialVer: number; // FUE5SpecialProjectStreamObjectVersion
  useNewSkelCookedFormat: boolean; // "SkeletalMesh.UseNewCookedFormat" (4.24+)
  filterEditorOnly: boolean; // PACKAGE_FilterEditorOnly (cooked paketlerde true)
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

  // --- faz 3b: SkeletalMesh surum esikleri (custom version once; CUE4Parse Get() dususu) ---
  const skelCustomRaw = lookupCustomVersion(summary, GUID_SKELETAL_MESH_CUSTOM);
  const skelCustom = skelCustomRaw !== null ? skelCustomRaw : (() => {
    if (isUE5) return 18; // RemoveEnableClothLOD (LatestVersion)
    if (rel4 < 0) return 0;
    if (rel4 < 13) return 0; // Before
    if (rel4 < 14) return 4; // SaveNumVertices
    if (rel4 < 15) return 5; // RegenerateClothingShadowFlags
    if (rel4 < 16) return 7; // UseSeparateSkinWeightBuffer
    if (rel4 < 18) return 9; // CachedClothInverseMasses
    if (rel4 < 19) return 10; // CompactClothVertexBuffer
    if (rel4 < 20) return 15; // DeprecateSectionDisabledFlag
    if (rel4 < 23) return 16; // SectionIgnoreByReduceAdded
    if (rel4 < 26) return 17; // SkinWeightProfiles
    return 18; // RemoveEnableClothLOD
  })();

  const animRaw = lookupCustomVersion(summary, GUID_ANIM_OBJECT);
  const animVer = animRaw !== null ? animRaw : (() => {
    if (isUE5) return 15; // LatestVersion (GroomBindingSerialization)
    if (rel4 < 0) return 0;
    if (rel4 < 21) return 0;
    if (rel4 < 25) return 2; // StoreMarkerNamesOnSkeleton
    if (rel4 < 26) return 7; // NotifyAndSyncMarkerGuids
    return 15; // LatestVersion
  })();

  const ue5MainRaw = lookupCustomVersion(summary, GUID_UE5_MAIN_STREAM);
  const ue5MainVer = ue5MainRaw !== null ? ue5MainRaw : (() => {
    if (ue5 === undefined) return 0; // UE4 -> Before
    if (ue5 < UE5_1) return 59; // 5.0 -> TextureDoScaleMipsForAlphaCoverage
    if (ue5 < 1010) return 88; // 5.1 -> WorldPartitionActorDescActorAndClassPaths
    if (ue5 < 1012) return 104; // 5.2 -> RigVMGeneratedClass
    if (ue5 < 1013) return 118; // 5.3 -> ClothCollectionSingleLodSchema
    if (ue5 < UE5_6) return 119; // 5.4/5.5 -> VisualLoggerAddedSeparateWorldTime
    if (ue5 < 1020) return 121; // 5.6/5.7 -> RuntimeVirtualTextureMaterialValidation
    return 123; // 5.8+ -> SkeletalMeshUnifiedBoneMap+
  })();

  const fortRaw = lookupCustomVersion(summary, GUID_FORTNITE_MAIN);
  const fortniteVer = fortRaw !== null ? fortRaw : (() => {
    if (ue5 !== undefined) {
      if (ue5 < UE5_1) return 59; // 5.0 -> GravityOverrideDefinedInWorldSpace
      if (ue5 < 1010) return 80; // 5.1 -> WorldPartitionHLODActorDescSerializeStats
      if (ue5 < 1012) return 83; // 5.2 -> WorldPartitionHLODActorUseSourceCellGuid
      if (ue5 < 1013) return 111; // 5.3 -> WaterBodyStaticMeshFixup
      if (ue5 < UE5_6) return 134; // 5.4/5.5 -> SkeletalHalfEdgeData+
      return 207; // 5.6+ -> PCGChangedSurfaceSamplerDefaultGridCreationMode+
    }
    if (rel4 < 0) return 0;
    if (rel4 < 20) return 0;
    if (rel4 < 21) return 12; // CachedMaterialQualityNodeUsage
    if (rel4 < 22) return 17; // FoliageLazyObjPtrToSoftObjPtr
    if (rel4 < 23) return 25; // FortHUDElementNowRequiresTag
    if (rel4 < 24) return 27; // SupportVirtualBoneInRetargeting
    if (rel4 < 26) return 31; // AnimLayerGuidConformation
    if (rel4 < 27) return 43; // ChaosSolverPropertiesMoved
    return 47; // 4.27 -> RemoveLandscapeWaterInfo
  })();

  const relObjRaw = lookupCustomVersion(summary, GUID_RELEASE_OBJECT);
  const releaseObjVer = relObjRaw !== null ? relObjRaw : (() => {
    if (isUE5) return 46; // LatestVersion (>= WeightFMeshToMeshVertData)
    if (rel4 < 0) return 0;
    if (rel4 < 19) return 10; // RenameNoTwistToAllowTwistInTwoBoneIK
    if (rel4 < 20) return 12; // AddSkeletalMeshSectionDisable
    if (rel4 < 21) return 17; // MeshDescriptionNewSerialization
    return 23; // 4.21+ -> TrailNodeBlendVariableNameChange+
  })();

  const recompRaw = lookupCustomVersion(summary, GUID_RECOMPUTE_TANGENT);
  const recomputeVer = recompRaw !== null ? recompRaw : (() => {
    if (isUE5) return 2;
    if (rel4 < 0) return 0;
    if (rel4 < 12) return 0;
    if (rel4 < 26) return 1; // RuntimeRecomputeTangent
    return 2; // RecomputeTangentVertexColorMask
  })();

  const coreRaw = lookupCustomVersion(summary, GUID_CORE_OBJECT);
  const coreVer = coreRaw !== null ? coreRaw : (() => {
    if (isUE5) return 6; // LatestVersion
    if (rel4 < 0) return 0;
    if (rel4 < 12) return 0;
    if (rel4 < 15) return 1; // MaterialInputNativeSerialize
    if (rel4 < 22) return 2; // EnumProperties
    if (rel4 < 25) return 2; // EnumProperties (4.22-4.24)
    return 3; // SkeletalMaterialEditorDataStripping
  })();

  const specRaw = lookupCustomVersion(summary, GUID_UE5_SPECIAL_PROJECT);
  const specialVer = specRaw !== null ? specRaw : (() => {
    if (ue5 === undefined) return 0;
    if (ue5 < UE5_6) return 8; // 5.0-5.5 -> StripMorphTargetSourceDataForCookedBuilds
    return 9; // 5.6+ LatestVersion
  })();

  // "SkeletalMesh.UseNewCookedFormat" (VersionContainer.cs: Game >= GAME_UE4_24)
  const useNewSkelCookedFormat = isUE5 || rel4 >= 24;

  // PACKAGE_FilterEditorOnly (cooked paketlerde true; editor-only veriler kesilir)
  const filterEditorOnly = (summary.packageFlags & 0x80000000) !== 0;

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
    skelCustom,
    animVer,
    ue5MainVer,
    fortniteVer,
    releaseObjVer,
    recomputeVer,
    coreVer,
    specialVer,
    useNewSkelCookedFormat,
    filterEditorOnly,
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

// ===========================================================================
// faz 3b: SkeletalMesh (FSkeletalMeshRenderData) tam serilestirme (0.7.5)
// CUE4Parse davranisi referans; kod kopyalamasi YOK.
// ===========================================================================

const MESHTOMESH_STRIDE = (lwc: boolean): number => (lwc ? 112 : 64); // 3xFVector4(FReal) + short[4] + f32 + u32

function skipFixedArray(r: MeshReader, elementSize: number, label: string): boolean {
  const n = r.i32();
  if (n === null || n < 0 || n > 16_000_000) {
    r.fail(`${label}: sabit dizi sayisi sahicilik disi (${n})`);
    return false;
  }
  const need = n * elementSize;
  if (need > CAP_MAX_BULK_BYTES) {
    r.fail(`${label}: sabit dizi kepenk asti (${need} B)`);
    return false;
  }
  if (!r.skip(need)) {
    r.fail(`${label}: sabit dizi kesik (${need} B)`);
    return false;
  }
  return true;
}

function skipNameMap(r: MeshReader, label: string): boolean {
  const n = r.i32();
  if (n === null || n < 0 || n > CAP_MAX_BONES) {
    r.fail(`${label}: map sayisi sahicilik disi (${n})`);
    return false;
  }
  if (!r.skip(n * 12)) {
    r.fail(`${label}: map icerigi kesik (${n * 12} B)`);
    return false;
  }
  return true;
}

// --- FSkeletalMaterial (raw; CUE4Parse FSkeletalMaterial.cs birebir) ---------

function parseSkeletalMaterial(r: MeshReader, gates: MeshVersionGates): MeshMaterialSlotInfo | null {
  const materialInterface = r.i32();
  if (materialInterface === null) {
    r.fail("materyal slotu kesik (MaterialInterface)");
    return null;
  }
  const out: MeshMaterialSlotInfo = { name: null, importedName: null };
  if (gates.editorVer >= EDITOR_REFACTOR_MESH_EDITOR_MATERIALS) {
    out.name = r.fname();
    // cooked (FilterEditorOnly) paketlerde imported slot adi genellikle yazilmaz;
    // CoreObjectVer >= SkeletalMaterialEditorDataStripping (4.25+): bayrak okunur
    let serializeImported = false;
    if (gates.coreVer >= CORE_SKELETAL_MATERIAL_EDITOR_DATA_STRIPPING) {
      serializeImported = r.boolean() ?? false;
    }
    if (serializeImported) {
      out.importedName = r.fname();
    }
  } else {
    // eski format: bCastShadow bool (ue4 >= 302) + bRecomputeTangent (4.12+)
    if (gates.ue4 >= 302 && !gates.isUE5) r.skip(4);
    if (gates.recomputeVer >= RECOMPUTE_RUNTIME) r.boolean();
  }
  if (gates.renderVer >= RENDER_TEXSTREAM_UVCHANNEL_DATA) {
    // FMeshUVChannelInfo: 2 bool + 4 f32
    if (r.boolean() === null || r.boolean() === null || !r.skip(16)) {
      r.fail("materyal slotu UVChannelData kesik");
      return null;
    }
  }
  if (gates.fortniteVer >= FORT_MESH_MATERIAL_SLOT_OVERLAY) {
    if (r.i32() === null) {
      r.fail("materyal slotu overlay material kesik");
      return null;
    }
  }
  return out;
}

// --- FReferenceSkeleton (CUE4Parse FReferenceSkeleton.cs + FMeshBoneInfo.cs) -

function parseReferenceSkeleton(
  r: MeshReader,
  gates: MeshVersionGates,
): { bones: MeshBoneInfoX[]; poses: MeshBonePoseX[] } | null {
  const bones = r.arrayN(CAP_MAX_BONES, "ref-skeleton kemikleri", () => {
    const name = r.fname();
    const parentIndex = r.i32();
    if (name === null || parentIndex === null) return null;
    // [UE3.SKELMESH_DRAWSKELTREEMANAGER, REFERENCE_SKELETON_REFACTOR): BoneColor
    if (gates.ue4 >= 155 && gates.ue4 < VER_REFERENCE_SKELETON_REFACTOR && !gates.isUE5) r.skip(4);
    // STORE_BONE_EXPORT_NAMES (4.16+): editor paketlerde export names (cooked'ta yok)
    if ((gates.ue4 >= VER_STORE_BONE_EXPORT_NAMES || gates.isUE5) && gates.ue4 > 0) {
      if (!gates.filterEditorOnly) {
        const len = r.i32();
        if (len === null || len < 0 || len > 4096 || !r.skip(len + (len > 0 ? 1 : 0))) {
          r.fail("kemik export adi kesik");
          return null;
        }
      }
    }
    return { name, parentIndex };
  });
  if (!bones) return null;

  const poses = r.arrayN(CAP_MAX_BONES, "ref-skeleton pozlari", (): MeshBonePoseX | null => {
    // FTransform: FQuat(4xFReal) + FVector(3xFReal) + FVector(3xFReal)
    const qx = r.freal(gates.lwc);
    const qy = r.freal(gates.lwc);
    const qz = r.freal(gates.lwc);
    const qw = r.freal(gates.lwc);
    const tx = r.freal(gates.lwc);
    const ty = r.freal(gates.lwc);
    const tz = r.freal(gates.lwc);
    const sx = r.freal(gates.lwc);
    const sy = r.freal(gates.lwc);
    const sz = r.freal(gates.lwc);
    if (qx === null || qy === null || qz === null || qw === null || tx === null || ty === null || tz === null || sx === null || sy === null || sz === null) {
      return null;
    }
    return {
      rotation: [qx, qy, qz, qw],
      translation: [tx, ty, tz],
      scale: [sx, sy, sz],
    };
  });
  if (!poses) {
    r.fail("ref-skeleton pozlari kesik");
    return null;
  }
  if (bones.length !== poses.length) {
    r.fail(`kemik/poz sayisi uyusmuyor (${bones.length} != ${poses.length})`);
    return null;
  }

  // name->index map (REFERENCE_SKELETON_REFACTOR 310+)
  if (gates.ue4 >= VER_REFERENCE_SKELETON_REFACTOR || gates.isUE5) {
    if (!skipNameMap(r, "kemik isim map")) return null;
  }
  void VER_FIXUP_ROOTBONE_PARENT; // < 312: kok bone parent -1 duzeltmesi (veri duzeyi)
  return { bones, poses };
}

// --- FSkelMeshSection.SerializeRenderItem (CUE4Parse birebir) ----------------

function parseSkelSectionRenderItem(r: MeshReader, gates: MeshVersionGates): MeshSectionInfo | null {
  const strip = readStripFlags(r, gates.ue4);
  const materialIndex = r.i16();
  const firstIndex = r.i32();
  const numTriangles = r.i32();
  if (materialIndex === null || firstIndex === null || numTriangles === null) {
    r.fail("skeletal bolum alanlari kesik (mat/first/tris)");
    return null;
  }
  const sec: MeshSectionInfo = {
    materialIndex,
    firstIndex,
    numTriangles,
    minVertexIndex: 0,
    maxVertexIndex: 0,
    bEnableCollision: false,
    bCastShadow: true,
  };
  if (gates.recomputeVer >= RECOMPUTE_RUNTIME) {
    sec.bRecomputeTangent = r.boolean() ?? false;
  }
  if (gates.recomputeVer >= RECOMPUTE_VERTEX_COLOR_MASK) {
    r.u8(); // RecomputeTangentsVertexMaskChannel
  }
  sec.bCastShadow = gates.editorVer < EDITOR_REFACTOR_MESH_EDITOR_MATERIALS ? true : r.boolean() ?? true;
  sec.bVisibleInRayTracing =
    gates.ue5MainVer < UE5MAIN_SKELMESH_SECTION_VIS_RT ? true : r.boolean() ?? true;
  const baseVertexIndex = r.u32();
  if (baseVertexIndex === null) {
    r.fail("skeletal bolum BaseVertexIndex kesik");
    return null;
  }
  sec.baseVertexIndex = baseVertexIndex;

  // ClothMappingDataLODs: < AddClothMappingLODBias -> tek katman; sonrasi katmanli
  const m2mStride = MESHTOMESH_STRIDE(gates.lwc);
  let hasCloth = false;
  if (gates.ue5RelVer < UE5REL_ADD_CLOTH_MAPPING_LOD_BIAS) {
    const cnt = r.i32();
    if (cnt === null || cnt < 0 || cnt > 16_000_000) {
      r.fail(`cloth mapping (tek katman) sayisi sahicilik disi (${cnt})`);
      return null;
    }
    if (!r.skip(cnt * m2mStride)) {
      r.fail("cloth mapping (tek katman) kesik");
      return null;
    }
    hasCloth = cnt > 0; // HasClothData: herhangi bir katman bos degilse
  } else {
    const outer = r.i32();
    if (outer === null || outer < 0 || outer > 8) {
      r.fail(`cloth mapping katman sayisi sahicilik disi (${outer})`);
      return null;
    }
    for (let i = 0; i < outer; i++) {
      if (!skipFixedArray(r, m2mStride, `cloth mapping L${i}`)) return null;
    }
    hasCloth = outer > 0;
  }
  sec.hasCloth = hasCloth;

  const boneMap = r.arrayN(CAP_MAX_BONES, "bolum bone map", (i): number | null => {
    const v = r.u16();
    return v === null ? null : v;
  });
  if (!boneMap) return null;
  sec.boneMap = boneMap;

  const numVertices = r.i32();
  if (numVertices === null || numVertices < 0 || numVertices > CAP_MAX_VERTICES) {
    r.fail(`skeletal bolum vertex sayisi sahicilik disi (${numVertices})`);
    return null;
  }
  sec.numSectionVertices = numVertices;
  sec.maxVertexIndex = baseVertexIndex + Math.max(0, numVertices - 1);
  sec.minVertexIndex = baseVertexIndex;

  if (gates.ue5MainVer >= UE5MAIN_UNIFIED_BONE_MAP) {
    const packed = r.i32();
    if (packed === null) {
      r.fail("MaxBoneInfluences (unified) kesik");
      return null;
    }
    sec.maxBoneInfluences = packed & 0x7fffffff;
  } else {
    const mbi = r.i32();
    if (mbi === null || mbi < 0 || mbi > 32) {
      r.fail(`MaxBoneInfluences sahicilik disi (${mbi})`);
      return null;
    }
    sec.maxBoneInfluences = mbi;
  }

  const clothAssetIdx = r.i16();
  if (clothAssetIdx === null) {
    r.fail("CorrespondClothAssetIndex kesik");
    return null;
  }
  // FClothingSectionData: FGuid (16B) + AssetLodIndex (i32)
  if (!r.skip(20)) {
    r.fail("ClothingData kesik");
    return null;
  }

  // UE4.23+ class-strip(1) ile atlanan DupVert bloklari; oncesinde her zaman var
  if ((gates.rel4 >= 0 && gates.rel4 < 23 && !gates.isUE5) || (strip.cls & 1) === 0) {
    if (!skipFixedArray(r, 4, "DupVertData")) return null;
    if (!skipFixedArray(r, 8, "DupVertIndexData")) return null;
  }

  if (gates.releaseObjVer >= REL_ADD_SKELETAL_MESH_SECTION_DISABLE) {
    sec.bDisabled = r.boolean() ?? false;
  }
  if (numTriangles < 0 || firstIndex < 0) {
    r.fail(`skeletal bolum sahicilik hatasi (first=${firstIndex}, tris=${numTriangles})`);
    return null;
  }
  return sec;
}

// --- FMultisizeIndexContainer (CUE4Parse birebir) ----------------------------

function parseMultisizeIndexContainer(r: MeshReader, gates: MeshVersionGates, label: string): IndexBufferResult | null {
  // KEEP_SKEL_MESH_INDEX_DATA (283) oncesi: bOldNeedsCPUAccess bool
  if (gates.ue4 < VER_KEEP_SKEL_MESH_INDEX_DATA && !gates.isUE5) r.i32();
  const dataSize = r.u8();
  if (dataSize === null) {
    r.fail(`${label}: index veri boyutu kesik`);
    return null;
  }
  if (dataSize !== 2 && dataSize !== 4) {
    r.fail(`${label}: index veri boyutu gecersiz (${dataSize}; 2 ya da 4 olmali)`);
    return null;
  }
  const meta = r.bulkArrayMeta();
  if (!meta) return null;
  const bytes = r.bulkBytes(meta, label);
  if (!bytes) return null;
  const is32 = dataSize === 4;
  const n = is32 ? Math.floor(bytes.length / 4) : Math.floor(bytes.length / 2);
  const idx = new Uint32Array(n);
  for (let i = 0; i < n; i++) idx[i] = is32 ? bytes.readUInt32LE(i * 4) : bytes.readUInt16LE(i * 2);
  return { indices: idx, is32, count: n };
}

// --- FSkinWeightVertexBuffer (CUE4Parse birebir; 3 duzen) --------------------

interface SkinWeightRaw {
  perVertex: number[][]; // her vertex: [boneIdx, weightByte] ciftleri (ham)
  count: number;
}

function parseSkinWeightVertexBuffer(
  r: MeshReader,
  gates: MeshVersionGates,
  numSkelCondition: boolean,
): SkinWeightRaw | null {
  const bNewWeightFormat = gates.animVer >= ANIM_UNLIMITED_BONE_INFLUENCES;
  const dataStrip = readStripFlags(r, gates.ue4);

  let bVariableBonesPerVertex = false;
  let bExtraBoneInfluences = false;
  let bUse16BitBoneIndex = false;
  let bUse16BitBoneWeight = false;
  let maxBoneInfluences = 0;
  let numVertices = 0;

  if (!gates.useNewSkelCookedFormat) {
    // eski cooked (< 4.24)
    bExtraBoneInfluences = r.boolean() ?? false;
    const nv = r.u32();
    if (nv === null || nv > CAP_MAX_VERTICES) {
      r.fail(`skin weight vertex sayisi sahicilik disi (${nv})`);
      return null;
    }
    numVertices = nv;
    maxBoneInfluences = bExtraBoneInfluences ? 8 : 4;
  } else if (!bNewWeightFormat) {
    // 4.24-4.26
    bExtraBoneInfluences = r.boolean() ?? false;
    if (gates.skelCustom >= SKEL_SPLIT_MODEL_AND_RENDER_DATA) r.skip(4); // Stride
    const nv = r.u32();
    if (nv === null || nv > CAP_MAX_VERTICES) {
      r.fail(`skin weight vertex sayisi sahicilik disi (${nv})`);
      return null;
    }
    numVertices = nv;
    maxBoneInfluences = bExtraBoneInfluences ? 8 : 4;
  } else {
    // 4.26+ UnlimitedBoneInfluences
    bVariableBonesPerVertex = r.boolean() ?? false;
    const mbi = r.u32();
    const nb = r.u32();
    const nv = r.u32();
    if (mbi === null || nb === null || nv === null || nv > CAP_MAX_VERTICES) {
      r.fail(`skin weight metaverisi sahicilik disi (max=${mbi}, bones=${nb}, vert=${nv})`);
      return null;
    }
    maxBoneInfluences = mbi;
    numVertices = nv;
    bExtraBoneInfluences = maxBoneInfluences > 4;
    if (gates.animVer >= ANIM_INCREASE_BONE_INDEX_LIMIT_PER_CHUNK) {
      bUse16BitBoneIndex = r.boolean() ?? false;
    }
    if (gates.ue5MainVer >= UE5MAIN_INCREASED_SKIN_WEIGHT_PRECISION) {
      bUse16BitBoneWeight = r.boolean() ?? false;
    }
  }
  if (maxBoneInfluences > 32) {
    r.fail(`maxBoneInfluences kepenk asti (${maxBoneInfluences})`);
    return null;
  }

  const idxB = bUse16BitBoneIndex ? 2 : 1;
  const wtB = bUse16BitBoneWeight ? 2 : 1;

  let newData: Buffer | null = null;
  if ((dataStrip.global & 2) === 0) {
    if (!bNewWeightFormat) {
      // bulk FSkinWeightInfo dizisi (elementSize + count + ogeler)
      const meta = r.bulkArrayMeta();
      if (!meta) return null;
      const perElement = (bExtraBoneInfluences ? 8 : 4) * (idxB + wtB);
      if (meta.elementSize !== perElement) {
        r.notes.push(`skin weight elementSize sapmasi (${meta.elementSize}, beklenen ${perElement})`);
        if (meta.elementSize < perElement || meta.elementSize % (idxB + wtB) !== 0) {
          r.fail("skin weight elementSize sahicilik disi");
          return null;
        }
      }
      const bytes = r.bulkBytes(meta, "skin weights");
      if (!bytes) return null;
      const inf = Math.floor(meta.elementSize / (idxB + wtB));
      return decodeSkinWeights(bytes, meta.count, inf, inf, bUse16BitBoneIndex, bUse16BitBoneWeight);
    }
    // yeni format: ham byte bulk + lookup
    const meta = r.bulkArrayMeta();
    if (!meta) return null;
    newData = r.bulkBytes(meta, "skin weight blob");
    if (!newData) return null;
  } else {
    bExtraBoneInfluences = numSkelCondition;
  }

  if (bNewWeightFormat) {
    const lookupStrip = readStripFlags(r, gates.ue4);
    const numLookupVertices = r.i32();
    if (numLookupVertices === null || numLookupVertices < 0 || numLookupVertices > CAP_MAX_VERTICES) {
      r.fail(`skin weight lookup vertex sayisi sahicilik disi (${numLookupVertices})`);
      return null;
    }
    let lookup: Uint32Array | null = null;
    if ((lookupStrip.global & 2) === 0) {
      const meta = r.bulkArrayMeta();
      if (!meta) return null;
      const bytes = r.bulkBytes(meta, "skin weight lookup");
      if (!bytes) return null;
      const n = Math.floor(bytes.length / 4);
      lookup = new Uint32Array(n);
      for (let i = 0; i < n; i++) lookup[i] = bytes.readUInt32LE(i * 4);
    }
    if (newData && newData.length > 0) {
      if (bVariableBonesPerVertex) {
        if (!lookup || lookup.length !== numVertices) {
          r.fail(`skin weight lookup uyusmuyor (${lookup?.length ?? 0} != ${numVertices})`);
          return null;
        }
        // per vertex: offset = lookup[i] >> 8, adet = lookup[i] & 0xFF
        const perVertex: number[][] = new Array(numVertices);
        for (let i = 0; i < numVertices; i++) {
          const off = lookup[i] >>> 8;
          const cnt = lookup[i] & 0xff;
          if (off + cnt * (idxB + wtB) > newData.length) {
            r.fail(`skin weight offset tasmasi (vertex ${i})`);
            return null;
          }
          const pairs: number[] = [];
          for (let j = 0; j < cnt; j++) {
            const base = off + j * (idxB + wtB);
            pairs.push(bUse16BitBoneIndex ? newData.readUInt16LE(base) : newData[base]);
            pairs.push(bUse16BitBoneWeight ? newData.readUInt16LE(base + idxB) : newData[base + idxB]);
          }
          perVertex[i] = pairs;
        }
        return { perVertex, count: numVertices };
      }
      // sabit: vertex basina bExtra ? 8 : 4 adet
      const inf = bExtraBoneInfluences ? 8 : 4;
      if (numVertices * inf * (idxB + wtB) > newData.length) {
        r.fail("skin weight blob kepenk/kopuk (sabit duzen)");
        return null;
      }
      return decodeSkinWeights(newData, numVertices, inf, inf, bUse16BitBoneIndex, bUse16BitBoneWeight);
    }
  }
  return { perVertex: [], count: 0 };
}

/** ham (idx, weightByte) cift akisini perVertex cift listesine donusturur */
function decodeSkinWeights(
  bytes: Buffer,
  numVertices: number,
  idxCount: number,
  wtCount: number,
  use16BitIndex: boolean,
  use16BitWeight: boolean,
): SkinWeightRaw {
  const idxB = use16BitIndex ? 2 : 1;
  const wtB = use16BitWeight ? 2 : 1;
  const stride = idxCount * idxB + wtCount * wtB;
  const perVertex: number[][] = new Array(numVertices);
  for (let i = 0; i < numVertices; i++) {
    const base = i * stride;
    const pairs: number[] = [];
    for (let j = 0; j < idxCount; j++) {
      pairs.push(use16BitIndex ? bytes.readUInt16LE(base + j * idxB) : bytes[base + j * idxB]);
    }
    for (let j = 0; j < wtCount; j++) {
      const woff = base + idxCount * idxB + j * wtB;
      pairs.push(use16BitWeight ? bytes.readUInt16LE(woff) : bytes[woff]);
    }
    perVertex[i] = pairs;
  }
  return { perVertex, count: numVertices };
}

/** ham ciftleri 4-slotlu normalize SkinInfluences'e cevirir (agirliklar 0..1) */
function buildInfluences(raw: SkinWeightRaw, sections: MeshSectionInfo[]): SkinInfluences | null {
  const n = raw.count;
  if (n === 0) return null;
  const joints = new Uint16Array(n * 4);
  const weights = new Float32Array(n * 4);
  // vertex -> owning section (BaseVertexIndex + NumVertices araligi; CUE4Parse
  // MeshLodDto.SkeletalMesh.cs ile ayni yontem: BoneMap acilimi)
  const secBounds = sections
    .map((s) => ({ start: s.baseVertexIndex ?? 0, end: (s.baseVertexIndex ?? 0) + (s.numSectionVertices ?? 0), map: s.boneMap ?? [] }))
    .sort((a, b) => a.start - b.start);
  for (let i = 0; i < n; i++) {
    const pairs = raw.perVertex[i];
    if (!pairs || pairs.length === 0) {
      joints[i * 4] = 0;
      weights[i * 4] = 1;
      continue;
    }
    const cnt = Math.floor(pairs.length / 2);
    // agirligi en yuksek 4 influenci sec (8/degisken duzen icin)
    const order: number[] = [];
    for (let j = 0; j < cnt; j++) order.push(j);
    order.sort((a, b) => pairs[cnt + b] - pairs[cnt + a]);
    const sec = secBounds.find((s) => i >= s.start && i < s.end);
    const boneMap = sec?.map;
    let taken = 0;
    let total = 0;
    for (let j = 0; j < order.length && taken < 4; j++) {
      const bi = pairs[order[j]];
      const bw = pairs[cnt + order[j]];
      if (bw <= 0) continue;
      // BoneMap acilimi: skin weight bone index'i section yerelidir (4.13+
      // CombineSectionWithChunk); map disina tasarsa ham index kullanilir
      const resolved = boneMap && bi < boneMap.length ? boneMap[bi] : bi;
      joints[i * 4 + taken] = resolved & 0xffff;
      weights[i * 4 + taken] = bw;
      total += bw;
      taken++;
    }
    if (total > 0 && total !== 255 && total !== 65535) {
      for (let s = 0; s < taken; s++) weights[i * 4 + s] /= total;
    } else if (total > 0) {
      const den = total === 255 ? 255 : 65535;
      for (let s = 0; s < taken; s++) weights[i * 4 + s] /= den;
    } else {
      joints[i * 4] = 0;
      weights[i * 4] = 1;
    }
  }
  return { joints, weights };
}

// --- FSkeletalMeshVertexClothBuffer + FSkinWeightProfilesData ----------------

function parseClothVertexBuffer(r: MeshReader, gates: MeshVersionGates): boolean {
  const strip = readStripFlags(r, gates.ue4);
  if ((strip.global & 2) !== 0) return true;
  const meta = r.bulkArrayMeta();
  if (!meta) return false;
  if (meta.count > 0 && r.bulkBytes(meta, "cloth vertex verisi") === null) return false;
  if (gates.skelCustom >= SKEL_COMPACT_CLOTH_VERTEX_BUFFER) {
    const n = r.i32();
    if (n === null || n < 0 || n > 65536) {
      r.fail(`cloth index mapping sayisi sahicilik disi (${n})`);
      return false;
    }
    const stride = gates.ue5RelVer >= UE5REL_ADD_CLOTH_MAPPING_LOD_BIAS ? 12 : 8;
    if (!r.skip(n * stride)) {
      r.fail("cloth index mapping kesik");
      return false;
    }
  }
  return true;
}

function parseSkinWeightProfilesData(r: MeshReader, gates: MeshVersionGates): boolean {
  const n = r.i32();
  if (n === null || n < 0 || n > 64) {
    r.fail(`skin weight profile sayisi sahicilik disi (${n})`);
    return false;
  }
  for (let i = 0; i < n; i++) {
    const nameIdx = r.i32();
    const nameNum = r.u32();
    if (nameIdx === null || nameNum === null) {
      r.fail("skin weight profile adi kesik");
      return false;
    }
    if (gates.ue4 < VER_SKINWEIGHT_PROFILE_LAYOUT_CHANGES && !gates.isUE5) {
      // eski duzen: FSkinWeightOverrideInfo[] (8B) + ushort[] + map
      if (!skipFixedArray(r, 8, "profile override info")) return false;
      if (!skipFixedArray(r, 2, "profile weights")) return false;
    } else {
      // yeni duzen (4.26+): byte[] BoneIDs + byte[] BoneWeights + u8 NumWeightsPerVertex
      if (!skipFixedArray(r, 1, "profile bone ids")) return false;
      if (!skipFixedArray(r, 1, "profile bone weights")) return false;
      if (r.u8() === null) {
        r.fail("profile NumWeightsPerVertex kesik");
        return false;
      }
    }
    if (!skipNameMap(r, `profile vertex map ${i}`)) return false;
  }
  return true;
}

// --- SerializeStreamedData (CUE4Parse birebir yuruyus) -----------------------

interface SkelStreamedBuffers {
  indices: IndexBufferResult;
  positionCount: number;
  positionData: Buffer;
  vbo: VertexBufferResult;
  colors: { count: number; data: Buffer } | null;
  weights: SkinWeightRaw | null;
}

function parseSkelStreamedData(
  r: MeshReader,
  gates: MeshVersionGates,
  sections: MeshSectionInfo[],
  bHasVertexColors: boolean,
): SkelStreamedBuffers | null {
  // 1) LOD ic strip bayraklari
  const strip = readStripFlags(r, gates.ue4);
  // 2) Indices (FMultisizeIndexContainer)
  const indices = parseMultisizeIndexContainer(r, gates, "index");
  if (!indices) return null;
  // 3) FPositionVertexBuffer: Stride + NumVertices + bulk FVector(3f)
  const pStride = r.i32();
  const pCount = r.i32();
  if (pStride === null || pCount === null) {
    r.fail("skeletal pozisyon buffer metaverisi kesik");
    return null;
  }
  if (pStride < 0 || pStride > 64 || pCount < 0 || pCount > CAP_MAX_VERTICES) {
    r.fail(`skeletal pozisyon buffer sahicilik hatasi (stride=${pStride}, vert=${pCount})`);
    return null;
  }
  const pMeta = r.bulkArrayMeta();
  if (!pMeta) return null;
  if (pMeta.count !== pCount) {
    r.fail(`skeletal pozisyon vertex sayisi uyusmuyor (${pMeta.count} != ${pCount})`);
    return null;
  }
  if (pMeta.elementSize !== 12) {
    r.notes.push(`skeletal pozisyon elementSize ${pMeta.elementSize} (12 beklenirdi)`);
  }
  const positionData = r.bulkBytes({ elementSize: 12, count: pMeta.count }, "skeletal pozisyonlar");
  if (!positionData) return null;
  // 4) FStaticMeshVertexBuffer (tangents + texcoords; StaticMesh ile ayni duzen)
  const vbo = parseStaticMeshVertexBuffer(r, gates, gates.lwc, strip);
  if (!vbo) return null;
  // 5) FSkinWeightVertexBuffer
  const weights = parseSkinWeightVertexBuffer(r, gates, false);
  if (!weights) return null;
  // 6) FColorVertexBuffer
  let colors: { count: number; data: Buffer } | null = null;
  if (bHasVertexColors) {
    const cStrip = readStripFlags(r, gates.ue4);
    const cStride = r.i32();
    const cCount = r.i32();
    if (cStride === null || cCount === null) {
      r.fail("skeletal renk buffer metaverisi kesik");
      return null;
    }
    if (cCount > 0 && cCount <= CAP_MAX_VERTICES && (cStrip.global & 2) === 0) {
      const cMeta = r.bulkArrayMeta();
      if (!cMeta) return null;
      if (cMeta.count !== cCount) {
        r.fail(`skeletal renk vertex sayisi uyusmuyor (${cMeta.count} != ${cCount})`);
        return null;
      }
      const data = r.bulkBytes({ elementSize: 4, count: cMeta.count }, "skeletal renkler");
      if (!data) return null;
      colors = { count: cCount, data };
    }
  }
  // 7) Adjacency: UE5Release < RemovingTessellation && class-strip(1) yok
  if (gates.ue5RelVer < UE5REL_REMOVING_TESSELLATION && (strip.cls & 1) === 0) {
    if (!parseMultisizeIndexContainer(r, gates, "adjacency index")) return null;
  }
  // 8) Cloth vertex buffer (bolumlerde cloth mapping varsa)
  const hasCloth = sections.some((s) => s.hasCloth === true);
  if (hasCloth) {
    if (!parseClothVertexBuffer(r, gates)) return null;
  }
  // 9) FSkinWeightProfilesData (her zaman okunur)
  if (!parseSkinWeightProfilesData(r, gates)) return null;
  // 10) Ray tracing verisi (4.27+/UE5; "SkeletalMesh.HasRayTracingData")
  if (gates.isUE5 || gates.rel4 >= 27) {
    if (gates.ue5 !== undefined && gates.ue5 >= UE5_6) {
      if (!r.skip(24)) {
        r.fail("ray tracing offline header kesik");
        return null;
      }
      const meta = r.bulkArrayMeta();
      if (!meta) return null;
      if (meta.count > 0 && r.bulkBytes(meta, "ray tracing verisi") === null) return null;
    } else {
      if (!skipFixedArray(r, 1, "ray tracing verisi")) return null;
    }
  }
  // 11) Morph target vertex info buffers (UE5SpecialProject >= 7; tum UE5 dusus)
  if (gates.specialVer >= SPECIAL_MORPH_TARGET_RENDER_DATA) {
    const bMorph = r.boolean();
    if (bMorph === null) {
      r.fail("morph target bayragi kesik");
      return null;
    }
    if (bMorph) {
      // FMorphTargetVertexInfoBuffers sabit sira (icerik goruntuleme icin gerekli degil)
      const n = r.i32();
      if (n === null || n < 0 || !r.skip(n * 4)) {
        r.fail("morph packed data kesik");
        return null;
      }
      const fv4 = gates.lwc ? 32 : 16; // FVector4: 4xFReal
      if (!skipFixedArray(r, fv4, "morph minimum degerleri")) return null;
      if (!skipFixedArray(r, fv4, "morph maksimum degerleri")) return null;
      if (!skipFixedArray(r, 4, "morph batch baslangiclari")) return null;
      if (!skipFixedArray(r, 4, "morph batch adetleri")) return null;
      if (r.i32() === null || r.f32() === null || r.f32() === null) {
        r.fail("morph buffer kuyrugu kesik");
        return null;
      }
    }
  }
  // 12) Vertex attribute map (UE5Main >= SkeletalVertexAttributes; 5.3+)
  if (gates.ue5MainVer >= UE5MAIN_SKELETAL_VERTEX_ATTRIBUTES) {
    const n = r.i32();
    if (n === null || n < 0 || n > 256) {
      r.fail(`vertex attribute map sayisi sahicilik disi (${n})`);
      return null;
    }
    for (let i = 0; i < n; i++) {
      if (r.i32() === null || r.u32() === null) {
        r.fail("vertex attribute adi kesik");
        return null;
      }
      if (!r.skip(16)) {
        r.fail("vertex attribute buffer kesik (4x i32)");
        return null;
      }
    }
  }
  // 13) Half edge buffer (Fortnite >= SkeletalHalfEdgeData; 5.4+)
  if (gates.fortniteVer >= FORT_SKELETAL_HALF_EDGE_DATA) {
    const heStrip = readStripFlags(r, gates.ue4);
    if ((heStrip.cls & 1) === 0) {
      if (!skipFixedArray(r, 4, "vertex->edge verisi")) return null;
      if (!skipFixedArray(r, 4, "edge->twin verisi")) return null;
    }
  }
  return { indices, positionCount: pCount, positionData, vbo, colors, weights };
}

// --- SerializeAvailabilityInfo (inline olmayan meta atlama; CUE4Parse birebir)

function skinWeightMetadataSize(gates: MeshVersionGates): number {
  const bNewWeightFormat = gates.animVer >= ANIM_UNLIMITED_BONE_INFLUENCES;
  if (!gates.useNewSkelCookedFormat) return 8;
  if (!bNewWeightFormat) return 12;
  let n = 16;
  if (gates.animVer >= ANIM_INCREASE_BONE_INDEX_LIMIT_PER_CHUNK) n += 4;
  if (gates.ue5MainVer >= UE5MAIN_INCREASED_SKIN_WEIGHT_PRECISION) n += 4;
  if (bNewWeightFormat) n += 4;
  return n;
}

function skipSkelAvailabilityMeta(
  r: MeshReader,
  gates: MeshVersionGates,
  hasCloth: boolean,
  adjacencyWanted: boolean,
): boolean {
  let bytes = 1 + 4; // index container meta (u8 + i32)
  if (gates.ue5RelVer < UE5REL_REMOVING_TESSELLATION && adjacencyWanted) bytes += 1 + 4;
  bytes += 16; // FStaticMeshVertexBuffer meta (2x u32 + 2x bool)
  bytes += 8; // FPositionVertexBuffer meta (2x u32)
  bytes += 8; // FColorVertexBuffer meta (2x u32)
  bytes += skinWeightMetadataSize(gates);
  if (!r.skip(bytes)) {
    r.fail(`availability meta kesik (${bytes} B)`);
    return false;
  }
  if (hasCloth) {
    const num = r.i32();
    if (num === null || num < 0 || num > 65536) {
      r.fail(`availability cloth sayisi sahicilik disi (${num})`);
      return false;
    }
    if (!r.skip(num * 8) || !r.skip(8)) {
      r.fail("availability cloth meta kesik");
      return false;
    }
    if (gates.ue5RelVer >= UE5REL_ADD_CLOTH_MAPPING_LOD_BIAS) {
      if (!r.skip(num * 4)) {
        r.fail("availability cloth LOD bias kesik");
        return false;
      }
    }
  }
  // FSkinWeightProfilesData meta: FName dizisi
  const n = r.i32();
  if (n === null || n < 0 || n > 64) {
    r.fail(`availability profile sayisi sahicilik disi (${n})`);
    return false;
  }
  if (!r.skip(n * 8)) {
    r.fail("availability profile adlari kesik");
    return false;
  }
  if ((gates.isUE5 || gates.rel4 >= 27) && gates.ue5 !== undefined && gates.ue5 >= UE5_6) {
    if (!r.skip(24)) {
      r.fail("availability ray tracing header kesik");
      return false;
    }
  }
  return true;
}

// --- LOD render item (yeni + legacy format) ---------------------------------

function assembleSkelLod(
  r: MeshReader,
  gates: MeshVersionGates,
  lodIndex: number,
  sections: MeshSectionInfo[],
  streamed: SkelStreamedBuffers,
  totalVerts: { n: number },
): MeshLodInfo | null {
  const positionCount = streamed.positionCount;
  const indexBuffer = streamed.indices;
  if (totalVerts.n + positionCount > CAP_MAX_VERTICES) {
    r.fail("vertex kepenk asti (kalan LOD'lar atlanir)");
    return null;
  }
  const idxCount = indexBuffer.count;
  if (totalVerts.n + idxCount > CAP_MAX_INDICES) {
    r.fail("index kepenk asti (kalan LOD'lar atlanir)");
    return null;
  }
  totalVerts.n += positionCount + idxCount;

  const lod: MeshLodInfo = {
    lodIndex,
    vertexCount: positionCount,
    triangleCount: idxCount >= 3 ? Math.floor(idxCount / 3) : 0,
    indexCount: idxCount,
    sectionCount: sections.length,
    numTexCoords: streamed.vbo.numTexCoords,
    useFullPrecisionUVs: streamed.vbo.useFullPrecisionUVs,
    useHighPrecisionTangents: streamed.vbo.useHighPrecisionTangents,
    hasColors: streamed.colors !== null && streamed.colors.count > 0,
    indices32: indexBuffer.is32,
    positions: new Float32Array(0),
    normals: new Float32Array(0),
    uvs: new Float32Array(0),
    indices: indexBuffer.indices,
    sections,
  };
  if (streamed.colors && streamed.colors.count > 0) {
    lod.colors = new Uint8Array(streamed.colors.data.length);
    streamed.colors.data.copy(lod.colors, 0);
  }
  if (streamed.positionData && positionCount > 0) {
    const positions = new Float32Array(positionCount * 3);
    for (let i = 0; i < positionCount; i++) {
      positions[i * 3] = streamed.positionData.readFloatLE(i * 12);
      positions[i * 3 + 1] = streamed.positionData.readFloatLE(i * 12 + 4);
      positions[i * 3 + 2] = streamed.positionData.readFloatLE(i * 12 + 8);
    }
    lod.positions = positions;
  }
  decodeNormalsAndUVs(lod, streamed.vbo, gates);
  const influences = buildInfluences(streamed.weights ?? { perVertex: [], count: 0 }, sections);
  if (influences) lod.influences = influences;
  return lod;
}

function parseSkelLodRenderItem(
  r: MeshReader,
  gates: MeshVersionGates,
  summary: UassetSummaryLight,
  lodIndex: number,
  bHasVertexColors: boolean,
  totalVerts: { n: number },
): MeshLodInfo | null {
  const strip = readStripFlags(r, gates.ue4);
  const bIsLODCookedOut = r.boolean();
  const bInlined = r.boolean();
  if (bIsLODCookedOut === null || bInlined === null) {
    r.fail("LOD cooked-out/inlined bayraklari kesik");
    return null;
  }
  // RequiredBones (short dizi)
  const requiredBones = r.arrayN(CAP_MAX_BONES, "required bones", () => {
    const v = r.i16();
    return v === null ? null : v;
  });
  if (!requiredBones) return null;

  if ((strip.global & 2) !== 0) {
    r.notes.push(`LOD${lodIndex} audio-visual stripped - buffer'lar yok`);
    return emptyLod(lodIndex);
  }
  if (bIsLODCookedOut) {
    r.notes.push(`LOD${lodIndex} cooked-out (verisi yok)`);
    return emptyLod(lodIndex);
  }

  // Sections (SerializeRenderItem duzeni)
  const sections = r.arrayN(CAP_MAX_SECTIONS, `LOD${lodIndex} bolumleri`, () => parseSkelSectionRenderItem(r, gates));
  if (!sections) return null;
  // ActiveBoneIndices
  const activeBoneIndices = r.arrayN(CAP_MAX_BONES, "active bone indices", () => {
    const v = r.i16();
    return v === null ? null : v;
  });
  if (!activeBoneIndices) return null;
  // buffersSize (u32) - atlanir
  if (!r.skip(4)) {
    r.fail("buffersSize kesik");
    return null;
  }

  const hasCloth = sections.some((s) => s.hasCloth === true);
  let streamed: SkelStreamedBuffers | null = null;
  if (gates.isUE5 && (gates.ue5 ?? 0) >= 1020) {
    // UE5.8+ (hipotetik; CUE4Parse dal): once FByteBulkData; ElementCount > 0 ise
    // availability meta + blob icinden parse. Dogrulanmis surum degil - durust not.
    r.notes.push("UE5.8+ StreamedLOD yolu (dogrulanmadi) - birebir yuruyus denenecek");
    const h = readBulkHeader(r, summary);
    if (!h) return null;
    if (h.inline && h.sizeOnDisk > 0 && h.elementCount > 0) {
      const data = r.bytes(h.sizeOnDisk);
      if (!data) {
        r.fail("UE5.8+ inline LOD payload kesik");
        return null;
      }
      const sub = new MeshReader(data, 0, data.length, r.names, r.notes);
      streamed = parseSkelStreamedData(sub, gates, sections, bHasVertexColors);
      if (!streamed) return null;
      if (!skipSkelAvailabilityMeta(r, gates, hasCloth, (strip.cls & 1) === 0)) return null;
    } else if (bInlined) {
      streamed = parseSkelStreamedData(r, gates, sections, bHasVertexColors);
      if (!streamed) return null;
    } else {
      skipBulkData(r, h, `LOD${lodIndex} bufferlari`);
      r.notes.push(`LOD${lodIndex} bufferlari inline degil (.ubulk) - bolum bilgisi alindi`);
      return emptyLod(lodIndex);
    }
  } else if (bInlined) {
    streamed = parseSkelStreamedData(r, gates, sections, bHasVertexColors);
    if (!streamed) return null;
  } else {
    // Non-inlined: FByteBulkData; payload inline ise akista cozulur (sonrasi
    // availability meta atlama); degilse (.ubulk/dosya sonu) CUE4Parse ile ayni
    // durust durus - bolum bilgisi korunur.
    const h = readBulkHeader(r, summary);
    if (!h) return null;
    if (h.inline && h.sizeOnDisk > 0 && h.elementCount > 0) {
      const data = r.bytes(h.sizeOnDisk);
      if (!data) {
        r.fail("inline LOD payload kesik");
        return null;
      }
      const sub = new MeshReader(data, 0, data.length, r.names, r.notes);
      streamed = parseSkelStreamedData(sub, gates, sections, bHasVertexColors);
      if (!streamed) return null;
      if (!skipSkelAvailabilityMeta(r, gates, hasCloth, (strip.cls & 1) === 0)) return null;
    } else {
      skipBulkData(r, h, `LOD${lodIndex} bufferlari`);
      r.notes.push(`LOD${lodIndex} bufferlari inline degil (.ubulk/dosya sonu) - bolum bilgisi alindi`);
      return emptyLod(lodIndex);
    }
  }

  const lod = assembleSkelLod(r, gates, lodIndex, sections, streamed, totalVerts);
  if (lod) {
    lod.requiredBones = requiredBones;
    lod.activeBoneIndices = activeBoneIndices;
  }
  return lod;
}

// --- Legacy LOD (SerializeRenderItem_Legacy; < 4.24 cooked) ------------------

function parseSkelLodRenderItemLegacy(
  r: MeshReader,
  gates: MeshVersionGates,
  lodIndex: number,
  bHasVertexColors: boolean,
  totalVerts: { n: number },
): MeshLodInfo | null {
  const strip = readStripFlags(r, gates.ue4);
  // Sections (ayni SerializeRenderItem duzeni)
  const sections = r.arrayN(CAP_MAX_SECTIONS, `LOD${lodIndex} bolumleri`, () => parseSkelSectionRenderItem(r, gates));
  if (!sections) return null;
  // Indices (FMultisizeIndexContainer) - legacy: buffer'lardan ONCE
  const indices = parseMultisizeIndexContainer(r, gates, "index");
  if (!indices) return null;
  // ActiveBoneIndices + RequiredBones (legacy sirasi)
  const activeBoneIndices = r.arrayN(CAP_MAX_BONES, "active bone indices", () => {
    const v = r.i16();
    return v === null ? null : v;
  });
  if (!activeBoneIndices) return null;
  const requiredBones = r.arrayN(CAP_MAX_BONES, "required bones", () => {
    const v = r.i16();
    return v === null ? null : v;
  });
  if (!requiredBones) return null;

  if ((strip.global & 2) !== 0 || (strip.cls & 2) !== 0) {
    r.notes.push(`LOD${lodIndex} stripped (audio-visual/min-lod) - buffer'lar yok`);
    return emptyLod(lodIndex);
  }

  // FPositionVertexBuffer
  const pStride = r.i32();
  const pCount = r.i32();
  if (pStride === null || pCount === null) {
    r.fail("skeletal pozisyon buffer metaverisi kesik (legacy)");
    return null;
  }
  if (pStride < 0 || pStride > 64 || pCount < 0 || pCount > CAP_MAX_VERTICES) {
    r.fail(`skeletal pozisyon buffer sahicilik hatasi (legacy) (stride=${pStride}, vert=${pCount})`);
    return null;
  }
  const pMeta = r.bulkArrayMeta();
  if (!pMeta) return null;
  if (pMeta.count !== pCount) {
    r.fail(`skeletal pozisyon vertex sayisi uyusmuyor (legacy) (${pMeta.count} != ${pCount})`);
    return null;
  }
  const positionData = r.bulkBytes({ elementSize: 12, count: pMeta.count }, "skeletal pozisyonlar");
  if (!positionData) return null;
  // FStaticMeshVertexBuffer
  const vbo = parseStaticMeshVertexBuffer(r, gates, gates.lwc, strip);
  if (!vbo) return null;
  // FSkinWeightVertexBuffer
  const weights = parseSkinWeightVertexBuffer(r, gates, false);
  if (!weights) return null;
  // FColorVertexBuffer
  let colorData: Buffer | null = null;
  let colorCount = 0;
  if (bHasVertexColors) {
    const cStrip = readStripFlags(r, gates.ue4);
    const cStride = r.i32();
    const cCount = r.i32();
    if (cStride === null || cCount === null) {
      r.fail("skeletal renk buffer metaverisi kesik (legacy)");
      return null;
    }
    colorCount = cCount;
    if (cCount > 0 && cCount <= CAP_MAX_VERTICES && (cStrip.global & 2) === 0) {
      const cMeta = r.bulkArrayMeta();
      if (!cMeta) return null;
      if (cMeta.count !== cCount) {
        r.fail(`skeletal renk vertex sayisi uyusmuyor (legacy) (${cMeta.count} != ${cCount})`);
        return null;
      }
      colorData = r.bulkBytes({ elementSize: 4, count: cMeta.count }, "skeletal renkler");
      if (!colorData) return null;
    }
  }
  // Adjacency (class-strip(1) yoksa)
  if ((strip.cls & 1) === 0) {
    if (!parseMultisizeIndexContainer(r, gates, "adjacency index")) return null;
  }
  // Cloth vertex buffer
  const hasCloth = sections.some((s) => s.hasCloth === true);
  if (hasCloth) {
    if (!parseClothVertexBuffer(r, gates)) return null;
  }
  // UE4.23+: FSkinWeightProfilesData
  if (gates.isUE5 || gates.rel4 >= 23) {
    if (!parseSkinWeightProfilesData(r, gates)) return null;
  }

  const streamed: SkelStreamedBuffers = {
    indices,
    positionCount: pCount,
    positionData,
    vbo,
    colors: colorData && colorCount > 0 ? { count: colorCount, data: colorData } : null,
    weights,
  };
  const lod = assembleSkelLod(r, gates, lodIndex, sections, streamed, totalVerts);
  if (lod) {
    lod.requiredBones = requiredBones;
    lod.activeBoneIndices = activeBoneIndices;
  }
  return lod;
}

// --- SkeletalMesh render data ust yuruyus -----------------------------------

interface SkelPropsAccess {
  bHasVertexColors: boolean;
  numVertexColorChannels: number;
  bEnablePerPolyCollision: boolean;
}

function parseSkeletalRenderData(
  r: MeshReader,
  summary: UassetSummaryLight,
  gates: MeshVersionGates,
  props: SkelPropsAccess,
): { lods: MeshLodInfo[]; bones: MeshBoneInfoX[]; poses: MeshBonePoseX[]; materials: MeshMaterialSlotInfo[]; bounds: { origin: [number, number, number]; extent: [number, number, number]; radius: number } | null } | null {
  // 1) USkeletalMesh duzeyinde strip bayraklari (ue4 >= 130)
  const meshStrip = readStripFlags(r, gates.ue4);
  // 2) ImportedBounds = FBoxSphereBounds (FReal duyarli; LWC farkindali)
  const bounds = r.boxSphereBounds(gates.lwc);
  if (!bounds) {
    r.fail("ImportedBounds kesik");
    return null;
  }
  // 3) SkeletalMaterials (raw dizi - tagged property DEGIL)
  const materials = r.arrayN(CAP_MAX_MATERIALS, "skeletal materyalleri", () => parseSkeletalMaterial(r, gates));
  if (!materials) return null;
  // 4) FReferenceSkeleton (kemikler + bind pozlari + isim map)
  const refSkel = parseReferenceSkeleton(r, gates);
  if (!refSkel) return null;

  const lods: MeshLodInfo[] = [];
  const totalVerts = { n: 0 };

  // 5) skelCustom >= 12 (SplitModelAndRenderData; 4.19+): FSkeletalMeshRenderData yolu
  if (gates.skelCustom < SKEL_SPLIT_MODEL_AND_RENDER_DATA) {
    r.fail(
      `eski model formati (FSkeletalMeshCustomVersion < SplitModelAndRenderData; UE4.18 ve alti) - desteklenmiyor`,
    );
    return null;
  }
  if ((meshStrip.global & 1) === 0) {
    // editor kaynak verisi stripped degil (cooked olmayan paket) - editor
    // LODModels/GUID/reduction-cache blogu desteklenmiyor
    r.fail("editor kaynak verisi stripped degil (cooked olmayan paket) - desteklenmiyor");
    return null;
  }
  // 6) bCooked bool
  const bCooked = r.boolean();
  if (bCooked === null) {
    r.fail("bCooked bayragi kesik");
    return null;
  }
  // "SkeletalMesh.KeepMobileMinLODSettingOnDesktop" = false (CUE4Parse varsayilan) -> alan yok
  if (!bCooked) {
    r.fail("bCooked=false (editor mesh) - render data yok");
    return null;
  }
  // 7) LOD'lar
  const useNewFormat = gates.useNewSkelCookedFormat;
  const lodCount = r.i32();
  if (lodCount === null || lodCount < 0 || lodCount > CAP_MAX_LODS) {
    r.fail(`LOD sayisi sahicilik disi (${lodCount})`);
    return null;
  }
  for (let i = 0; i < lodCount; i++) {
    const lod = useNewFormat
      ? parseSkelLodRenderItem(r, gates, summary, i, props.bHasVertexColors, totalVerts)
      : parseSkelLodRenderItemLegacy(r, gates, i, props.bHasVertexColors, totalVerts);
    if (!lod) return null;
    lods.push(lod);
  }
  // 8) UE5.5+: Nanite kaynaklari - LOD verisinden sonra gelir; cozulmez (durust durus)
  if (gates.isUE5 && gates.ue5 !== undefined && gates.ue5 >= UE5_5) {
    r.notes.push("UE5.5+ nanite kaynaklari cozulmedi (goruntuleme icin gerekli degil) - LOD verisi tamam");
    return { lods, bones: refSkel.bones, poses: refSkel.poses, materials, bounds };
  }
  // 9) useNewCookedFormat: numInlinedLODs + numNonOptionalLODs (1B x2)
  if (useNewFormat) {
    if (r.u8() === null || r.u8() === null) {
      r.fail("numInlinedLODs/numNonOptionalLODs kesik");
      return null;
    }
  }
  // 10) dummyObjs (FPackageIndex dizisi; UE4+ her zaman)
  const dummyCount = r.i32();
  if (dummyCount === null || dummyCount < 0 || dummyCount > 1024) {
    r.fail(`dummyObjs sayisi sahicilik disi (${dummyCount})`);
    return null;
  }
  if (!r.skip(dummyCount * 4)) {
    r.fail("dummyObjs icerigi kesik");
    return null;
  }
  // 11) bEnablePerPolyCollision (tagged property'den) -> BodySetup FPackageIndex
  if (props.bEnablePerPolyCollision) {
    if (r.i32() === null) {
      r.fail("BodySetup (per-poly collision) kesik");
      return null;
    }
  }
  return { lods, bones: refSkel.bones, poses: refSkel.poses, materials, bounds };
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
    notes.push("SkeletalMesh tespit edildi - faz 3b serilestirme etkin (0.7.5): ref-skeleton + skin weights + GLB skin");
    return { kind: "skeletalmesh", exportName: skeletal.name, exportIndex: skeletal.index, notes };
  }
  return { kind: "none", notes };
}

export interface MeshParseOptions {
  exportIndex?: number; // StaticMesh/SkeletalMesh export secimi (varsayilan: ilk StaticMesh/SkeletalMesh)
  newFormat?: boolean; // format zorlamasi (4.21-4.23 belirsizligi icin)
}

/** export property agacindan bool deger arama (ust duzey + derinlemesine) */
function findPropBool(props: UassetPropNode[] | undefined, name: string): boolean | undefined {
  if (!props) return undefined;
  for (const p of props) {
    if (p.name === name) return typeof p.value === "boolean" ? p.value : undefined;
  }
  for (const p of props) {
    if (p.children) {
      const v = findPropBool(p.children, name);
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

/** export property agacindan sayisal deger arama (ByteProperty/IntProperty) */
function findPropNumber(props: UassetPropNode[] | undefined, name: string): number | undefined {
  if (!props) return undefined;
  for (const p of props) {
    if (p.name === name) return typeof p.value === "number" ? p.value : undefined;
  }
  for (const p of props) {
    if (p.children) {
      const v = findPropNumber(p.children, name);
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

/**
 * StaticMesh/SkeletalMesh render data tam cozumu (faz 3: StaticMesh; faz 3b:
 * SkeletalMesh - ref-skeleton + skin weights + GLB skin).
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

  let target: UassetExportEntry | undefined;
  if (opts.exportIndex !== undefined) {
    target = deepExports[opts.exportIndex];
  } else {
    target = deepExports.find((e) => MESH_EXPORT_CLASSES.has(e.className)) ?? deepExports.find((e) => SKELETAL_EXPORT_CLASSES.has(e.className));
  }
  if (!target) {
    notes.push("StaticMesh/SkeletalMesh export bulunamadi");
    return null;
  }
  const isSkeletal = target.className === "SkeletalMesh";
  if (!MESH_EXPORT_CLASSES.has(target.className) && !SKELETAL_EXPORT_CLASSES.has(target.className)) {
    notes.push(`export "${target.name}" mesh degil (${target.className})`);
    return null;
  }
  if (target.dataPos === undefined) {
    notes.push("export property yuruyusu tamamlanmadi (dataPos yok) - .uexp eksik olabilir");
    return { ...emptyResult(target.name, summary.engineVersion, target.className), notes, error: "property yuruyusu tamamlanmadi" };
  }

  const gates = buildVersionGates(summary);
  notes.push(
    `surum esikleri: UE${gates.isUE5 ? `5 (v${summary.ue5})` : `4 (v${summary.ue4}, release${gates.rel4 >= 0 ? ` 4.${gates.rel4}` : "?"})`}` +
      `, yeniFormat=${gates.useNewCookedFormat}, renderVer=${gates.renderVer}` +
      (isSkeletal ? `, skelCustom=${gates.skelCustom}, animVer=${gates.animVer}` : ""),
  );

  // --- SkeletalMesh yolu (faz 3b) -------------------------------------------
  if (isSkeletal) {
    const r = new MeshReader(buf, target.dataPos, buf.length, opened.names, notes);
    const props: SkelPropsAccess = {
      bHasVertexColors: findPropBool(target.props, "bHasVertexColors") ?? false,
      numVertexColorChannels: findPropNumber(target.props, "NumVertexColorChannels") ?? 0,
      bEnablePerPolyCollision: findPropBool(target.props, "bEnablePerPolyCollision") ?? false,
    };
    if (props.bHasVertexColors) {
      notes.push(`bHasVertexColors=true (property) - renk buffer'lari okunacak (kanal: ${props.numVertexColorChannels})`);
    }
    const skel = parseSkeletalRenderData(r, summary, gates, props);
    if (!skel || r.failed) {
      return {
        ...emptyResult(target.name, summary.engineVersion, target.className),
        kind: "skeletalmesh",
        notes,
        error: r.failed ? "skeletal render data yuruyusu basarisiz" : "skeletal render data cozulemedi",
      };
    }
    const totalVertices = skel.lods.reduce((a, l) => a + l.vertexCount, 0);
    const totalTriangles = skel.lods.reduce((a, l) => a + l.triangleCount, 0);
    if (skel.lods.length > 0) {
      notes.push(
        `LOD ozeti: ${skel.lods.map((l) => `L${l.lodIndex}:${l.vertexCount}v/${l.triangleCount}t/${l.sectionCount}s${l.influences ? "(+skin)" : ""}`).join(", ")}`,
      );
    }
    notes.push(`ref-skeleton: ${skel.bones.length} kemik${skel.materials.length > 0 ? `, ${skel.materials.length} materyal slotu` : ""}`);
    void fileName;
    return {
      ok: true,
      engineVersion: summary.engineVersion,
      exportName: target.name,
      className: target.className,
      kind: "skeletalmesh",
      lodCount: skel.lods.length,
      lods: skel.lods,
      totalVertices,
      totalTriangles,
      complete: skel.lods.length > 0 && skel.lods.some((l) => l.vertexCount > 0),
      notes,
      bones: skel.bones,
      bonePoses: skel.poses,
      materials: skel.materials,
      bounds: skel.bounds ?? undefined,
    };
  }

  // --- StaticMesh yolu (faz 3) ----------------------------------------------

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

function emptyResult(exportName: string, engineVersion: string, className = "StaticMesh"): Omit<MeshParseResult, "notes" | "error"> {
  return {
    ok: false,
    engineVersion,
    exportName,
    className,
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
    // faz 3b: skin agirliklari (JOINTS_0 u16x4 + WEIGHTS_0 f32x4)
    if (lod.influences && lod.influences.joints.length === lod.vertexCount * 4) {
      const jBuf = Buffer.alloc(lod.vertexCount * 8);
      for (let i = 0; i < lod.vertexCount * 4; i++) jBuf.writeUInt16LE(lod.influences.joints[i] & 0xffff, i * 2);
      const jView = pushView(jBuf, 34962);
      attributes.JOINTS_0 = pushAccessor(jView, 5123, lod.vertexCount, "VEC4");
      const wBuf = Buffer.from(lod.influences.weights.buffer, lod.influences.weights.byteOffset, lod.influences.weights.byteLength);
      const wView = pushView(wBuf, 34962);
      attributes.WEIGHTS_0 = pushAccessor(wView, 5126, lod.vertexCount, "VEC4");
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

  // --- faz 3b: skin kurulumu (ref-skeleton bind pozlari -> IBM + bone node'lar)
  const canSkin = !!(
    result.bones &&
    result.bonePoses &&
    result.bones.length > 0 &&
    result.bones.length === result.bonePoses.length &&
    usable.some((l) => l.influences)
  );
  let skinEntry: { skin: Record<string, unknown>; boneNodes: Record<string, unknown>[] } | null = null;
  if (canSkin) {
    skinEntry = buildGltfSkin(result, pushView, pushAccessor, nodes.length);
  }

  const gltf: Record<string, unknown> = {
    asset: { version: "2.0", generator: "DumperPro Online - UE StaticMesh/SkeletalMesh export" },
    scene: 0,
    scenes: [{ nodes: nodes.map((_, i) => i) }],
    nodes,
    meshes,
    materials: materials.slice(0, Math.max(1, materialCount)),
    accessors,
    bufferViews,
    buffers: [{ byteLength: binChunks.reduce((a, b) => a + b.length, 0) }],
  };
  if (skinEntry) {
    // mesh node'larina skin bagla; bone node'lari nodes'a ekle (scene disi)
    for (const node of nodes) {
      node.skin = 0;
    }
    gltf.skins = [skinEntry.skin];
    gltf.nodes = [...nodes, ...skinEntry.boneNodes];
  }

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
// glTF skin kurulumu (faz 3b): bind pozlardan inverse bind matrices + bone
// node hiyerarsisi. Matrisler kolon-major (glTF 2.0 zorunlulugu).
// ---------------------------------------------------------------------------

type PushViewFn = (data: Buffer, target?: number) => number;
type PushAccFn = (view: number, componentType: number, count: number, type: string, minMax?: { min: number[]; max: number[] }) => number;

function quatToMat4(x: number, y: number, z: number, w: number): number[] {
  // kolon-major donme matrisi
  const xx = x * x, yy = y * y, zz = z * z;
  const xy = x * y, xz = x * z, yz = y * z;
  const wx = w * x, wy = w * y, wz = w * z;
  return [
    1 - 2 * (yy + zz), 2 * (xy + wz), 2 * (xz - wy), 0,
    2 * (xy - wz), 1 - 2 * (xx + zz), 2 * (yz + wx), 0,
    2 * (xz + wy), 2 * (yz - wx), 1 - 2 * (xx + yy), 0,
    0, 0, 0, 1,
  ];
}

function composeTrs(p: MeshBonePoseX): number[] {
  const r = quatToMat4(p.rotation[0], p.rotation[1], p.rotation[2], p.rotation[3]);
  // scale: kolonlara uygula
  for (let c = 0; c < 3; c++) {
    for (let k = 0; k < 3; k++) {
      r[c * 4 + k] *= p.scale[c];
    }
  }
  r[12] = p.translation[0];
  r[13] = p.translation[1];
  r[14] = p.translation[2];
  return r;
}

function mat4Mul(a: number[], b: number[]): number[] {
  // kolon-major: out[c*4+k] = sum_j a[j*4+k] * b[c*4+j]
  const out = new Array<number>(16).fill(0);
  for (let c = 0; c < 4; c++) {
    for (let k = 0; k < 4; k++) {
      let s = 0;
      for (let j = 0; j < 4; j++) s += a[j * 4 + k] * b[c * 4 + j];
      out[c * 4 + k] = s;
    }
  }
  return out;
}

function mat4Invert(m: number[]): number[] {
  // genel 4x4 ters (kolon-major giris/cikis)
  const a00 = m[0], a01 = m[1], a02 = m[2], a03 = m[3];
  const a10 = m[4], a11 = m[5], a12 = m[6], a13 = m[7];
  const a20 = m[8], a21 = m[9], a22 = m[10], a23 = m[11];
  const a30 = m[12], a31 = m[13], a32 = m[14], a33 = m[15];
  const b00 = a00 * a11 - a01 * a10;
  const b01 = a00 * a12 - a02 * a10;
  const b02 = a00 * a13 - a03 * a10;
  const b03 = a01 * a12 - a02 * a11;
  const b04 = a01 * a13 - a03 * a11;
  const b05 = a02 * a13 - a03 * a12;
  const b06 = a20 * a31 - a21 * a30;
  const b07 = a20 * a32 - a22 * a30;
  const b08 = a20 * a33 - a23 * a30;
  const b09 = a21 * a32 - a22 * a31;
  const b10 = a21 * a33 - a23 * a31;
  const b11 = a22 * a33 - a23 * a32;
  let det = b00 * b11 - b01 * b10 + b02 * b09 + b03 * b08 - b04 * b07 + b05 * b06;
  if (Math.abs(det) < 1e-12) det = 1e-12;
  const inv = 1 / det;
  return [
    (a11 * b11 - a12 * b10 + a13 * b09) * inv,
    (a02 * b10 - a01 * b11 - a03 * b09) * inv,
    (a31 * b05 - a32 * b04 + a33 * b03) * inv,
    (a22 * b04 - a21 * b05 - a23 * b03) * inv,
    (a12 * b08 - a10 * b11 - a13 * b07) * inv,
    (a00 * b11 - a02 * b08 + a03 * b07) * inv,
    (a32 * b02 - a30 * b05 - a33 * b01) * inv,
    (a20 * b05 - a22 * b02 + a23 * b01) * inv,
    (a10 * b10 - a11 * b08 + a13 * b06) * inv,
    (a01 * b08 - a00 * b10 - a03 * b06) * inv,
    (a30 * b04 - a31 * b02 + a33 * b00) * inv,
    (a21 * b02 - a20 * b04 - a23 * b00) * inv,
    (a11 * b07 - a10 * b09 - a12 * b06) * inv,
    (a00 * b09 - a01 * b07 + a02 * b06) * inv,
    (a31 * b01 - a30 * b03 - a32 * b00) * inv,
    (a20 * b03 - a21 * b01 + a22 * b00) * inv,
  ];
}

function buildGltfSkin(
  result: MeshParseResult,
  pushView: PushViewFn,
  pushAccessor: PushAccFn,
  nodeBase: number,
): { skin: Record<string, unknown>; boneNodes: Record<string, unknown>[] } | null {
  const bones = result.bones!;
  const poses = result.bonePoses!;
  const n = bones.length;
  const globals: number[][] = new Array(n);
  for (let i = 0; i < n; i++) {
    const local = composeTrs(poses[i]);
    const parent = bones[i].parentIndex;
    globals[i] = parent >= 0 && parent < i ? mat4Mul(globals[parent], local) : local;
  }
  // IBM buffer (B * 64B)
  const ibm = Buffer.alloc(n * 64);
  for (let i = 0; i < n; i++) {
    const inv = mat4Invert(globals[i]);
    for (let k = 0; k < 16; k++) ibm.writeFloatLE(inv[k], i * 64 + k * 4);
  }
  const ibmView = pushView(ibm);
  const ibmAcc = pushAccessor(ibmView, 5126, n, "MAT4");

  const boneNodes: Record<string, unknown>[] = [];
  const children: number[][] = Array.from({ length: n }, () => []);
  let root = -1;
  for (let i = 0; i < n; i++) {
    const parent = bones[i].parentIndex;
    if (parent >= 0 && parent < n) children[parent].push(nodeBase + i);
    else if (root < 0) root = nodeBase + i;
  }
  for (let i = 0; i < n; i++) {
    const p = poses[i];
    boneNodes.push({
      name: bones[i].name,
      translation: [p.translation[0], p.translation[1], p.translation[2]],
      rotation: [p.rotation[0], p.rotation[1], p.rotation[2], p.rotation[3]],
      scale: [p.scale[0], p.scale[1], p.scale[2]],
      ...(children[i].length > 0 ? { children: children[i] } : {}),
    });
  }
  const skin = {
    inverseBindMatrices: ibmAcc,
    joints: bones.map((_, i) => nodeBase + i),
    skeleton: root >= 0 ? root : nodeBase,
  };
  return { skin, boneNodes };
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
