// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/mesh - UE StaticMesh render data + WebGL onizleme
// (D-4 faz 3: FModel/Snooper web karsiligi - CUE4Parse davranisi referans)
//
// Qparam:
//   ?format=json (varsayilan) | glb (binary glTF 2.0 indir) | obj (Wavefront)
//   ?lod=<N>     - LOD secimi (varsayilan 0; glb/obj icin: tum LOD'lar)
//   ?export=<i>  - StaticMesh export secimi (varsayilan: ilk StaticMesh)
//   ?newformat=1|0 - 4.21-4.23 format belirsizliginde zorlama
//   ?full=1      - viewer yuku vertex kepenkini kaldira (dikkat: buyuk)
//
// Kardes .uexp eslestirme: ayni parentId (klasor grubu) icinde
// <temel>.uexp dosyasi; parent'siz yuklemelerde en yeni aday denenir.
// Kardes .usmap eslestirmesi assetdeep route ile ayni (explicit/sibling/recent).
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parseUassetDeepInfo } from "@/lib/analysis/ueasset";
import { parseUsmap } from "@/lib/analysis/usmap";
import { parseUassetMesh, meshToGlb, meshToObj } from "@/lib/analysis/mesh";
import type { MeshBonePoseX } from "@/lib/analysis/mesh";
import type { UsmapInfo } from "@/lib/analysis/types";

export const dynamic = "force-dynamic";

const VIEW_VERTEX_CAP = 400_000; // JSON yuku icin varsayilan vertex kepenki

function b64FromView(arr: Float32Array | Uint32Array | Uint8Array): string {
  return Buffer.from(arr.buffer, arr.byteOffset, arr.byteLength).toString("base64");
}

/** bind pozlari duz float akisine acar (kemik basina 10: quat xyzw + trans xyz + scale xyz) */
function skelPosesToFloats(poses: MeshBonePoseX[]): Float32Array {
  const out = new Float32Array(poses.length * 10);
  poses.forEach((p, i) => {
    out[i * 10] = p.rotation[0];
    out[i * 10 + 1] = p.rotation[1];
    out[i * 10 + 2] = p.rotation[2];
    out[i * 10 + 3] = p.rotation[3];
    out[i * 10 + 4] = p.translation[0];
    out[i * 10 + 5] = p.translation[1];
    out[i * 10 + 6] = p.translation[2];
    out[i * 10 + 7] = p.scale[0];
    out[i * 10 + 8] = p.scale[1];
    out[i * 10 + 9] = p.scale[2];
  });
  return out;
}

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  const row = await db.upload.findUnique({
    where: { id },
    include: { analysis: true },
  });
  if (!row) {
    return NextResponse.json({ ok: false, error: "Dosya bulunamadi" }, { status: 404 });
  }
  const kind = row.analysis?.kind ?? "";
  if (kind !== "uasset" && kind !== "umap") {
    return NextResponse.json({ ok: false, error: "Bu dosya uasset/umap degil" }, { status: 400 });
  }

  let asset: Buffer;
  try {
    asset = fs.readFileSync(row.savedPath);
  } catch {
    return NextResponse.json({ ok: false, error: "Disk dosyasi okunamadi" }, { status: 404 });
  }

  // --- kardes .uexp eslestirme ----------------------------------------------
  // cooked paketlerde export verisi .uexp'e tasanir; birlesik akis (UAssetAPI)
  let uexp: Buffer | null = null;
  let uexpMeta: { id: string; fileName: string; matched: "sibling" | "recent" } | null = null;
  const baseName = row.fileName.replace(/\.(uasset|umap)$/i, "");
  const uexpCandidates = await db.upload.findMany({
    where: {
      id: { not: row.id },
      ...(row.parentId ? { parentId: row.parentId } : {}),
      fileName: { in: [`${baseName}.uexp`, `${baseName}.UEXP`] },
    },
    orderBy: { createdAt: "desc" },
    take: 5,
  });
  for (const cand of uexpCandidates) {
    try {
      const b = fs.readFileSync(cand.savedPath);
      uexp = b;
      uexpMeta = { id: cand.id, fileName: cand.fileName, matched: row.parentId ? "sibling" : "recent" };
      break;
    } catch {
      // sonraki aday
    }
  }
  if (!uexp && !row.parentId) {
    // parent'siz yuklemede genel arama (en yeni uexp adayi)
    const generic = await db.upload.findMany({
      where: { id: { not: row.id }, fileName: `${baseName}.uexp` },
      orderBy: { createdAt: "desc" },
      take: 3,
    });
    for (const cand of generic) {
      try {
        uexp = fs.readFileSync(cand.savedPath);
        uexpMeta = { id: cand.id, fileName: cand.fileName, matched: "recent" };
        break;
      } catch {
        // sonraki aday
      }
    }
  }

  // --- kardes .usmap eslestirmesi (unversioned mesh property yuruyusu) ------
  let mappings: UsmapInfo | null = null;
  const explicitUsmapId = req.nextUrl.searchParams.get("usmap");
  if (explicitUsmapId) {
    const u = await db.upload.findUnique({ where: { id: explicitUsmapId } });
    if (u) {
      try {
        const m = parseUsmap(fs.readFileSync(u.savedPath));
        if (m && m.valid) mappings = m;
      } catch {
        // durust: okunamayan usmap atlanir
      }
    }
  }
  if (!mappings) {
    const candidates = await db.upload.findMany({
      where: {
        id: { not: row.id },
        ...(row.parentId ? { parentId: row.parentId } : {}),
        analysis: { kind: "usmap" },
      },
      orderBy: { createdAt: "desc" },
      take: 5,
    });
    for (const cand of candidates) {
      try {
        const m = parseUsmap(fs.readFileSync(cand.savedPath));
        if (m && m.valid) {
          mappings = m;
          break;
        }
      } catch {
        // sonraki aday
      }
    }
  }

  // --- derin parse (property yuruyusu -> dataPos) ----------------------------
  const joined = uexp ? Buffer.concat([asset, uexp]) : asset;
  const deep = parseUassetDeepInfo(joined, mappings ?? undefined);
  if (!deep) {
    return NextResponse.json({ ok: false, error: "UAsset magic bulunamadi" }, { status: 404 });
  }

  const exportParam = req.nextUrl.searchParams.get("export");
  const newFormatParam = req.nextUrl.searchParams.get("newformat");
  const result = parseUassetMesh(asset, uexp, row.fileName, deep.exports, {
    exportIndex: exportParam !== null && exportParam !== "" ? Number(exportParam) : undefined,
    newFormat: newFormatParam === null ? undefined : newFormatParam === "1",
  });
  if (!result) {
    return NextResponse.json(
      { ok: false, error: "StaticMesh export bulunamadi (kardes .uexp ile birlikte yukleyin)" },
      { status: 404 },
    );
  }

  const format = (req.nextUrl.searchParams.get("format") ?? "json").toLowerCase();
  const lodParam = req.nextUrl.searchParams.get("lod");

  if (format === "glb") {
    const lodFilter = lodParam !== null && lodParam !== "" ? Number(lodParam) : undefined;
    const glb = meshToGlb(result, Number.isFinite(lodFilter) ? lodFilter : undefined);
    if (!glb) {
      return NextResponse.json({ ok: false, error: "GLB uretilemedi (vertex/index yok ya da kepenk)" }, { status: 404 });
    }
    return new NextResponse(new Uint8Array(glb), {
      status: 200,
      headers: {
        "Content-Type": "model/gltf-binary",
        "Content-Disposition": `attachment; filename="${encodeURIComponent(row.fileName.replace(/\.(uasset|umap)$/i, ""))}.glb"`,
      },
    });
  }

  if (format === "obj") {
    const lodFilter = lodParam !== null && lodParam !== "" ? Number(lodParam) : undefined;
    const obj = meshToObj(result, Number.isFinite(lodFilter) ? lodFilter : undefined);
    if (!obj) {
      return NextResponse.json({ ok: false, error: "OBJ uretilemedi (vertex/index yok)" }, { status: 404 });
    }
    return new NextResponse(obj, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": `attachment; filename="${encodeURIComponent(row.fileName.replace(/\.(uasset|umap)$/i, ""))}.obj"`,
      },
    });
  }

  // --- JSON: ozet + secili LOD viewer yuku ----------------------------------
  const lodIndex = lodParam !== null && lodParam !== "" ? Math.max(0, Number(lodParam) || 0) : 0;
  const lod = result.lods.find((l) => l.lodIndex === lodIndex) ?? result.lods[0];
  const full = req.nextUrl.searchParams.get("full") === "1";
  let truncated = false;
  let viewLod = lod;
  if (lod && !full && lod.vertexCount > VIEW_VERTEX_CAP) {
    truncated = true;
    // kepenkli gosterim: ilk VIEW_VERTEX_CAP vertex + buna uyan indexler
    const cappedPos = lod.positions.slice(0, VIEW_VERTEX_CAP * 3);
    const cappedNrm = lod.normals.length === lod.vertexCount * 3 ? lod.normals.slice(0, VIEW_VERTEX_CAP * 3) : new Float32Array(0);
    const cappedUv = lod.uvs.length === lod.vertexCount * 2 ? lod.uvs.slice(0, VIEW_VERTEX_CAP * 2) : new Float32Array(0);
    let idxLimit = lod.indices.length;
    for (let i = 0; i < lod.indices.length; i += 3) {
      if (lod.indices[i] >= VIEW_VERTEX_CAP || lod.indices[i + 1] >= VIEW_VERTEX_CAP || lod.indices[i + 2] >= VIEW_VERTEX_CAP) {
        idxLimit = i;
        break;
      }
    }
    const cappedIdx = lod.indices.slice(0, Math.floor(idxLimit / 3) * 3);
    const cappedCol = lod.colors && lod.colors.length === lod.vertexCount * 4 ? lod.colors.slice(0, VIEW_VERTEX_CAP * 4) : undefined;
    const cappedInf =
      lod.influences && lod.influences.joints.length === lod.vertexCount * 4
        ? {
            joints: lod.influences.joints.slice(0, VIEW_VERTEX_CAP * 4),
            weights: lod.influences.weights.slice(0, VIEW_VERTEX_CAP * 4),
          }
        : undefined;
    viewLod = {
      ...lod,
      vertexCount: VIEW_VERTEX_CAP,
      triangleCount: Math.floor(cappedIdx.length / 3),
      indexCount: cappedIdx.length,
      positions: cappedPos,
      normals: cappedNrm,
      uvs: cappedUv,
      indices: cappedIdx,
      colors: cappedCol,
      sections: cappedIdx.length === lod.indices.length ? lod.sections : [],
      ...(cappedInf ? { influences: cappedInf } : {}),
    };
  }

  const lodSummaries = result.lods.map((l) => ({
    lodIndex: l.lodIndex,
    vertexCount: l.vertexCount,
    triangleCount: l.triangleCount,
    sectionCount: l.sectionCount,
    numTexCoords: l.numTexCoords,
    useFullPrecisionUVs: l.useFullPrecisionUVs,
    useHighPrecisionTangents: l.useHighPrecisionTangents,
    hasColors: l.hasColors,
    indices32: l.indices32,
    maxDeviation: l.maxDeviation,
    sections: l.sections,
    hasSkin: !!l.influences,
    hasRequiredBones: !!l.requiredBones,
  }));

  const view = viewLod
    ? {
        lodIndex: viewLod.lodIndex,
        vertexCount: viewLod.vertexCount,
        triangleCount: viewLod.triangleCount,
        truncated,
        indices32: viewLod.indices32,
        sections: viewLod.sections,
        positionsB64: b64FromView(viewLod.positions),
        normalsB64: viewLod.normals.length > 0 ? b64FromView(viewLod.normals) : null,
        uvsB64: viewLod.uvs.length > 0 ? b64FromView(viewLod.uvs) : null,
        colorsB64: viewLod.colors && viewLod.colors.length > 0 ? b64FromView(viewLod.colors) : null,
        indicesB64: b64FromView(viewLod.indices),
        // faz 3b: skeletal payload (kemikler + bind pozlari + skin agirliklari)
        bones: result.bones,
        materials: result.materials,
        bounds: result.bounds,
        bonePosesB64:
          viewLod.influences && result.bonePoses && result.bonePoses.length > 0
            ? b64FromView(skelPosesToFloats(result.bonePoses))
            : null,
        influencesB64:
          viewLod.influences && viewLod.influences.joints.length === viewLod.vertexCount * 4
            ? {
                // joints: u16 -> ayni baytlarin u32 gorunumu (element = length/2)
                jointsB64: b64FromView(
                  new Uint32Array(
                    viewLod.influences.joints.buffer,
                    viewLod.influences.joints.byteOffset,
                    viewLod.influences.joints.length >> 1,
                  ),
                ),
                weightsB64: b64FromView(viewLod.influences.weights),
              }
            : null,
      }
    : null;

  return NextResponse.json({
    ok: true,
    mesh: {
      exportName: result.exportName,
      className: result.className,
      engineVersion: result.engineVersion,
      lodCount: result.lodCount,
      totalVertices: result.totalVertices,
      totalTriangles: result.totalTriangles,
      complete: result.complete,
      boneCount: result.bones?.length,
      materialCount: result.materials?.length,
      lods: lodSummaries,
    },
    uexp: uexpMeta,
    notes: result.notes,
    error: result.error,
    view,
  });
}
