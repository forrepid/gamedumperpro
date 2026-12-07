// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/assetdeep - UE asset derin okuyucu route (0.7.0)
// Diskteki .uasset/.umap'i parseUassetDeep ile TAM cozer (DB'deki ozet ilk
// 48 export ile sinirli; bu route tam agaci doner).
// Qparam: ?json=1 -> indirme icin sade JSON govde
//         ?usmap=<uploadId> -> acik .usmap sema secimi
//         ?meta=1 -> yalnizca eslesme metasi (hizli: unversioned bayragi +
//                   usmap eslesmesi; tam agac parse edilmez)
// 0.7.3: kardes .usmap eslestirme - ayni klasor grubunda (ayni parentId)
// gecerli bir .usmap varsa unversioned asset'lerde schema tabanli property
// yuruyusu yapilir (unversioned.ts); parent'siz yuklemelerde en son gecerli
// usmap denenir. Yanit "usmap" alaninda eslesme metasi doner.
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parseUassetDeep, uassetToJson } from "@/lib/analysis/ueasset";
import { parseUsmap } from "@/lib/analysis/usmap";
import type { UsmapInfo } from "@/lib/analysis/types";

export const dynamic = "force-dynamic";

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

  let buf: Buffer;
  try {
    buf = fs.readFileSync(row.savedPath);
  } catch {
    return NextResponse.json({ ok: false, error: "Disk dosyasi okunamadi" }, { status: 404 });
  }

  // --- 0.7.3: kardes .usmap eslestirme --------------------------------------
  // 1) ?usmap=<id> acik secim; 2) ayni parentId (klasor grubu) icinde en son
  // gecerli usmap; 3) parent'siz yuklemelerde en son gecerli usmap (tahmini).
  let mappings: UsmapInfo | null = null;
  let usmapMeta: { id: string; fileName: string; matched: "explicit" | "sibling" | "recent" } | null = null;
  const explicitUsmapId = req.nextUrl.searchParams.get("usmap");
  const metaOnly = req.nextUrl.searchParams.get("meta") === "1";
  if (explicitUsmapId) {
    const u = await db.upload.findUnique({ where: { id: explicitUsmapId } });
    if (u) {
      try {
        const m = parseUsmap(fs.readFileSync(u.savedPath));
        if (m && m.valid) {
          mappings = m;
          usmapMeta = { id: u.id, fileName: u.fileName, matched: "explicit" };
        }
      } catch {
        // durust: okunamayan usmap sessizce atlanir (meta null kalir)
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
          usmapMeta = {
            id: cand.id,
            fileName: cand.fileName,
            matched: row.parentId ? "sibling" : "recent",
          };
          break;
        }
      } catch {
        // sonraki adaya gec
      }
    }
  }

  // meta=1: tam agac yerine yalnizca bayrak + eslesme metasi (hizli; usmap
  // verilmedigi icin unversioned yuruyusu da atlanir - ucuz cagri)
  if (metaOnly) {
    const quick = parseUassetDeep(buf);
    if (!quick) {
      return NextResponse.json({ ok: false, error: "UAsset magic bulunamadi" }, { status: 404 });
    }
    return NextResponse.json({
      ok: true,
      unversioned: (quick.packageFlags & 0x00000010) !== 0,
      usmap: usmapMeta,
      usmapVersion: mappings?.version,
      usmapStructs: mappings?.structs.length ?? 0,
      usmapEnums: mappings?.enums.length ?? 0,
    });
  }

  const info = parseUassetDeep(buf, mappings ?? undefined);
  if (!info) {
    return NextResponse.json({ ok: false, error: "UAsset magic bulunamadi" }, { status: 404 });
  }

  // 0.7.2: route govde korumasi - kismet komut listesi export basina 512
  // (ozet zaten var; tam liste buyuk Blueprint'lerde MByte'lar tasiyabilir)
  for (const e of info.exports) {
    if (e.insns && e.insns.length > 512) e.insns = e.insns.slice(0, 512);
  }

  if (req.nextUrl.searchParams.get("json") === "1") {
    return new NextResponse(uassetToJson(info), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${encodeURIComponent(row.fileName)}.json"`,
      },
    });
  }

  return NextResponse.json({ ok: true, info, usmap: usmapMeta });
}
