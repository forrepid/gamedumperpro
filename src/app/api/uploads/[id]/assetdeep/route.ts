// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/assetdeep - UE asset derin okuyucu route (0.7.0)
// Diskteki .uasset/.umap'i parseUassetDeep ile TAM cozer (DB'deki ozet ilk
// 48 export ile sinirli; bu route tam agaci doner).
// Qparam: ?json=1 -> indirme icin sade JSON govde
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parseUassetDeep, uassetToJson } from "@/lib/analysis/ueasset";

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

  const info = parseUassetDeep(buf);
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

  return NextResponse.json({ ok: true, info });
}
