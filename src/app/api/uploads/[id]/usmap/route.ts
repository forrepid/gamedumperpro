// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/usmap - .usmap sema route (0.7.2, D-3 faz 3)
// Diskteki .usmap'i parseUsmap ile cozer (DB'deki ozet ilk 500 enum/struct;
// bu route tam tablolari doner).
// Qparam: ?json=1 -> indirme icin sade JSON govde
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parseUsmap, usmapToJson } from "@/lib/analysis/usmap";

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
  if (kind !== "usmap") {
    return NextResponse.json({ ok: false, error: "Bu dosya usmap degil" }, { status: 400 });
  }

  let buf: Buffer;
  try {
    buf = fs.readFileSync(row.savedPath);
  } catch {
    return NextResponse.json({ ok: false, error: "Disk dosyasi okunamadi" }, { status: 404 });
  }

  const info = parseUsmap(buf);
  if (!info) {
    return NextResponse.json({ ok: false, error: "usmap magic bulunamadi" }, { status: 404 });
  }

  if (req.nextUrl.searchParams.get("json") === "1") {
    return new NextResponse(usmapToJson(info), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${encodeURIComponent(row.fileName)}.json"`,
      },
    });
  }

  return NextResponse.json({ ok: true, info });
}
