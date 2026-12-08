// ----------------------------------------------------------------------------
// /api/uploads/[id]/savecorrelate - B-7 (0.7.6): save alan-kaydirma korelasyonu
//   POST ?otherId=<upload-id>   (veya JSON govde: { otherId })
//
// Iki yukleme arasinda blok-duzeyi korelasyon calistirir (rsync semantigi,
// kaymaya-dayanikli): yerinde ayni / KAYDIRILMIS / yerinde degismis / eklenmis
// / cikarilmis bolgeler + kayma histogrami. BinFold chunk GUID'lerinin save
// karsiligi - oyun guncellemesi alan eklediginde hangi bolumlerin kaydigini
// gosterir (save sema cikarimi v2).
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { correlateBuffers, type SaveCorrelation } from "@/lib/analysis/savecorrelate";

export const dynamic = "force-dynamic";
export const maxDuration = 120;

interface CorrelateResponse {
  ok: boolean;
  correlation?: SaveCorrelation;
  fileA?: { id: string; fileName: string; size: number };
  fileB?: { id: string; fileName: string; size: number };
  error?: string;
}

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const body: { otherId?: string } = await req.json().catch(() => ({}));
  const otherId = req.nextUrl.searchParams.get("otherId") ?? body.otherId;

  if (!otherId || typeof otherId !== "string") {
    return NextResponse.json<CorrelateResponse>(
      { ok: false, error: "otherId gerekli: POST /api/uploads/<id>/savecorrelate?otherId=<id>" },
      { status: 400 },
    );
  }
  if (otherId === id) {
    return NextResponse.json<CorrelateResponse>(
      { ok: false, error: "otherId hedefin kendisi olamaz - iki farkli save secin" },
      { status: 400 },
    );
  }

  try {
    const rows = await db.upload.findMany({
      where: { id: { in: [id, otherId] } },
      select: { id: true, fileName: true, savedPath: true, size: true },
    });
    const rowA = rows.find((r) => r.id === id);
    const rowB = rows.find((r) => r.id === otherId);
    if (!rowA || !rowB) {
      return NextResponse.json<CorrelateResponse>(
        { ok: false, error: !rowA ? "kaynak yukleme bulunamadi" : "karsilastirilacak yukleme bulunamadi" },
        { status: 404 },
      );
    }

    const bufA = await fs.promises.readFile(rowA.savedPath);
    const bufB = await fs.promises.readFile(rowB.savedPath);

    const correlation = correlateBuffers(
      new Uint8Array(bufA.buffer, bufA.byteOffset, bufA.length),
      new Uint8Array(bufB.buffer, bufB.byteOffset, bufB.length),
    );
    if (!correlation.ok) {
      return NextResponse.json<CorrelateResponse>({ ok: false, error: correlation.error }, { status: 400 });
    }

    return NextResponse.json<CorrelateResponse>({
      ok: true,
      correlation,
      fileA: { id: rowA.id, fileName: rowA.fileName, size: rowA.size },
      fileB: { id: rowB.id, fileName: rowB.fileName, size: rowB.size },
    });
  } catch (e) {
    const msg = e instanceof Error ? e.message : "korelasyon hatasi";
    return NextResponse.json<CorrelateResponse>({ ok: false, error: msg }, { status: 500 });
  }
}
