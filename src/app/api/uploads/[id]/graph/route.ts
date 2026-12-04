// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/graph - cagri grafigi + akis izi verisi
// (analysis.summary icindeki callGraph alanini dondurur; eski analizlerde
//  alan yoktur -> 404 "dosyayi yeniden analiz edin")
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";

import { db } from "@/lib/db";

export const dynamic = "force-dynamic";

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  const row = await db.upload.findUnique({
    where: { id },
    include: { analysis: true },
  });
  if (!row?.analysis) {
    return NextResponse.json({ ok: false, error: "Analiz bulunamadi" }, { status: 404 });
  }

  let summary: Record<string, unknown>;
  try {
    summary = JSON.parse(row.analysis.summary) as Record<string, unknown>;
  } catch {
    return NextResponse.json({ ok: false, error: "Analiz ozeti okunamadi" }, { status: 500 });
  }

  const callGraph = (summary as { callGraph?: unknown }).callGraph;
  if (!callGraph || typeof callGraph !== "object") {
    return NextResponse.json(
      { ok: false, error: "Graf verisi yok - dosyayi yeniden analiz edin" },
      { status: 404 },
    );
  }

  return NextResponse.json({ ok: true, callGraph });
}
