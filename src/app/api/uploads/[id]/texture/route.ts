// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/texture - doku cozucu route (0.7.0)
// Diskteki dosyayi okur; parseTexture + decodeTexture + encodePng ile PNG
// data URI doner. Info ozeti DB'deki analysis.summary'den (texture alan).
// Qparam: ?raw=1 -> ham bilgi (PNG uretmeden); ?ch=r|g|b|a -> kanal izolasyonu
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parseTexture, decodeTexture, encodePng } from "@/lib/analysis/texture";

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

  let buf: Buffer;
  try {
    buf = fs.readFileSync(row.savedPath);
  } catch {
    return NextResponse.json({ ok: false, error: "Disk dosyasi okunamadi" }, { status: 404 });
  }

  const info = parseTexture(buf, row.fileName);
  if (!info) {
    return NextResponse.json({ ok: false, error: "Doku konteyneri tespit edilmedi" }, { status: 404 });
  }

  const ch = (req.nextUrl.searchParams.get("ch") ?? "").toLowerCase(); // r|g|b|a
  if (req.nextUrl.searchParams.get("raw") === "1" || !info.decodable) {
    return NextResponse.json({ ok: true, info });
  }

  const dec = decodeTexture(buf, info);
  if (!dec) {
    return NextResponse.json(
      { ok: true, info, error: "cozulemedi (format/boyut limiti)" },
      { status: 200 },
    );
  }

  let rgba = dec.rgba;
  if (ch === "r" || ch === "g" || ch === "b" || ch === "a") {
    const mono = new Uint8Array(rgba.length);
    const idx = ch === "r" ? 0 : ch === "g" ? 1 : ch === "b" ? 2 : 3;
    for (let i = 0; i < dec.width * dec.height; i++) {
      const v = rgba[i * 4 + idx];
      mono[i * 4] = v;
      mono[i * 4 + 1] = v;
      mono[i * 4 + 2] = v;
      mono[i * 4 + 3] = 255;
    }
    rgba = mono;
  }

  const png = encodePng(rgba, dec.width, dec.height);
  if (!png) {
    return NextResponse.json({ ok: true, info, error: "PNG uretilemedi" }, { status: 200 });
  }

  return NextResponse.json({
    ok: true,
    info,
    image: {
      width: dec.width,
      height: dec.height,
      dataUri: `data:image/png;base64,${png.toString("base64")}`,
      size: png.length,
    },
  });
}
