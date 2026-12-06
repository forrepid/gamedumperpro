// ----------------------------------------------------------------------------
// GET /api/uploads/[id]/pakindex - UE pak v10/v11 derin index route (0.7.0 D-4)
// parsePakIndex ile birincil index + tam dizin indexi JSON olarak doner.
// Qparam: ?key=<64 hex> -> AES-256-ECB sifreli index cozumleme (kullanici
// anahtari; diskte ve DB'de SAKLANMAZ - yalnizca istek omru).
// ----------------------------------------------------------------------------

import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs";

import { db } from "@/lib/db";
import { parsePakIndex } from "@/lib/analysis/pakindex";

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

  // kaba pak kontrolu: footer magic (hizli)
  let looksPak = false;
  const scanStart = Math.max(0, buf.length - 1024);
  for (let i = buf.length - 4; i >= scanStart; i--) {
    if (buf.readUInt32LE(i) === 0x5a6f12e1) {
      looksPak = true;
      break;
    }
  }
  if (!looksPak) {
    return NextResponse.json({ ok: false, error: "PAK footer magic bulunamadi" }, { status: 400 });
  }

  const keyHex = req.nextUrl.searchParams.get("key") ?? undefined;
  // guvenlik: anahtar yalnizca 64 hex karakter kabul edilir
  const safeKey = keyHex && /^[0-9a-fA-F]{64}$/.test(keyHex) ? keyHex : undefined;

  let info;
  try {
    info = parsePakIndex(buf, safeKey);
  } catch (e) {
    return NextResponse.json({
      ok: false,
      error: `Pak index cozumleme hatasi: ${e instanceof Error ? e.message : String(e)}`,
    }, { status: 500 });
  }

  if (!info) {
    return NextResponse.json({ ok: false, error: "PAK index okunamadi" }, { status: 400 });
  }

  return NextResponse.json({ ok: true, info });
}
