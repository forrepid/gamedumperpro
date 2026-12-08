// ----------------------------------------------------------------------------
// verify-savecorrelate.ts - B-7 (0.7.6) savecorrelate dogrulama kosucusu
//
// Calistir:
//   bun run scripts/verify-savecorrelate.ts
//
// Sentetik fiksturler (mulberry32 deterministik PRNG):
//   F1 ozdes dosyalar          -> tek same bolge, benzerlik 100
//   F2 alan ekleme (kayma)     -> shifted delta +16, changed <= 64
//   F3 yerinde degisim         -> changed tam aralik, same gerisi
//   F4 sona ekleme             -> added tam boyut
//   F5 kisaltma                -> removed tam boyut
//   F6 dolgu (boring) kenari   -> yanlis changed/shifted uretmemeli
//   F7 kayma + yerinde degisim -> ikisi ayri ayri tespit
//   F8 hata yollari            -> bos girdi ok:false
// Cikis kodu: 0 = tumu PASS, 1 = en az bir FAIL
// ----------------------------------------------------------------------------

import { correlateBuffers } from "../src/lib/analysis/savecorrelate";
import type { SaveCorrelation } from "../src/lib/analysis/savecorrelate";

let gChecks = 0;
let gFails = 0;

function checkTrue(what: string, ok: boolean, detail = ""): void {
  gChecks++;
  console.log(`[${ok ? "PASS" : "FAIL"}] ${what}${ok ? "" : ` | ${detail}`}`);
  if (!ok) gFails++;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function fillRand(buf: Uint8Array, seed: number, start = 0, end = buf.length): void {
  const rnd = mulberry32(seed);
  for (let i = start; i < end; i++) buf[i] = Math.floor(rnd() * 256) & 0xff;
}

function sum(c: SaveCorrelation): { same: number; shifted: number; changed: number; added: number; removed: number } {
  return {
    same: c.summary.sameBytes,
    shifted: c.summary.shiftedBytes,
    changed: c.summary.changedBytes,
    added: c.summary.addedBytes,
    removed: c.summary.removedBytes,
  };
}

// --- F1: ozdos dosyalar -------------------------------------------------------
{
  const a = new Uint8Array(4096);
  fillRand(a, 11);
  const r = correlateBuffers(a, a.slice());
  checkTrue("F1 ok", r.ok === true);
  if (r.ok) {
    checkTrue("F1 identical bayragi", r.identical);
    checkTrue("F1 tek same bolge", r.regions.length === 1 && r.regions[0].kind === "same");
    checkTrue("F1 benzerlik 100", r.summary.similarityPct === 100, String(r.summary.similarityPct));
  }
}

// --- F2: alan ekleme (16 bayt kayma) ------------------------------------------
{
  const sizeA = 320 + 2048 + 512;
  const a = new Uint8Array(sizeA);
  fillRand(a, 21, 0, 320); // header benzeri blok
  fillRand(a, 22, 320, sizeA); // govde + kuyruk
  const b = new Uint8Array(sizeA + 16);
  b.set(a.subarray(0, 320), 0);
  b.set(new Uint8Array([0xee, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0x02, 0x10]), 320);
  b.set(a.subarray(320), 336);

  const r = correlateBuffers(a, b);
  checkTrue("F2 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F2 shifted >= 2040", s.shifted >= 2040, `shifted=${s.shifted}`);
    checkTrue("F2 delta +16 histogramda", r.shiftHistogram.some((h) => h.delta === 16),
      JSON.stringify(r.shiftHistogram));
    checkTrue("F2 changed <= 64 (ekleme noktasi)", s.changed <= 64, `changed=${s.changed}`);
    checkTrue("F2 same >= 256 (header)", s.same >= 256, `same=${s.same}`);
    checkTrue("F2 added yok", s.added <= 64, `added=${s.added}`);
    checkTrue("F2 benzerlik >= 97", r.summary.similarityPct >= 97, String(r.summary.similarityPct));
  }
}

// --- F3: yerinde degisim (100 bayt) -------------------------------------------
{
  const a = new Uint8Array(4096);
  fillRand(a, 31);
  const b = a.slice();
  fillRand(b, 32, 1000, 1100);
  const r = correlateBuffers(a, b);
  checkTrue("F3 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F3 changed 64..192", s.changed >= 64 && s.changed <= 192, `changed=${s.changed}`);
    checkTrue("F3 same >= 3800", s.same >= 3800, `same=${s.same}`);
    checkTrue("F3 shifted yok", s.shifted === 0, `shifted=${s.shifted}`);
    checkTrue("F3 benzerlik >= 92", r.summary.similarityPct >= 92, String(r.summary.similarityPct));
  }
}

// --- F4: sona ekleme (300 bayt) ------------------------------------------------
{
  const a = new Uint8Array(4096);
  fillRand(a, 41);
  const b = new Uint8Array(4396);
  b.set(a, 0);
  fillRand(b, 42, 4096, 4396);
  const r = correlateBuffers(a, b);
  checkTrue("F4 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F4 added 236..364", s.added >= 236 && s.added <= 364, `added=${s.added}`);
    checkTrue("F4 same tam A", s.same >= 4032, `same=${s.same}`);
    checkTrue("F4 changed/shifted yok", s.changed === 0 && s.shifted === 0, `changed=${s.changed} shifted=${s.shifted}`);
  }
}

// --- F5: kisaltma (256 bayt) ----------------------------------------------------
{
  const a = new Uint8Array(4096);
  fillRand(a, 51);
  const b = a.slice(0, 3840);
  const r = correlateBuffers(a, b);
  checkTrue("F5 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F5 removed 192..320", s.removed >= 192 && s.removed <= 320, `removed=${s.removed}`);
    checkTrue("F5 same tam B", s.same >= 3780, `same=${s.same}`);
    checkTrue("F5 changed yok", s.changed === 0, `changed=${s.changed}`);
  }
}

// --- F6: dolgu (boring) kenari --------------------------------------------------
{
  const a = new Uint8Array(1000 + 4096);
  fillRand(a, 61, 0, 1000);
  // 1000..5096 sifir dolgu (boring)
  const b = new Uint8Array(1000 + 4096 + 300);
  b.set(a, 0);
  fillRand(b, 62, 5096, 5396);
  const r = correlateBuffers(a, b);
  checkTrue("F6 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F6 yanlis changed yok", s.changed === 0, `changed=${s.changed}`);
    checkTrue("F6 yanlis shifted yok", s.shifted === 0, `shifted=${s.shifted}`);
    checkTrue("F6 same >= 960 (veri bloklari)", s.same >= 960, `same=${s.same}`);
    checkTrue("F6 added var", s.added >= 256, `added=${s.added}`);
    checkTrue("F6 removed var (dolgu kaynagi)", s.removed >= 4000, `removed=${s.removed}`);
  }
}

// --- F7: kayma + yerinde degisim birlikte ---------------------------------------
{
  const sizeA = 320 + 2048 + 512;
  const a = new Uint8Array(sizeA);
  fillRand(a, 71, 0, 320);
  fillRand(a, 72, 320, sizeA);
  const b = new Uint8Array(sizeA + 16);
  b.set(a.subarray(0, 320), 0);
  b.set(new Uint8Array([0xee, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0x02, 0x10]), 320);
  b.set(a.subarray(320), 336);
  // yerinde degisim: A[800..850) -> B[816..866)
  fillRand(b, 73, 816, 866);

  const r = correlateBuffers(a, b);
  checkTrue("F7 ok", r.ok === true);
  if (r.ok) {
    const s = sum(r);
    checkTrue("F7 shifted >= 1900", s.shifted >= 1900, `shifted=${s.shifted}`);
    checkTrue("F7 changed 40..70", s.changed >= 40 && s.changed <= 70, `changed=${s.changed}`);
    const changedRegion = r.regions.find((x) => x.kind === "changed");
    checkTrue("F7 changed delta +16", changedRegion?.delta === 16, `delta=${changedRegion?.delta}`);
    checkTrue("F7 delta +16 histogramda", r.shiftHistogram.some((h) => h.delta === 16));
  }
}

// --- F8: hata yollari -----------------------------------------------------------
{
  const r1 = correlateBuffers(new Uint8Array(0), new Uint8Array(64));
  checkTrue("F8 bos girdi ok:false", r1.ok === false);
  const r2 = correlateBuffers(new Uint8Array(64), new Uint8Array(64));
  checkTrue("F2-ozdes kisayol ok", r2.ok === true && r2.ok && r2.identical);
}

console.log(`\nSAVECORRELATE VERIFY: ${gChecks - gFails}/${gChecks} PASS`);
process.exit(gFails ? 1 : 0);
