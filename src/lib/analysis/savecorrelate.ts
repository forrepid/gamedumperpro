// ----------------------------------------------------------------------------
// savecorrelate.ts - B-7 (0.7.6): save sema cikarimi v2
// "farkli oyun kayitlari arasinda alan-kaydirma korelasyonu"
// (CAPABILITIES oneri havuzu B-7: "binfold GUID'leri save chunk'larina")
//
// Ne yapar:
//   Iki save dosyasi (GVAS .sav / Steam .vdf / ham ikili) arasinda blok-duzeyi
//   esleme yapar ve hangi bolgelerin yerinde ayni, KAYDIRILMIS (oyun
//   guncellemesi yeni alan eklendiginde baki olarak kayan kisim), yerinde
//   degismis, eklenmis veya cikarilmis oldugunu raporlar. BinFold'un WARP
//   fonksiyon GUID'lerinin save-chunk karsiligi: her 64-bayt pencere guclu
//   bir parmak izi alir; eslesen pencereler sabit-delta zincirlerine
//   birlestirilir.
//
// Yontem (rsync/librsync semantiği, kaymaya-dayanikli):
//   - A tarafi: 64-baytlik sabit grid bloklari -> zayif (adler-32) + guclu
//     (FNV-1a 32) cift parmak izi haritasi
//   - B tarafi: her bayt ofsetinde kaydirilabilir adler-32 penceresi; zayif
//     eslesmede guclu FNV dogrulamasi -> (aOff, bOff) cifti
//   - Bu sayede B tarafindaki icerik N bayt kaymis olsa bile eslesme BULUNUR
//     (sabit-grid eslemede kayma her seyi bozardi) — "alan kaydirma"
//     tespitinin temeli tam olarak budur
//   - Sinirlandirma: tum-bir-bayt "boring" bloklar (0x00 dolgu — savegame
//     bosluklarinin cogu) haritaya ALINMAZ (kesirli cok-belirsiz eslesme
//     uretir); padding bolgeleri bosluk-isilemede kirpma ile yakalanir
//   - Bosluk isleme: eslesmeyen B araliklari, bagli olduklari kayma deltasiyla
//     A'daki es konumla karsilastirilir; ortek on/son baytlar kirpilarak
//     tam-kayma vs yerinde-degisim ayirt edilir
//   - A'da hic es bulunmayan araliklar "removed", B'de kaynagi olmayanlar
//     "added" olarak siniflanir
//
// Lisans/davranis referansi: kod OZGUNDUR (sifir bagimlilik); kaydirilabilir
// adler-32 toplam rsync dokumantasyonundaki semantikle aynidir (Tridgell,
// "Efficient Algorithms for Sorting and Synchronization", librsync rollsum).
// ----------------------------------------------------------------------------

export interface CorrelateOptions {
  /** blok boyutu (bayt); varsayilan 64, min 32, max 4096 */
  blockSize?: number;
  /** rapordaki maksimum bolge sayisi (fazlasi kesilir) */
  maxRegions?: number;
}

export type CorrelateRegionKind = "same" | "shifted" | "changed" | "added" | "removed";

export interface CorrelateRegion {
  kind: CorrelateRegionKind;
  /** A (kaynak) aralik; added'da yok */
  aStart?: number;
  aEnd?: number;
  /** B (hedef) aralik; removed'da yok */
  bStart?: number;
  bEnd?: number;
  /** kayma: bStart - aStart (pozitif = icerik B'de sonraya tasindi) */
  delta?: number;
}

export interface SaveCorrelation {
  ok: true;
  blockSize: number;
  sizeA: number;
  sizeB: number;
  identical: boolean;
  summary: {
    /** yerinde birebir ayni bayt */
    sameBytes: number;
    /** icerik ayni ama konum kaymis bayt (alan ekleme/silme sonrasi baki) */
    shiftedBytes: number;
    /** yerinde degisen bayt (A ve B karsilikli) */
    changedBytes: number;
    /** B'de yeni (A'da karsiligi yok) */
    addedBytes: number;
    /** A'da olup B'de kalmayan */
    removedBytes: number;
    /** benzerlik: (same+shifted)/max(sizeA,sizeB), % */
    similarityPct: number;
  };
  /** en yuksek baytli kayma deltalari (top 8) */
  shiftHistogram: { delta: number; bytes: number }[];
  regions: CorrelateRegion[];
  regionsTruncated: boolean;
}

export interface CorrelateFailure {
  ok: false;
  error: string;
}

const DEFAULT_BLOCK = 64;
/** kucuk dosyalar icin ince grid (alt-blok kaymalar icin); buyuklerde 64 */
const SMALL_BLOCK = 16;
/** adaptive ince grid esigi (bayt) */
const FINE_GRID_LIMIT = 256 * 1024;
const MIN_BLOCK = 8;
const MAX_BLOCK = 4096;
/** 32 MB'den buyuk girdi reddedilir (save editor cap'iyle uyumlu) */
const MAX_INPUT = 32 * 1024 * 1024;
const DEFAULT_MAX_REGIONS = 4096;

const ADLER_MOD = 65521;

/** tum baytlari ayni mi (0x00/0xFF dolgu tespiti) */
function isBoring(buf: Uint8Array, start: number, len: number): boolean {
  const b0 = buf[start];
  for (let i = 1; i < len; i++) {
    if (buf[start + i] !== b0) return false;
  }
  return true;
}

/** FNV-1a 32-bit guclu parmak izi (hizli, bagimliliksiz) */
function fnv1a(buf: Uint8Array, start: number, len: number): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < len; i++) {
    h ^= buf[start + i];
    h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
  }
  // uzunluk karisimi: kismi pencereler ayni veriyle cakismasin
  h = (h ^ len) >>> 0;
  h = (h + ((h << 3) + (h << 13))) >>> 0;
  return h >>> 0;
}

interface BlockEntry {
  off: number;
  fnv: number;
}

interface Pair {
  a: number; // A grid ofset (blok baslangici)
  b: number; // B pencere ofseti
}

interface Run {
  aStart: number;
  bStart: number;
  aEnd: number;
  bEnd: number;
  /** IC terim: a - b (A konumu = B konumu + shift); ciktida isaret cevrilir */
  shift: number;
  /** zincirdeki cift sayisi (tekil nonzero zincirler filtrelenir) */
  pairCount: number;
}

export function correlateBuffers(
  aBuf: Uint8Array,
  bBuf: Uint8Array,
  opts: CorrelateOptions = {},
): SaveCorrelation | CorrelateFailure {
  const sizeHint = Math.max(aBuf.length, bBuf.length);
  const blockSizeRaw = opts.blockSize ?? (sizeHint <= FINE_GRID_LIMIT ? SMALL_BLOCK : DEFAULT_BLOCK);
  const N = Math.min(MAX_BLOCK, Math.max(MIN_BLOCK, blockSizeRaw | 0));
  const maxRegions = Math.max(64, opts.maxRegions ?? DEFAULT_MAX_REGIONS);

  if (!aBuf.length || !bBuf.length)
    return { ok: false, error: "bosluk dosya: iki taraf da 0 bayttan buyuk olmali" };
  if (aBuf.length > MAX_INPUT || bBuf.length > MAX_INPUT)
    return { ok: false, error: `dosya cok buyuk (32 MB cap): ${aBuf.length} / ${bBuf.length} bayt` };

  const sizeA = aBuf.length;
  const sizeB = bBuf.length;

  // ozdes kisayol: tek "same" bolge
  let identical = false;
  if (sizeA === sizeB) {
    identical = true;
    for (let i = 0; i < sizeA; i++) {
      if (aBuf[i] !== bBuf[i]) {
        identical = false;
        break;
      }
    }
  }
  if (identical) {
    return finalize(N, sizeA, sizeB, true, [
      { kind: "same", aStart: 0, aEnd: sizeA, bStart: 0, bEnd: sizeB },
    ], maxRegions);
  }

  // --- 1) A tarafi: sabit grid blok parmak izleri ---------------------------
  const aMap = new Map<number, BlockEntry[]>(); // adler -> bloklar
  for (let off = 0; off + N <= sizeA; off += N) {
    if (isBoring(aBuf, off, N)) continue; // dolgu bloklari eslesmeye sokulmaz
    let sa = 1;
    let sb = 0;
    for (let i = 0; i < N; i++) {
      sa = (sa + aBuf[off + i]) % ADLER_MOD;
      sb = (sb + sa) % ADLER_MOD;
    }
    const weak = ((sb << 16) | sa) >>> 0;
    const e: BlockEntry = { off, fnv: fnv1a(aBuf, off, N) };
    const list = aMap.get(weak);
    if (list) list.push(e);
    else aMap.set(weak, [e]);
  }
  if (aMap.size === 0) {
    // A tamamen dolgu (boring): hic eslesme muhtemel degil
    return finalize(N, sizeA, sizeB, false, [{ kind: "added", bStart: 0, bEnd: sizeB }], maxRegions);
  }

  // --- 2) B tarafi: kaydirilabilir adler pencere taramasi --------------------
  const pairs: Pair[] = [];
  {
    let sa = 1;
    let sb = 0;
    for (let i = 0; i < N; i++) {
      sa = (sa + bBuf[i]) % ADLER_MOD;
      sb = (sb + sa) % ADLER_MOD;
    }
    let lastShift = 0; // IC terim: a - b
    const usedA = new Set<number>();
    for (let j = 0; ; j++) {
      const weak = ((sb << 16) | sa) >>> 0;
      const cands = aMap.get(weak);
      // boring kontrolu yalnizca aday varken (hiz: dolgu-baskin save'lerde
      // her bayt icin tam pencere taramasi yapilmaz)
      if (cands && !isBoring(bBuf, j, N)) {
        const strong = fnv1a(bBuf, j, N);
        // en yakin aday: son deltaya gore (zincir surekliligi)
        let best: BlockEntry | null = null;
        let bestScore = Number.MAX_SAFE_INTEGER;
        for (const c of cands) {
          if (usedA.has(c.off)) continue;
          const score = Math.abs(c.off - (j + lastShift));
          if (score < bestScore) {
            bestScore = score;
            best = c;
          }
        }
        if (best && best.fnv === strong) {
          usedA.add(best.off);
          lastShift = best.off - j;
          pairs.push({ a: best.off, b: j });
        }
      }
      if (j + N >= sizeB) break;
      const out = bBuf[j];
      const inn = bBuf[j + N];
      sa = (sa - out + inn) % ADLER_MOD;
      if (sa < 0) sa += ADLER_MOD;
      // b' = b - N*out + a' - 1 (a, 1 ile basladigi icin sabit -1 zorunlu;
      // birebir dogrulama: [5,0,0]->[0,0,7] b: 18 -> 10)
      sb = (sb - N * out + sa - 1) % ADLER_MOD;
      if (sb < 0) sb += ADLER_MOD;
    }
  }

  // --- 3) cift -> sabit-delta zincir -> bolgeler -----------------------------
  pairs.sort((p, q) => p.b - q.b || p.a - q.a);
  const runs: Run[] = [];
  for (const p of pairs) {
    const last = runs.length ? runs[runs.length - 1] : null;
    const shift = p.a - p.b; // IC terim
    if (
      last &&
      last.shift === shift &&
      p.b - last.bEnd <= N + 32 &&
      p.a - last.aEnd <= N + 32 &&
      p.b >= last.bEnd &&
      p.a >= last.aEnd
    ) {
      last.bEnd = p.b + N;
      last.aEnd = p.a + N;
      last.pairCount++;
      continue;
    }
    runs.push({ aStart: p.a, bStart: p.b, aEnd: p.a + N, bEnd: p.b + N, shift, pairCount: 1 });
  }

  // tekil nonzero zincir filtresi: tek 16/64-bayt pencerenin kaymasi
  // genellikle serilestirme tekrarlarinin bayt tesadufudur; kayma kararina
  // en az 2 pencere kurali (gerekli kanit). shift=0 tekil bloklar gecerli
  // (yerinde ayni blok) — kalir.
  const runsKept = runs.filter((r) => r.shift === 0 || r.pairCount >= 2);

  const matched: CorrelateRegion[] = [];
  for (const r of runsKept) {
    if (r.shift === 0) {
      matched.push({ kind: "same", aStart: r.aStart, aEnd: r.aEnd, bStart: r.bStart, bEnd: r.bEnd });
    } else {
      // cikti terimi: delta = b - a = -shift
      matched.push({
        kind: "shifted",
        aStart: r.aStart,
        aEnd: r.aEnd,
        bStart: r.bStart,
        bEnd: r.bEnd,
        delta: -r.shift,
      });
    }
  }

  // --- 4) bosluk isleme ------------------------------------------------------
  // B ekseni bosluklari: takip eden (yoksa onceki) bolgenin IC shift'iyla
  // A'daki es konuma bak; ortek on/son baytlar kirp -> tam-kayma vs
  // yerinde-degisim ayirt edilir
  const coveredA: { s: number; e: number }[] = [];
  const collectA = (s: number, e: number) => coveredA.push({ s, e });
  for (const r of matched) {
    if (r.aStart !== undefined && r.aEnd !== undefined) collectA(r.aStart, r.aEnd);
  }

  matched.sort((p, q) => (p.bStart ?? 0) - (q.bStart ?? 0));

  const outRegions: CorrelateRegion[] = [];
  let cursorB = 0;
  let prevShift = 0; // IC terim

  // bosluk siniflandirma (bolge aralari VE son kuyruk icin ortak):
  // B boslugu [fromB, toB) -> IC shift s ile A'daki es konum [fromB+s, toB+s);
  // kaynak gecersizse VEYA zaten baska bir eslesme tarafindan kaplandisa ->
  // "added" (A kaynagi yok); degilse ortak on/son kirpma ile tam-kayma vs
  // yerinde-degisim ayristirilir
  const classifyGapInto = (out: CorrelateRegion[], fromB: number, toB: number, shift: number) => {
    if (toB <= fromB) return;
    const as = fromB + shift;
    const ae = toB + shift;
    const sourceUnavailable =
      as < 0 || ae > sizeA || ae <= as || coveredA.some((c) => as < c.e && c.s < ae);
    if (sourceUnavailable) {
      out.push({ kind: "added", bStart: fromB, bEnd: toB });
      return;
    }
    const maxLen = Math.min(ae - as, toB - fromB);
    let pre = 0;
    while (pre < maxLen && aBuf[as + pre] === bBuf[fromB + pre]) pre++;
    let suf = 0;
    while (suf < maxLen - pre && aBuf[ae - 1 - suf] === bBuf[toB - 1 - suf]) suf++;
    const changedLen = (ae - as) - pre - suf;
    // delta-0 bolgeler semantik olarak "same"tir (konum ayni, icerik ayni)
    const flankKind: CorrelateRegionKind = shift === 0 ? "same" : "shifted";
    if (changedLen <= 0) {
      out.push({
        kind: flankKind,
        aStart: as,
        aEnd: ae,
        bStart: fromB,
        bEnd: toB,
        delta: fromB - as, // b - a
      });
    } else {
      if (pre > 0)
        out.push({
          kind: flankKind,
          aStart: as,
          aEnd: as + pre,
          bStart: fromB,
          bEnd: fromB + pre,
          delta: fromB - as,
        });
      out.push({
        kind: "changed",
        aStart: as + pre,
        aEnd: ae - suf,
        bStart: fromB + pre,
        bEnd: toB - suf,
        delta: (fromB + pre) - (as + pre),
      });
      if (suf > 0)
        out.push({
          kind: flankKind,
          aStart: ae - suf,
          aEnd: ae,
          bStart: toB - suf,
          bEnd: toB,
          delta: (toB - suf) - (ae - suf),
        });
    }
    collectA(as, ae);
  };

  for (const r of matched) {
    const bs = r.bStart ?? 0;
    if (bs > cursorB) {
      // B boslugu [cursorB, bs)
      const shift = r.kind === "shifted" ? -(r.delta ?? 0) : prevShift;
      classifyGapInto(outRegions, cursorB, bs, shift);
    }
    outRegions.push(r);
    cursorB = r.bEnd ?? bs;
    prevShift = r.kind === "shifted" ? -(r.delta ?? 0) : prevShift;
  }
  // son kuyruk da bosluk-isilemeden gecer (yalnizca "added" farsetme)
  classifyGapInto(outRegions, cursorB, sizeB, prevShift);

  // A ekseni kalan bosluklar: hicbir bolge/kaynak tarafindan kapsanmayanlar
  coveredA.sort((p, q) => p.s - q.s || p.e - q.e);
  let cursorA = 0;
  for (const c of coveredA) {
    if (c.s > cursorA) outRegions.push({ kind: "removed", aStart: cursorA, aEnd: Math.min(c.s, sizeA) });
    if (c.e > cursorA) cursorA = c.e;
  }
  if (cursorA < sizeA) outRegions.push({ kind: "removed", aStart: cursorA, aEnd: sizeA });

  // b/b konumuna gore sirala + komşu ayni-turleri birlestir
  outRegions.sort((p, q) => (p.bStart ?? p.aStart ?? 0) - (q.bStart ?? q.aStart ?? 0));
  const merged: CorrelateRegion[] = [];
  for (const r of outRegions) {
    const last = merged.length ? merged[merged.length - 1] : null;
    if (
      last &&
      last.kind === r.kind &&
      last.delta === r.delta &&
      last.aEnd === r.aStart &&
      last.bEnd === r.bStart
    ) {
      last.aEnd = r.aEnd;
      last.bEnd = r.bEnd;
      continue;
    }
    merged.push({ ...r });
  }

  return finalize(N, sizeA, sizeB, false, merged, maxRegions);
}

// --- rapor ve istatistik -----------------------------------------------------

function finalize(
  blockSize: number,
  sizeA: number,
  sizeB: number,
  identical: boolean,
  regions: CorrelateRegion[],
  maxRegions: number,
): SaveCorrelation {
  const summary = {
    sameBytes: 0,
    shiftedBytes: 0,
    changedBytes: 0,
    addedBytes: 0,
    removedBytes: 0,
    similarityPct: 0,
  };
  const hist = new Map<number, number>();

  for (const r of regions) {
    const aLen = r.aEnd !== undefined && r.aStart !== undefined ? r.aEnd - r.aStart : 0;
    const bLen = r.bEnd !== undefined && r.bStart !== undefined ? r.bEnd - r.bStart : 0;
    switch (r.kind) {
      case "same":
        summary.sameBytes += Math.max(aLen, bLen);
        break;
      case "shifted": {
        summary.shiftedBytes += Math.max(aLen, bLen);
        const d = r.delta ?? 0;
        hist.set(d, (hist.get(d) ?? 0) + Math.max(aLen, bLen));
        break;
      }
      case "changed":
        summary.changedBytes += Math.max(aLen, bLen);
        break;
      case "added":
        summary.addedBytes += bLen;
        break;
      case "removed":
        summary.removedBytes += aLen;
        break;
    }
  }

  const matched = summary.sameBytes + summary.shiftedBytes;
  summary.similarityPct =
    Math.max(sizeA, sizeB) > 0 ? Math.round((matched / Math.max(sizeA, sizeB)) * 1000) / 10 : 100;

  const shiftHistogram = [...hist.entries()]
    .map(([delta, bytes]) => ({ delta, bytes }))
    .sort((p, q) => q.bytes - p.bytes)
    .slice(0, 8);

  const regionsTruncated = regions.length > maxRegions;
  const out = regionsTruncated ? regions.slice(0, maxRegions) : regions;

  return {
    ok: true,
    blockSize,
    sizeA,
    sizeB,
    identical,
    summary,
    shiftHistogram,
    regions: out,
    regionsTruncated,
  };
}
