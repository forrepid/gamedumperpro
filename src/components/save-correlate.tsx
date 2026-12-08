"use client";

// ----------------------------------------------------------------------------
// SaveCorrelateCard - B-7 (0.7.6): save alan-kaydirma korelasyonu (UI)
//
// Iki save yuklemesi arasinda blok-duzeyi korelasyon: yerinde ayni / KAYDIRILMIS
// (oyun guncellemesi alan eklediginde baki olarak kayan kisim) / yerinde
// degismis / eklenmis / cikarilmis bolgeler + kayma histogrami. Save Editor
// sekmesinin altinda "Korelasyon" karti olarak gosterilir.
// ----------------------------------------------------------------------------

import { useCallback, useEffect, useMemo, useState } from "react";
import { GitCompareArrows, Loader2 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { CorrelateRegion, CorrelateRegionKind, SaveCorrelation } from "@/lib/analysis/savecorrelate";

interface UploadRow {
  id: string;
  fileName: string;
  size: number;
  source: string;
}

interface CorrelateResponse {
  ok: boolean;
  correlation?: SaveCorrelation;
  fileA?: { id: string; fileName: string; size: number };
  fileB?: { id: string; fileName: string; size: number };
  error?: string;
}

const KIND_META: Record<CorrelateRegionKind, { label: string; cls: string }> = {
  same: { label: "ayni", cls: "border-emerald-500/40 text-emerald-300" },
  shifted: { label: "kaydirildi", cls: "border-amber-500/40 text-amber-300" },
  changed: { label: "degisti", cls: "border-rose-500/40 text-rose-300" },
  added: { label: "eklendi", cls: "border-zinc-500/50 text-zinc-200" },
  removed: { label: "cikarildi", cls: "border-rose-500/25 text-rose-400/80" },
};

function fmtBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function fmtOff(n: number): string {
  return `0x${n.toString(16).toUpperCase()}`;
}

function spanText(r: CorrelateRegion, side: "a" | "b"): string {
  const s = side === "a" ? r.aStart : r.bStart;
  const e = side === "a" ? r.aEnd : r.bEnd;
  if (s === undefined || e === undefined) return "-";
  return `${fmtOff(s)} - ${fmtOff(e)}`;
}

export default function SaveCorrelateCard({ uploadId }: { uploadId: string }) {
  const [uploads, setUploads] = useState<UploadRow[]>([]);
  const [otherId, setOtherId] = useState<string>("");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<CorrelateResponse | null>(null);
  const [error, setError] = useState<string>("");

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const res = await fetch("/api/uploads?limit=300", { cache: "no-store" });
        const d = (await res.json()) as { ok?: boolean; uploads?: (UploadRow & { childCount?: number })[] };
        if (!alive) return;
        const rows = (d.uploads ?? [])
          .filter((u) => u.id !== uploadId && u.source !== "folder" && u.fileName && u.fileName !== "-")
          .slice(0, 300)
          .map((u) => ({ id: u.id, fileName: u.fileName, size: u.size, source: u.source }));
        setUploads(rows);
      } catch {
        if (alive) setUploads([]);
      }
    })();
    return () => {
      alive = false;
    };
  }, [uploadId]);

  const run = useCallback(async () => {
    if (!otherId) return;
    setRunning(true);
    setError("");
    try {
      const res = await fetch(`/api/uploads/${uploadId}/savecorrelate?otherId=${encodeURIComponent(otherId)}`, {
        method: "POST",
      });
      const d = (await res.json()) as CorrelateResponse;
      if (d.ok && d.correlation) setResult(d);
      else {
        setResult(null);
        setError(d.error ?? "korelasyon basarisiz");
      }
    } catch {
      setError("korelasyon istegi basarisiz (ag)");
    } finally {
      setRunning(false);
    }
  }, [uploadId, otherId]);

  const c = result?.correlation;
  const statChips = useMemo(() => {
    if (!c) return [];
    const s = c.summary;
    return [
      { label: "ayni", value: s.sameBytes, cls: "text-emerald-300" },
      { label: "kaydirildi", value: s.shiftedBytes, cls: "text-amber-300" },
      { label: "degisti", value: s.changedBytes, cls: "text-rose-300" },
      { label: "eklendi", value: s.addedBytes, cls: "text-zinc-200" },
      { label: "cikarildi", value: s.removedBytes, cls: "text-rose-400/80" },
    ];
  }, [c]);

  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-3 py-2">
        <p className="flex items-center gap-1.5 text-xs text-zinc-300">
          <GitCompareArrows className="h-3.5 w-3.5 text-amber-300" />
          Alan Kaydirma Korelasyonu
          <span className="text-[10px] text-zinc-500">
            - iki save arasinda kayan/degisen/eklenen bolgeler (sema cikarimi v2)
          </span>
        </p>
        <div className="flex items-center gap-2">
          <Select value={otherId} onValueChange={setOtherId}>
            <SelectTrigger className="h-8 w-[260px] border-zinc-700 bg-zinc-950/70 text-[11px]">
              <SelectValue placeholder="karsilastirilacak yukleme secin" />
            </SelectTrigger>
            <SelectContent className="max-h-72 border-zinc-700 bg-zinc-950 text-[11px]">
              {uploads.length === 0 && (
                <div className="px-2 py-1.5 text-zinc-500">baska yukleme yok</div>
              )}
              {uploads.map((u) => (
                <SelectItem key={u.id} value={u.id}>
                  {u.fileName} ({fmtBytes(u.size)})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            variant="outline"
            size="sm"
            className="h-8 border-amber-500/40 px-2 text-[11px] text-amber-200 hover:bg-amber-500/10"
            onClick={() => void run()}
            disabled={running || !otherId}
          >
            {running ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <GitCompareArrows className="mr-1 h-3 w-3" />}
            Karsilastir
          </Button>
        </div>
      </div>

      <div className="p-3">
        {error && <p className="text-[11px] text-rose-300">{error}</p>}
        {!result && !error && (
          <p className="text-[10px] text-zinc-500">
            Ayni oyunun iki farkli surum kaydini secin: yeni surum alan eklediginde burada hangi
            bolgelerin kaydigini (delta), yerinde degisenleri ve ekleneni gorursunuz.
          </p>
        )}

        {c && (
          <div className="space-y-3">
            {/* ozet */}
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <Badge variant="outline" className="border-emerald-500/40 text-emerald-300">
                benzerlik {c.summary.similarityPct}%
              </Badge>
              <span className="text-zinc-500">
                A: {result?.fileA?.fileName} ({fmtBytes(c.sizeA)}) - B: {result?.fileB?.fileName} ({fmtBytes(c.sizeB)})
              </span>
              <span className="text-zinc-600">blok {c.blockSize} B</span>
            </div>

            {/* istatistik cipleri */}
            <div className="flex flex-wrap gap-1.5">
              {statChips.map((chip) => (
                <span
                  key={chip.label}
                  className={`rounded border border-zinc-800 bg-zinc-900/70 px-2 py-0.5 text-[10px] ${chip.cls}`}
                >
                  {chip.label}: {fmtBytes(chip.value)}
                </span>
              ))}
            </div>

            {/* kayma histogrami */}
            {c.shiftHistogram.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-zinc-400">
                <span className="text-zinc-500">kaymalar:</span>
                {c.shiftHistogram.map((h) => (
                  <span
                    key={h.delta}
                    className="rounded border border-amber-500/30 bg-amber-500/5 px-1.5 py-0.5 text-amber-200"
                  >
                    {h.delta > 0 ? `+${h.delta}` : h.delta} B - {fmtBytes(h.bytes)}
                  </span>
                ))}
              </div>
            )}

            {/* bolge tablosu */}
            <div className="max-h-96 overflow-y-auto rounded border border-zinc-800 scrollbar-thin">
              <table className="w-full text-left text-[11px]">
                <thead className="sticky top-0 bg-zinc-900/95 text-zinc-400">
                  <tr>
                    <th className="px-2 py-1.5 font-medium">tur</th>
                    <th className="px-2 py-1.5 font-medium">B (hedef)</th>
                    <th className="px-2 py-1.5 font-medium">A (kaynak)</th>
                    <th className="px-2 py-1.5 font-medium">delta</th>
                    <th className="px-2 py-1.5 font-medium">boyut</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-zinc-300">
                  {c.regions.map((r, i) => {
                    const meta = KIND_META[r.kind];
                    const len = Math.max(
                      r.aEnd !== undefined && r.aStart !== undefined ? r.aEnd - r.aStart : 0,
                      r.bEnd !== undefined && r.bStart !== undefined ? r.bEnd - r.bStart : 0,
                    );
                    return (
                      <tr key={i} className="border-t border-zinc-800/70">
                        <td className="px-2 py-1">
                          <Badge variant="outline" className={`text-[9px] ${meta.cls}`}>
                            {meta.label}
                          </Badge>
                        </td>
                        <td className="px-2 py-1">{spanText(r, "b")}</td>
                        <td className="px-2 py-1">{spanText(r, "a")}</td>
                        <td className="px-2 py-1">
                          {r.delta === undefined || r.kind === "same"
                            ? "-"
                            : r.delta > 0
                              ? `+${r.delta}`
                              : r.delta}
                        </td>
                        <td className="px-2 py-1">{fmtBytes(len)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {c.regionsTruncated && (
              <p className="text-[10px] text-amber-400">Bolge sayisi capi asti - ilk 4096 gosteriliyor.</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
