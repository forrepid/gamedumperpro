// ----------------------------------------------------------------------------
// DumperPro Online - cagri grafigi (call graph) + akis izi (program flow)
//
// Kaynak/teyit:
//  - PE x64: .pdata IMAGE_RUNTIME_FUNCTION (12 B Begin/End) kesin fonksiyon
//    sinirlari (Microsoft "PE Format" Exception dizini, index 3). .pdata yoksa
//    EXEC bolumlerinde E8 rel32 hedef taramasi ile tahmini girisler.
//  - Kenarlar: E8 (call), E9 (tail jmp), FF 15 / FF 25 (IAT slotu -> api) ve
//    48/4C 8D|8B mod=00 rm=101 (lea/mov rip-goreceli) dize referanslari.
//  - ELF: .dynsym FUNC sembolleri dugum; yalnizca x86-64 (e_machine 62) icin
//    E8 taramasi, .plt stub + .rela.plt (GOT slotu -> sembol) cozumu,
//    .init_array baslangic fonksiyonlari.
//  - Akis izi: entry dugumunden DFS (pre-order: cagiran once), derinlik <= 8,
//    adim cap 128; TLS callback'leri / .init_array "baslangic-oncesi" fazinda,
//    exit API'leri "kapanis" fazinda listelenir.
//
// NOT: Tum taramalar byte-duzeyinde ve TAHMINIDIR (operant baytlari atlanarak
// yurunur; veri icine gomulu kod benzeri baytlar yanlis-eslesme uretebilir).
// Kesin dogrulama canli modda DumperPro CLI ile yapilir.
// ----------------------------------------------------------------------------

import type { ElfInfo, PeExportEntry, PeInfo, PeSection } from "./types";
import { getSectionRaw, rvaToFileOffset } from "./pe";
import { buildIatMap, collectExportEntries } from "./functions";

// ------------------------- genel tipler -------------------------

export interface CallGraphNode {
  idx: number;
  va: string;
  rva: number;
  name: string;
  kind: "entry" | "export" | "func" | "plt" | "api" | "unknown";
  section: string;
  size: number;
  callsOut: number;
  xrefsIn: number;
  apis: { dll: string; func: string; via: "IAT" | "PLT" }[];
  strings: { va: string; text: string }[];
  computeHits: number;
}

export interface CallGraphEdge {
  from: number;
  to: number;
  kind: "call" | "tail" | "api";
  site: string;
}

export interface FlowStep {
  seq: number;
  phase: "baslangic-oncesi" | "baslangic" | "calisma" | "kapanis";
  depth: number;
  va: string;
  name: string;
  kind: "entry" | "init" | "call" | "api" | "string" | "compute" | "exit";
  note: string;
}

export interface CallGraphData {
  format: "dumperpro-callgraph";
  version: 1;
  arch: string;
  nodes: CallGraphNode[];
  edges: CallGraphEdge[];
  truncated: boolean;
  flow: FlowStep[];
}

// ------------------------- caplar / sabitler -------------------------

const CAP_NODES = 1500; // toplam dugum ust siniri
const CAP_EDGES = 20000; // toplam kenar ust siniri
const MAX_BODY_SCAN = 65536; // tek fonksiyon govdesi icin tarama ust siniri (64 KB)
const UNKNOWN_WINDOW = 4096; // boyutu bilinmeyen dugum icin tarama penceresi
const FLOW_MAX_DEPTH = 8; // akis izi DFS derinlik capi
const FLOW_MAX_STEPS = 128; // akis izi toplam adim capi
const MAX_NODE_STRINGS = 8; // dugum basina dize referansi capi
const MAX_NODE_APIS = 12; // dugum basina api referansi capi

const EXIT_APIS = new Set(["exitprocess", "terminateprocess", "abort", "exit", "_exit"]);

// ------------------------- ic taslak tipler -------------------------

/** Ara yaprak: adres uzayi PE'de RVA, ELF'te VA'dir (ELF'te taban 0 kabul). */
interface NodeDraft {
  addr: number;
  va: number; // gosterim VA'si (PE: imageBase + RVA; ELF: addr'in kendisi)
  name: string;
  kind: CallGraphNode["kind"];
  section: string;
  size: number;
  apis: { dll: string; func: string; via: "IAT" | "PLT" }[];
  strings: { va: string; text: string }[];
  computeHits: number;
  callsOut: number;
  scanned: boolean;
}

interface EdgeDraft {
  fromAddr: number;
  toAddr: number;
  kind: "call" | "tail" | "api";
  siteAddr: number; // cagri komutunun adresi
}

interface PdataFn {
  start: number;
  end: number;
}

// ------------------------- kucuk yardimcilar -------------------------

function hx(n: number): string {
  return n >= 0 ? `0x${n.toString(16)}` : "-";
}

function isPrintable(b: number): boolean {
  return b >= 0x20 && b <= 0x7e;
}

function sectionOfRva(sections: PeSection[], rva: number): PeSection | null {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) return s;
  }
  return null;
}

function isExecSection(s: PeSection): boolean {
  return s.flags.includes("x") || s.flags.includes("code");
}

/** Dize icin kategori (Turkce not uretimi icin). */
export function stringCategory(s: string): string {
  if (/^software\\/i.test(s)) return "registry yolu";
  if (s.toLowerCase().includes("http")) return "ag adresi";
  if (s.includes("\\") || s.includes("/") || /\.(dll|exe|pak|utoc|so)$/i.test(s)) return "dizin/dosya yolu";
  if (/%[sdfu]/i.test(s)) return "format dizesi";
  return "dize referansi";
}

/** API adina gore kategori (anahtar kelime sezgisi). */
export function apiCategory(func: string): string {
  const f = func.toLowerCase();
  if (/(createfile|readfile|writefile|fopen|createfile2)/.test(f)) return "dosya IO";
  if (/(regopenkey|regqueryvalue|regcreatekey|regsetvalue)/.test(f)) return "registry erişimi";
  if (/(virtualalloc|virtualprotect|virtualquery|mmap|mprotect)/.test(f)) return "bellek islemleri";
  if (/(loadlibrary|getprocaddress|getmodulehandle|dlopen)/.test(f)) return "modul yukleme";
  if (/(socket|connect|send|recv|wsastartup)/.test(f)) return "ag islemleri";
  if (/(createprocess|execve|fork|posix_spawn)/.test(f)) return "surec olusturma";
  if (/messagebox/.test(f)) return "kullanici arayuzu";
  if (/(exitprocess|terminateprocess|^exit$|^_exit$|abort)/.test(f)) return "program kapanisi";
  if (/(sleep|waitforsingleobject|waitformultipleobjects)/.test(f)) return "senkronizasyon";
  return "api cagrisi";
}

/** Flow/API notu icin "araci" etiketi. */
function apiViaLabel(api: { dll: string; func: string; via: "IAT" | "PLT" }): string {
  return api.via === "PLT" ? `PLT: ${api.func}` : `IAT: ${api.dll}!${api.func}`;
}

/**
 * Veri hedefindeki dizeyi cozer: once ASCII (min 4, max 80 printable + NUL
 * sonlu), olmazsa UTF-16LE (printable + 0x00 ciftleri). Gurultu filtresi:
 * harf icermezse veya kisa salt-alnum ise kabul edilmez.
 */
function readStringCandidate(buf: Buffer, off: number): string | null {
  if (off < 0 || off >= buf.length) return null;
  // ASCII dene
  let end = off;
  while (end < buf.length && end - off < 80 && isPrintable(buf[end])) end++;
  if (end - off >= 4 && end < buf.length && buf[end] === 0) {
    const s = buf.subarray(off, end).toString("latin1");
    if (/[A-Za-z]/.test(s) && !(/^[A-Za-z0-9_]+$/.test(s) && s.length < 8)) return s;
  }
  // UTF-16LE dene
  let chars = "";
  let p = off;
  while (p + 1 < buf.length && chars.length < 80 && isPrintable(buf[p]) && buf[p + 1] === 0) {
    chars += String.fromCharCode(buf[p]);
    p += 2;
  }
  if (chars.length >= 4 && /[A-Za-z]/.test(chars) && !(/^[A-Za-z0-9_]+$/.test(chars) && chars.length < 8)) {
    return chars;
  }
  return null;
}

/** Boyutu bilinmeyen dugum icin tarama penceresi: sonraki girise kadar. */
function bodyLength(addr: number, size: number, starts: number[]): number {
  if (size > 0) return Math.min(size, MAX_BODY_SCAN);
  // ikili arama: addr'den buyuk ilk baslangic
  let lo = 0;
  let hi = starts.length - 1;
  let next = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid] > addr) {
      next = starts[mid];
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  const end = next > addr ? Math.min(next, addr + UNKNOWN_WINDOW) : addr + UNKNOWN_WINDOW;
  return Math.max(0, end - addr);
}

/** Govde icine dusen hedef icin kapatan dugumu bul (ikili arama). */
function coveringStart(starts: number[], sizes: Map<number, number>, target: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  let best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid] <= target) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (best < 0) return -1;
  const st = starts[best];
  if (st === target) return st;
  const sz = sizes.get(st) ?? 0;
  if (sz > 0 && target < st + sz) return st;
  return -1;
}

// ------------------------- akis izi (DFS) -------------------------

/**
 * Entry dugumunden DFS pre-order akis izi uretir (cagiran once).
 * Fazlar: baslangic-oncesi (TLS/init_array) -> baslangic (entry) ->
 * calisma (DFS) -> kapanis (exit API'li dugumlerde ekstra adim).
 */
function buildFlow(
  nodes: CallGraphNode[],
  edges: CallGraphEdge[],
  entryIdx: number,
  preInit: { idx: number; label: string }[],
): FlowStep[] {
  const steps: FlowStep[] = [];
  let seq = 0;
  const push = (
    phase: FlowStep["phase"],
    depth: number,
    n: CallGraphNode,
    kind: FlowStep["kind"],
    note: string,
  ): void => {
    if (steps.length >= FLOW_MAX_STEPS) return;
    steps.push({ seq: seq++, phase, depth, va: n.va, name: n.name, kind, note });
  };

  // 1) baslangic-oncesi: TLS callback'leri / .init_array girisleri
  const preSeen = new Set<number>();
  for (const p of preInit) {
    if (p.idx < 0 || p.idx >= nodes.length || preSeen.has(p.idx)) continue;
    preSeen.add(p.idx);
    push("baslangic-oncesi", 0, nodes[p.idx], "init", `${p.label} - modul yukleme asamasi`);
  }

  if (entryIdx < 0 || entryIdx >= nodes.length) return steps;

  // 2) komsuluk (yalnizca call/tail kenarlari; api adimlari dugum basina yazilir)
  const adj = new Map<number, number[]>();
  for (const e of edges) {
    if (e.kind === "api") continue;
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from)!.push(e.to);
  }
  for (const arr of adj.values()) arr.sort((a, b) => nodes[a].rva - nodes[b].rva);

  // 3) DFS (pre-order)
  const dfsSeen = new Set<number>();
  const dfs = (idx: number, depth: number): void => {
    if (steps.length >= FLOW_MAX_STEPS || depth > FLOW_MAX_DEPTH) return;
    if (dfsSeen.has(idx)) return;
    dfsSeen.add(idx);
    const n = nodes[idx];
    if (idx === entryIdx) {
      push("baslangic", depth, n, "entry", `program girisi (${n.section})`);
    } else {
      push(
        "calisma",
        depth,
        n,
        "call",
        n.size > 0 ? `${n.section} bolumu, ~${n.size} bayt govde` : `${n.section} bolumu, siniri belirsiz govde`,
      );
    }
    // api adimlari (kapanis API'si varsa faz "kapanis")
    for (const api of n.apis.slice(0, 4)) {
      if (steps.length >= FLOW_MAX_STEPS) break;
      if (EXIT_APIS.has(api.func.toLowerCase())) {
        push("kapanis", depth, n, "exit", `${apiViaLabel(api)} - program kapanisi`);
      } else {
        push("calisma", depth, n, "api", `${apiViaLabel(api)} - ${apiCategory(api.func)}`);
      }
    }
    // dize adimlari
    for (const s of n.strings.slice(0, 2)) {
      if (steps.length >= FLOW_MAX_STEPS) break;
      push("calisma", depth, n, "string", `dize: "${s.text.slice(0, 48)}" - ${stringCategory(s.text)}`);
    }
    // hesaplama yogunlugu (TAHMINI esik: hits*1000/size > 30)
    if (n.size > 0 && (n.computeHits * 1000) / n.size > 30) {
      push("calisma", depth, n, "compute", "hesaplama-yogun bolge (tahmini)");
    }
    for (const to of adj.get(idx) ?? []) {
      if (steps.length >= FLOW_MAX_STEPS) break;
      dfs(to, depth + 1);
    }
  };
  dfs(entryIdx, 0);
  return steps;
}

// ------------------------- PE yolu -------------------------

/** .pdata tablosunu okur (x64 kesin fonksiyon sinirlari). */
function parsePdataPe(buf: Buffer, pe: PeInfo): PdataFn[] {
  const exc = pe.dataDirectories.find((d) => d.name === "Exception");
  if (!exc || exc.size === 0) return [];
  for (const s of pe.sections) {
    if (exc.va >= s.virtualAddress && exc.va < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)) {
      const data = getSectionRaw(buf, s);
      if (!data) return [];
      const rel = exc.va - s.virtualAddress;
      const out: PdataFn[] = [];
      const count = Math.min(Math.floor(exc.size / 12), 60000);
      for (let i = 0; i < count; i++) {
        const o = rel + i * 12;
        if (o + 12 > data.length) break;
        const start = data.readUInt32LE(o);
        const end = data.readUInt32LE(o + 4);
        // image genelinde dogrula: end > start, makul boyut
        if (end > start && end - start < 0x100000 && end <= pe.sizeOfImage) {
          out.push({ start, end });
        }
      }
      out.sort((a, b) => a.start - b.start);
      return out;
    }
  }
  return [];
}

/** EXEC bolumlerde E8 rel32 hedef taramasi (.pdata yoksa tahmini girisler). */
function scanE8TargetStarts(buf: Buffer, pe: PeInfo): PdataFn[] {
  const targets = new Set<number>();
  for (const s of pe.sections) {
    if (!isExecSection(s)) continue;
    const data = getSectionRaw(buf, s);
    if (!data) continue;
    for (let i = 0; i + 5 <= data.length; i++) {
      if (data[i] !== 0xe8) continue;
      const rel = data.readInt32LE(i + 1);
      const siteRva = s.virtualAddress + i;
      const target = siteRva + 5 + rel;
      const span = Math.max(s.virtualSize, s.rawSize);
      if (target >= s.virtualAddress && target < s.virtualAddress + span && target < pe.sizeOfImage) {
        targets.add(target);
      }
      i += 4; // operandi atla
    }
  }
  const starts = [...targets].sort((a, b) => a - b).slice(0, CAP_NODES - 8);
  return starts.map((st, i) => ({
    start: st,
    end: i + 1 < starts.length ? Math.min(starts[i + 1], st + UNKNOWN_WINDOW) : st + UNKNOWN_WINDOW,
  }));
}

/** TLS dizininden callback RVA listesini okur (pe.ts doldurmaz; burada cozulur). */
function parseTlsCallbackRvas(buf: Buffer, pe: PeInfo, is64: boolean): number[] {
  const tls = pe.dataDirectories.find((d) => d.name === "TLS");
  if (!tls || tls.size === 0) return [];
  const off = rvaToFileOffset(tls.va, pe.sections, pe.sizeOfHeaders, buf.length);
  if (off < 0) return [];
  const cbFieldOff = is64 ? 24 : 12; // IMAGE_TLS_DIRECTORY.AddressOfCallBacks
  const fieldLen = is64 ? 8 : 4;
  if (off + cbFieldOff + fieldLen > buf.length) return [];
  const cbVa = is64 ? Number(buf.readBigUInt64LE(off + cbFieldOff)) : buf.readUInt32LE(off + cbFieldOff);
  const cbRva = cbVa - pe.imageBase;
  if (cbRva <= 0 || cbRva >= pe.sizeOfImage) return [];
  const cbOff = rvaToFileOffset(cbRva, pe.sections, pe.sizeOfHeaders, buf.length);
  if (cbOff < 0) return [];
  const out: number[] = [];
  for (let i = 0; i < 16; i++) {
    const p = cbOff + i * fieldLen;
    if (p + fieldLen > buf.length) break;
    const v = is64 ? Number(buf.readBigUInt64LE(p)) : buf.readUInt32LE(p);
    if (v === 0) break; // NULL sonlu dizi
    const rva = v - pe.imageBase;
    if (rva > 0 && rva < pe.sizeOfImage) out.push(rva);
  }
  return out;
}

/**
 * IAT slot RVA -> {dll, func} haritasi; HEM FirstThunk (IAT, FF 15 hedefi)
 * HEM OriginalFirstThunk (INT) dizilerini anahtarlar. buildIatMap (functions.ts)
 * OFT tarafini kapsadigi icin burada birlestirilir.
 */
function buildPeImportSlots(buf: Buffer, pe: PeInfo): Map<number, { dll: string; func: string }> {
  const map = new Map<number, { dll: string; func: string }>();
  const imp = pe.dataDirectories.find((d) => d.name === "Import");
  if (!imp || imp.size === 0) return map;
  const is64 = pe.format === "PE32+";
  const thunkSize = is64 ? 8 : 4;
  const rvaToOffset = (rva: number): number => {
    for (const s of pe.sections) {
      const span = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
        const off = rva - s.virtualAddress + s.rawPointer;
        return off < buf.length ? off : -1;
      }
    }
    return -1;
  };
  const readAscii = (off: number, max = 256): string => {
    if (off < 0 || off >= buf.length) return "";
    let end = off;
    while (end < buf.length && end - off < max && buf[end] !== 0) end++;
    return buf.subarray(off, end).toString("latin1");
  };
  const descOff = rvaToOffset(imp.va);
  if (descOff < 0) return map;
  for (let i = 0; i < 128; i++) {
    const d = descOff + i * 20;
    if (d + 20 > buf.length) break;
    const oft = buf.readUInt32LE(d);
    const nameRva = buf.readUInt32LE(d + 12);
    const ft = buf.readUInt32LE(d + 16);
    if (oft === 0 && nameRva === 0 && ft === 0) break;
    const dll = readAscii(rvaToOffset(nameRva)).toLowerCase();
    if (!dll) continue;
    for (const arrRva of [oft, ft]) {
      if (!arrRva) continue;
      const aOff = rvaToOffset(arrRva);
      if (aOff < 0) continue;
      for (let j = 0; j < 4096; j++) {
        const t = aOff + j * thunkSize;
        if (t + thunkSize > buf.length) break;
        let val: bigint;
        let ordinal = false;
        if (is64) {
          val = buf.readBigUInt64LE(t);
          ordinal = (val & 0x8000000000000000n) !== 0n;
        } else {
          val = BigInt(buf.readUInt32LE(t));
          ordinal = (val & 0x80000000n) !== 0n;
        }
        if (val === 0n) break;
        let fn: string;
        if (ordinal) {
          fn = `#${Number(val & 0xffffn)} (ordinal)`;
        } else {
          const nameOff = rvaToOffset(Number(val));
          fn = readAscii(nameOff >= 0 ? nameOff + 2 : -1) || "?";
        }
        const key = arrRva + j * thunkSize;
        if (!map.has(key)) map.set(key, { dll, func: fn });
      }
    }
  }
  return map;
}

/** Tek PE govde taramasi: kenarlar + api slotlari + dize referanslari + compute. */
interface PeBodyScan {
  calls: { target: number; kind: "call" | "tail"; site: number }[];
  apis: { slotRva: number; site: number }[];
  strings: { addr: number; text: string }[];
  computeHits: number;
}

function scanPeBody(buf: Buffer, pe: PeInfo, is64: boolean, startRva: number, len: number): PeBodyScan {
  const out: PeBodyScan = { calls: [], apis: [], strings: [], computeHits: 0 };
  const off0 = rvaToFileOffset(startRva, pe.sections, pe.sizeOfHeaders, buf.length);
  if (off0 < 0) return out;
  const off1 = Math.min(off0 + len, buf.length);
  let p = off0;
  while (p < off1) {
    const b = buf[p];
    const siteRva = startRva + (p - off0);
    // E8 rel32 (call) / E9 rel32 (jmp/tail)
    if ((b === 0xe8 || b === 0xe9) && p + 5 <= off1) {
      const rel = buf.readInt32LE(p + 1);
      const target = siteRva + 5 + rel;
      if (target >= 0 && target < pe.sizeOfImage) {
        out.calls.push({ target, kind: b === 0xe8 ? "call" : "tail", site: siteRva });
      }
      p += 5;
      continue;
    }
    // FF 15 / FF 25 -> IAT slotu (x64: rip-goreceli; x86: mutlak disp32)
    if (b === 0xff && p + 6 <= off1 && (buf[p + 1] === 0x15 || buf[p + 1] === 0x25)) {
      const disp = buf.readInt32LE(p + 2);
      const slotRva = is64 ? siteRva + 6 + disp : disp - pe.imageBase;
      if (slotRva >= 0 && slotRva < pe.sizeOfImage) {
        out.apis.push({ slotRva, site: siteRva });
      }
      p += 6;
      continue;
    }
    // x64: 48/4C 8D|8B mod=00 rm=101 -> rip-goreceli veri referansi (dize)
    if (
      is64 &&
      (b === 0x48 || b === 0x4c) &&
      p + 7 <= off1 &&
      (buf[p + 1] === 0x8d || buf[p + 1] === 0x8b) &&
      (buf[p + 2] & 0xc7) === 0x05
    ) {
      const disp = buf.readInt32LE(p + 3);
      const dataRva = siteRva + 7 + disp;
      if (dataRva >= 0 && dataRva < pe.sizeOfImage) {
        const sec = sectionOfRva(pe.sections, dataRva);
        if (sec && !isExecSection(sec)) {
          const dOff = rvaToFileOffset(dataRva, pe.sections, pe.sizeOfHeaders, buf.length);
          const text = readStringCandidate(buf, dOff);
          if (text) out.strings.push({ addr: dataRva, text });
        }
      }
      p += 7;
      continue;
    }
    // x86: 8D|8B mod=00 rm=101 -> mutlak disp32 (VA) veri referansi
    if (!is64 && (b === 0x8d || b === 0x8b) && p + 6 <= off1 && (buf[p + 1] & 0xc7) === 0x05) {
      const disp = buf.readUInt32LE(p + 2);
      const dataRva = disp - pe.imageBase;
      if (dataRva >= 0 && dataRva < pe.sizeOfImage) {
        const sec = sectionOfRva(pe.sections, dataRva);
        if (sec && !isExecSection(sec)) {
          const dOff = rvaToFileOffset(dataRva, pe.sections, pe.sizeOfHeaders, buf.length);
          const text = readStringCandidate(buf, dOff);
          if (text) out.strings.push({ addr: dataRva, text });
        }
      }
      p += 6;
      continue;
    }
    // hesaplama opkodlari (TAHMINI sayac: operant baytlari atlanarak yurunur;
    // 69=imul imm32, 6B=imul imm8, F7=mul/div grubu, C1/D1/D3=shift)
    if (b === 0x69) {
      out.computeHits++;
      p += 6;
      continue;
    }
    if (b === 0x6b) {
      out.computeHits++;
      p += 3;
      continue;
    }
    if (b === 0xf7) {
      out.computeHits++;
      p += 2;
      continue;
    }
    if (b === 0xc1) {
      out.computeHits++;
      p += 3;
      continue;
    }
    if (b === 0xd1 || b === 0xd3) {
      out.computeHits++;
      p += 2;
      continue;
    }
    p += 1;
  }
  return out;
}

function peArchLabel(pe: PeInfo): string {
  if (pe.machine.includes("AMD64")) return "x64";
  if (pe.machine.includes("i386")) return "x86";
  if (pe.machine.includes("ARM64")) return "arm64";
  if (pe.machine.includes("ARMv7")) return "arm";
  return pe.machine.toLowerCase();
}

/** PE cagri grafigi kurucusu. */
function buildPeGraph(buf: Buffer, pe: PeInfo, errors: string[]): CallGraphData {
  const is64 = pe.format === "PE32+";
  const drafts = new Map<number, NodeDraft>();
  let truncated = false;

  const ensureNode = (
    addr: number,
    kind: NodeDraft["kind"],
    name: string,
    size: number,
  ): NodeDraft | null => {
    const ex = drafts.get(addr);
    if (ex) return ex;
    if (drafts.size >= CAP_NODES) {
      truncated = true;
      return null;
    }
    const sec = sectionOfRva(pe.sections, addr);
    const d: NodeDraft = {
      addr,
      va: pe.imageBase + addr,
      name,
      kind,
      section: sec ? sec.name : "?",
      size: Math.max(0, size),
      apis: [],
      strings: [],
      computeHits: 0,
      callsOut: 0,
      scanned: false,
    };
    drafts.set(addr, d);
    return d;
  };

  // 1) fonksiyon girisleri: .pdata (x64) ya da E8 hedef taramasi
  let fns = parsePdataPe(buf, pe);
  if (fns.length === 0) fns = scanE8TargetStarts(buf, pe);
  for (const f of fns) {
    ensureNode(f.start, "func", `sub_${f.start.toString(16)}`, f.end - f.start);
  }

  // 2) export adlari (eslesen RVA'da dugum adi)
  let exportEntries: PeExportEntry[] = [];
  try {
    exportEntries = collectExportEntries(buf, pe);
  } catch {
    // export tablosu cozulemedi -> isimsiz dugumlerle devam
  }
  for (const e of exportEntries) {
    const d = drafts.get(e.rva);
    if (d && (d.name.startsWith("sub_") || d.kind === "func")) {
      d.name = e.name || `ordinal_${e.ordinal}`;
      d.kind = "export";
    } else if (!d) {
      ensureNode(e.rva, "export", e.name || `ordinal_${e.ordinal}`, 0);
    }
  }

  // 3) giris noktasi (ayri dugum, kind="entry")
  const entryDraft = ensureNode(pe.entryPointRva, "entry", "<entry>", 0);
  if (entryDraft && entryDraft.name.startsWith("sub_")) entryDraft.name = "<entry>";

  // 4) TLS callback dugumleri (akis izinde "baslangic-oncesi" fazinda)
  const tlsRoots: NodeDraft[] = [];
  try {
    for (const rva of parseTlsCallbackRvas(buf, pe, is64)) {
      const d = drafts.get(rva) ?? ensureNode(rva, "func", `tls_cb_${rva.toString(16)}`, 0);
      if (d) tlsRoots.push(d);
    }
  } catch {
    // TLS dizini bozuksa sessiz gec
  }

  // 5) IAT slot haritasi (buildIatMap + FT/INT tablosu birlesik)
  const slotMap = new Map<number, { dll: string; func: string }>();
  try {
    const iatMap = buildIatMap(buf, pe);
    for (const [k, v] of iatMap) {
      const i = v.indexOf("!");
      slotMap.set(k, i > 0 ? { dll: v.slice(0, i), func: v.slice(i + 1) } : { dll: "?", func: v });
    }
    for (const [k, v] of buildPeImportSlots(buf, pe)) {
      if (!slotMap.has(k)) slotMap.set(k, v);
    }
  } catch {
    // import tablosu cozulemedi -> api kenarlari sessizce atlanir
  }

  // 6) govde taramalari + kenarlar
  const xrefCount = new Map<number, number>();
  const edgeMap = new Map<string, EdgeDraft>();
  const sizes = new Map<number, number>();
  for (const [k, d] of drafts) sizes.set(k, d.size);

  const addEdge = (fromAddr: number, toAddr: number, kind: EdgeDraft["kind"], siteRva: number): void => {
    const key = `${fromAddr}|${toAddr}|${kind}`;
    if (edgeMap.has(key)) return;
    if (edgeMap.size >= CAP_EDGES) {
      truncated = true;
      return;
    }
    edgeMap.set(key, { fromAddr, toAddr, kind, siteAddr: siteRva });
  };

  const starts = [...drafts.keys()].sort((a, b) => a - b);
  try {
    for (const addr of starts) {
      const d = drafts.get(addr);
      if (!d || d.scanned || d.kind === "api") continue;
      d.scanned = true;
      const len = bodyLength(addr, d.size, starts);
      if (len <= 0) continue;
      const scan = scanPeBody(buf, pe, is64, addr, len);
      d.computeHits = scan.computeHits;

      // cagri / tail kenarlari
      for (const c of scan.calls) {
        if (c.target >= addr && c.target < addr + len) continue; // ayni govde icine dustu -> sayma
        const tSec = sectionOfRva(pe.sections, c.target);
        if (!tSec || !isExecSection(tSec)) continue;
        let td = drafts.get(c.target) ?? null;
        if (!td) {
          const cover = coveringStart(starts, sizes, c.target);
          if (cover >= 0) td = drafts.get(cover) ?? null;
        }
        if (!td) td = ensureNode(c.target, "unknown", `sub_${c.target.toString(16)}`, 0);
        if (!td) continue;
        addEdge(addr, td.addr, c.kind, c.site);
        xrefCount.set(td.addr, (xrefCount.get(td.addr) ?? 0) + 1);
        if (c.kind === "call") d.callsOut++;
      }

      // IAT api kenarlari (sentetik "api" dugumlerine)
      for (const a of scan.apis) {
        const info = slotMap.get(a.slotRva);
        if (!info) continue;
        let ad = drafts.get(a.slotRva) ?? null;
        if (!ad) ad = ensureNode(a.slotRva, "api", `${info.dll}!${info.func}`, 0);
        if (!ad) continue;
        addEdge(addr, ad.addr, "api", a.site);
        d.callsOut++;
        if (
          d.apis.length < MAX_NODE_APIS &&
          !d.apis.some((x) => x.dll === info.dll && x.func === info.func)
        ) {
          d.apis.push({ dll: info.dll, func: info.func, via: "IAT" });
        }
      }

      // dize referanslari (dugum basina cap 8)
      for (const s of scan.strings) {
        if (d.strings.length >= MAX_NODE_STRINGS) break;
        if (d.strings.some((x) => x.text === s.text)) continue;
        d.strings.push({ va: hx(pe.imageBase + s.addr), text: s.text });
      }
    }
  } catch (e) {
    errors.push(`cagri grafigi: govde taramasi kisaldi (${e instanceof Error ? e.message : String(e)})`);
  }

  // 7) nihai dugum/kenar listeleri (va'ya gore sirali)
  const sorted = [...drafts.values()].sort((a, b) => a.addr - b.addr);
  const nodes: CallGraphNode[] = sorted.map((d, i) => ({
    idx: i,
    va: hx(d.va),
    rva: d.addr,
    name: d.name,
    kind: d.kind,
    section: d.section,
    size: d.size,
    callsOut: d.callsOut,
    xrefsIn: xrefCount.get(d.addr) ?? 0,
    apis: d.apis,
    strings: d.strings,
    computeHits: d.computeHits,
  }));
  const idxByAddr = new Map<number, number>();
  sorted.forEach((d, i) => idxByAddr.set(d.addr, i));
  const edges: CallGraphEdge[] = [];
  for (const e of edgeMap.values()) {
    const from = idxByAddr.get(e.fromAddr);
    const to = idxByAddr.get(e.toAddr);
    if (from === undefined || to === undefined) continue;
    edges.push({ from, to, kind: e.kind, site: hx(pe.imageBase + e.siteAddr) });
  }

  // 8) akis izi
  const entryIdx = idxByAddr.get(pe.entryPointRva) ?? -1;
  const preInit = tlsRoots
    .map((d) => ({ idx: idxByAddr.get(d.addr) ?? -1, label: `TLS callback (${d.name})` }))
    .filter((x) => x.idx >= 0);
  const flow = buildFlow(nodes, edges, entryIdx, preInit);

  return {
    format: "dumperpro-callgraph",
    version: 1,
    arch: peArchLabel(pe),
    nodes,
    edges,
    truncated,
    flow,
  };
}

// ------------------------- ELF yolu -------------------------

interface ElfSh {
  name: string;
  type: number;
  flags: number;
  addr: number;
  offset: number;
  size: number;
}

interface ElfLayout {
  is64: boolean;
  le: boolean;
  machine: number;
  entry: number;
  shs: ElfSh[];
  rd32: (o: number) => number;
  rd64n: (o: number) => number;
}

/** ELF basligi + bolum tablosunu dogrudan buf'dan okur (sh_offset gerekli). */
function readElfLayout(buf: Buffer): ElfLayout | null {
  if (buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  const is64 = buf[4] === 2;
  const le = buf[5] !== 2;
  const rd16 = le ? (o: number) => buf.readUInt16LE(o) : (o: number) => buf.readUInt16BE(o);
  const rd32 = le ? (o: number) => buf.readUInt32LE(o) : (o: number) => buf.readUInt32BE(o);
  const rd64n = le
    ? (o: number) => Number(buf.readBigUInt64LE(o))
    : (o: number) => Number(buf.readBigUInt64BE(o));
  const machine = rd16(0x12);
  const entry = is64 ? rd64n(0x18) : rd32(0x18);
  const eShoff = is64 ? rd64n(0x28) : rd32(0x20);
  const shEnt = rd16(is64 ? 0x3a : 0x2e);
  const shNum = rd16(is64 ? 0x3c : 0x30);
  const shStrIdx = rd16(is64 ? 0x3e : 0x32);
  const shs: ElfSh[] = [];
  if (eShoff <= 0 || shNum <= 0 || shEnt <= 0) {
    return { is64, le, machine, entry, shs, rd32, rd64n };
  }
  const shSize = is64 ? 64 : 40;
  // shstrtab ham alani
  let strRaw = -1;
  let strSize = 0;
  if (shStrIdx < shNum) {
    const o = eShoff + shStrIdx * shEnt;
    if (o + shSize <= buf.length) {
      strRaw = is64 ? rd64n(o + 24) : rd32(o + 16);
      strSize = is64 ? rd64n(o + 32) : rd32(o + 20);
    }
  }
  const nameAt = (off: number): string => {
    if (strRaw < 0 || strRaw + strSize > buf.length) return "";
    const abs = strRaw + off;
    if (abs < 0 || abs >= buf.length) return "";
    let end = abs;
    const stop = Math.min(buf.length, strRaw + strSize, abs + 128);
    while (end < stop && buf[end] !== 0) end++;
    return buf.subarray(abs, end).toString("latin1");
  };
  for (let i = 0; i < Math.min(shNum, 128); i++) {
    const o = eShoff + i * shEnt;
    if (o + shSize > buf.length) break;
    const name = nameAt(rd32(o));
    const type = rd32(o + 4);
    const flags = is64 ? rd64n(o + 8) : rd32(o + 8);
    const addr = is64 ? rd64n(o + 16) : rd32(o + 12);
    const offset = is64 ? rd64n(o + 24) : rd32(o + 16);
    const size = is64 ? rd64n(o + 32) : rd32(o + 20);
    shs.push({ name, type, flags, addr, offset, size });
  }
  return { is64, le, machine, entry, shs, rd32, rd64n };
}

interface ElfSymRaw {
  name: string;
  value: number;
  size: number;
  isFunc: boolean;
}

/** .dynsym + .dynstr'i dogrudan okur (elf.ts cap 96'yi asmaz; index hizali). */
function readElfDynsyms(buf: Buffer, lay: ElfLayout): ElfSymRaw[] {
  const out: ElfSymRaw[] = [];
  const dyn = lay.shs.find((s) => s.type === 11 || s.name === ".dynsym");
  const strSec = lay.shs.find((s) => s.name === ".dynstr");
  if (!dyn || !strSec || dyn.offset <= 0 || strSec.offset <= 0) return out;
  const ent = lay.is64 ? 24 : 16;
  const count = Math.min(Math.floor(dyn.size / ent), 8192);
  for (let i = 0; i < count; i++) {
    const o = dyn.offset + i * ent;
    if (o + ent > buf.length) break;
    let stName = 0;
    let stInfo = 0;
    let stValue = 0;
    let stSize = 0;
    if (lay.is64) {
      stName = lay.rd32(o);
      stInfo = buf[o + 4];
      stValue = lay.rd64n(o + 8);
      stSize = lay.rd64n(o + 16);
    } else {
      stName = lay.rd32(o);
      stValue = lay.rd32(o + 4);
      stSize = lay.rd32(o + 8);
      stInfo = buf[o + 12];
    }
    // isim (dynstr icinden)
    const abs = strSec.offset + stName;
    let name = "";
    if (abs >= 0 && abs < buf.length) {
      let end = abs;
      const stop = Math.min(buf.length, abs + 256);
      while (end < stop && buf[end] !== 0) end++;
      name = buf.subarray(abs, end).toString("latin1");
    }
    out.push({
      name,
      value: stValue,
      size: stSize,
      isFunc: (stInfo & 0xf) === 2, // STT_FUNC
    });
  }
  return out;
}

/** x86-64 ELF govde taramasi: E8 hedefleri + rip-goreceli dize referanslari. */
interface ElfBodyScan {
  calls: { target: number; site: number }[];
  strings: { addr: number; text: string }[];
  computeHits: number;
}

function scanElfX64Body(
  buf: Buffer,
  off0: number,
  len: number,
  startVa: number,
  vaToOffsetAny: (va: number) => number,
  isDataVa: (va: number) => boolean,
): ElfBodyScan {
  const out: ElfBodyScan = { calls: [], strings: [], computeHits: 0 };
  const off1 = Math.min(off0 + len, buf.length);
  let p = off0;
  while (p < off1) {
    const b = buf[p];
    const siteVa = startVa + (p - off0);
    // E8 rel32 (call)
    if (b === 0xe8 && p + 5 <= off1) {
      const rel = buf.readInt32LE(p + 1);
      const target = siteVa + 5 + rel;
      if (target > 0) out.calls.push({ target, site: siteVa });
      p += 5;
      continue;
    }
    // 48/4C 8D|8B mod=00 rm=101 -> rip-goreceli veri referansi (dize)
    if (
      (b === 0x48 || b === 0x4c) &&
      p + 7 <= off1 &&
      (buf[p + 1] === 0x8d || buf[p + 1] === 0x8b) &&
      (buf[p + 2] & 0xc7) === 0x05
    ) {
      const disp = buf.readInt32LE(p + 3);
      const dataVa = siteVa + 7 + disp;
      if (dataVa > 0 && isDataVa(dataVa)) {
        const dOff = vaToOffsetAny(dataVa);
        const text = readStringCandidate(buf, dOff);
        if (text) out.strings.push({ addr: dataVa, text });
      }
      p += 7;
      continue;
    }
    // hesaplama opkodlari (TAHMINI - PE yolu ile ayni kurallar)
    if (b === 0x69) {
      out.computeHits++;
      p += 6;
      continue;
    }
    if (b === 0x6b) {
      out.computeHits++;
      p += 3;
      continue;
    }
    if (b === 0xf7) {
      out.computeHits++;
      p += 2;
      continue;
    }
    if (b === 0xc1) {
      out.computeHits++;
      p += 3;
      continue;
    }
    if (b === 0xd1 || b === 0xd3) {
      out.computeHits++;
      p += 2;
      continue;
    }
    p += 1;
  }
  return out;
}

function elfArchLabel(elf: ElfInfo): string {
  if (elf.machine.includes("x86-64")) return "x86-64";
  if (elf.machine.includes("AArch64")) return "elf-arm64";
  if (elf.machine.includes("ARM")) return "elf-arm";
  return `elf-${elf.machine.toLowerCase()}`;
}

/** ELF cagri grafigi kurucusu. */
function buildElfGraph(buf: Buffer, elf: ElfInfo, errors: string[]): CallGraphData {
  const lay = readElfLayout(buf);
  if (!lay) throw new Error("ELF basligi okunamadi");
  const isX64 = lay.is64 && lay.machine === 62; // e_machine = EM_X86_64
  const drafts = new Map<number, NodeDraft>();
  let truncated = false;

  const sectionNameOf = (va: number): string => {
    for (const s of lay.shs) {
      if (s.addr > 0 && va >= s.addr && va < s.addr + s.size) return s.name || "?";
    }
    return "?";
  };
  const ensureNode = (
    va: number,
    kind: NodeDraft["kind"],
    name: string,
    size: number,
  ): NodeDraft | null => {
    const ex = drafts.get(va);
    if (ex) return ex;
    if (drafts.size >= CAP_NODES) {
      truncated = true;
      return null;
    }
    const d: NodeDraft = {
      addr: va, // ELF'te adres uzayi = VA (taban 0)
      va,
      name,
      kind,
      section: sectionNameOf(va),
      size: Math.max(0, size),
      apis: [],
      strings: [],
      computeHits: 0,
      callsOut: 0,
      scanned: false,
    };
    drafts.set(va, d);
    return d;
  };

  // adres -> dosya offset esleyicileri
  const execShs = lay.shs.filter((s) => (s.flags & 0x4) !== 0 && s.addr > 0 && s.size > 0 && s.offset > 0); // SHF_EXECINSTR
  const dataShs = lay.shs.filter(
    (s) => s.addr > 0 && s.size > 0 && s.offset > 0 && s.type !== 8, // NOBITS haric
  );
  const vaToOffsetExec = (va: number): number => {
    for (const s of execShs) {
      if (va >= s.addr && va < s.addr + s.size) {
        const off = va - s.addr + s.offset;
        return off < buf.length ? off : -1;
      }
    }
    return -1;
  };
  const vaToOffsetAny = (va: number): number => {
    for (const s of dataShs) {
      if (va >= s.addr && va < s.addr + s.size) {
        const off = va - s.addr + s.offset;
        return off < buf.length ? off : -1;
      }
    }
    return -1;
  };
  const isDataVa = (va: number): boolean => {
    for (const s of dataShs) {
      if (va >= s.addr && va < s.addr + s.size) return (s.flags & 0x4) === 0; // kod bolumu degilse
    }
    return false;
  };

  // 1) dynsym FUNC sembolleri -> dugumler
  let syms: ElfSymRaw[] = [];
  try {
    syms = readElfDynsyms(buf, lay);
  } catch {
    errors.push("cagri grafigi: .dynsym okunamadi");
  }
  const funcSyms = syms
    .filter((s) => s.isFunc && s.value > 0)
    .sort((a, b) => a.value - b.value)
    .slice(0, CAP_NODES - 128);
  for (const s of funcSyms) {
    ensureNode(s.value, "func", s.name || `sub_${s.value.toString(16)}`, s.size);
  }

  // 2) PLT stub cozumu (yalnizca x86-64: 16 B girdi + .rela.plt GOT esleme)
  let pltRange: { addr: number; size: number } | null = null;
  const pltNodeByEntry = new Map<number, NodeDraft>();
  if (isX64) {
    const plt = lay.shs.find((s) => s.name === ".plt" && s.addr > 0 && s.size > 0 && s.offset > 0);
    const rela = lay.shs.find((s) => s.name === ".rela.plt" && s.offset > 0);
    const relaByGot = new Map<number, string>();
    if (rela) {
      const cnt = Math.min(Math.floor(rela.size / 24), 4096);
      for (let i = 0; i < cnt; i++) {
        const o = rela.offset + i * 24;
        if (o + 24 > buf.length) break;
        const rOffset = lay.rd64n(o);
        const rInfo = lay.le ? buf.readBigUInt64LE(o + 8) : buf.readBigUInt64BE(o + 8);
        const symIdx = Number(rInfo >> 32n);
        const nm = syms[symIdx]?.name ?? "";
        if (nm) relaByGot.set(rOffset, nm);
      }
    }
    if (plt) {
      pltRange = { addr: plt.addr, size: plt.size };
      const cnt = Math.min(Math.floor(plt.size / 16), 1024);
      for (let i = 0; i < cnt; i++) {
        const va = plt.addr + i * 16;
        const off = vaToOffsetExec(va);
        if (off < 0 || off + 6 > buf.length) continue;
        if (buf[off] !== 0xff || buf[off + 1] !== 0x25) continue; // jmp *GOT kalibi
        const disp = buf.readInt32LE(off + 2);
        const gotVa = va + 6 + disp;
        const sym = relaByGot.get(gotVa);
        if (!sym) continue;
        const d = ensureNode(va, "plt", `plt:${sym}`, 16);
        if (d) pltNodeByEntry.set(va, d);
      }
    }
  }

  // 3) .init_array girisleri -> baslangic kokleri
  const initRoots: NodeDraft[] = [];
  for (const sec of lay.shs.filter((s) => s.name === ".init_array" || s.type === 14)) {
    if (sec.offset <= 0 || sec.size <= 0) continue;
    const ps = lay.is64 ? 8 : 4;
    const cnt = Math.min(Math.floor(sec.size / ps), 16);
    for (let i = 0; i < cnt; i++) {
      const va = lay.is64 ? lay.rd64n(sec.offset + i * 8) : lay.rd32(sec.offset + i * 4);
      if (!va) continue;
      const d = drafts.get(va) ?? ensureNode(va, "func", `init_${va.toString(16)}`, 0);
      if (d) initRoots.push(d);
    }
  }

  // 4) giris noktasi
  const entryVa = lay.entry || elf.entryPoint;
  const entryDraft = drafts.get(entryVa) ?? ensureNode(entryVa, "entry", "<entry>", 0);
  if (entryDraft) entryDraft.kind = "entry";

  // 5) kenarlar (yalnizca x86-64 govde taramasi)
  const xrefCount = new Map<number, number>();
  const edgeMap = new Map<string, EdgeDraft>();
  const sizes = new Map<number, number>();
  for (const [k, d] of drafts) sizes.set(k, d.size);
  const addEdge = (fromAddr: number, toAddr: number, kind: EdgeDraft["kind"], siteAddr: number): void => {
    const key = `${fromAddr}|${toAddr}|${kind}`;
    if (edgeMap.has(key)) return;
    if (edgeMap.size >= CAP_EDGES) {
      truncated = true;
      return;
    }
    edgeMap.set(key, { fromAddr, toAddr, kind, siteAddr });
  };

  const starts = [...drafts.keys()].sort((a, b) => a - b);
  if (isX64) {
    try {
      for (const addr of starts) {
        const d = drafts.get(addr);
        if (!d || d.scanned || d.kind === "plt" || d.kind === "api") continue;
        d.scanned = true;
        const len = bodyLength(addr, d.size, starts);
        if (len <= 0) continue;
        const off0 = vaToOffsetExec(addr);
        if (off0 < 0) continue;
        const scan = scanElfX64Body(buf, off0, len, addr, vaToOffsetAny, isDataVa);
        d.computeHits = scan.computeHits;

        for (const c of scan.calls) {
          if (c.target >= addr && c.target < addr + len) continue; // ayni govde
          // PLT araligina dustu mu?
          if (pltRange && c.target >= pltRange.addr && c.target < pltRange.addr + pltRange.size) {
            const entryVaPlt = pltRange.addr + Math.floor((c.target - pltRange.addr) / 16) * 16;
            const pd = pltNodeByEntry.get(entryVaPlt);
            if (pd) {
              addEdge(addr, pd.addr, "call", c.site);
              xrefCount.set(pd.addr, (xrefCount.get(pd.addr) ?? 0) + 1);
              d.callsOut++;
              const symName = pd.name.slice(4); // "plt:" oneki
              if (d.apis.length < MAX_NODE_APIS && !d.apis.some((x) => x.func === symName)) {
                d.apis.push({ dll: "", func: symName, via: "PLT" });
              }
            }
            continue;
          }
          // bilinen dugum? (tam eslesme -> govde kapsami)
          let td = drafts.get(c.target) ?? null;
          if (!td) {
            const cover = coveringStart(starts, sizes, c.target);
            if (cover >= 0) td = drafts.get(cover) ?? null;
          }
          if (!td) {
            // icratable bolumdeyse yeni "unknown" dugum
            const sec = execShs.find((s) => c.target >= s.addr && c.target < s.addr + s.size);
            if (sec) td = ensureNode(c.target, "unknown", `sub_${c.target.toString(16)}`, 0);
          }
          if (!td) continue;
          addEdge(addr, td.addr, "call", c.site);
          xrefCount.set(td.addr, (xrefCount.get(td.addr) ?? 0) + 1);
          d.callsOut++;
        }

        for (const s of scan.strings) {
          if (d.strings.length >= MAX_NODE_STRINGS) break;
          if (d.strings.some((x) => x.text === s.text)) continue;
          d.strings.push({ va: hx(s.addr), text: s.text });
        }
      }
    } catch (e) {
      errors.push(`cagri grafigi: ELF govde taramasi kisaldi (${e instanceof Error ? e.message : String(e)})`);
    }
  }

  // 6) nihai listeler
  const sorted = [...drafts.values()].sort((a, b) => a.addr - b.addr);
  const nodes: CallGraphNode[] = sorted.map((d, i) => ({
    idx: i,
    va: hx(d.va),
    rva: d.addr,
    name: d.name,
    kind: d.kind,
    section: d.section,
    size: d.size,
    callsOut: d.callsOut,
    xrefsIn: xrefCount.get(d.addr) ?? 0,
    apis: d.apis,
    strings: d.strings,
    computeHits: d.computeHits,
  }));
  const idxByAddr = new Map<number, number>();
  sorted.forEach((d, i) => idxByAddr.set(d.addr, i));
  const edges: CallGraphEdge[] = [];
  for (const e of edgeMap.values()) {
    const from = idxByAddr.get(e.fromAddr);
    const to = idxByAddr.get(e.toAddr);
    if (from === undefined || to === undefined) continue;
    edges.push({ from, to, kind: e.kind, site: hx(e.siteAddr) });
  }

  // 7) akis izi: .init_array "baslangic-oncesi", entry "baslangic", DFS, exit "kapanis"
  const entryIdx = idxByAddr.get(entryVa) ?? -1;
  const preInit = initRoots
    .map((d) => ({ idx: idxByAddr.get(d.addr) ?? -1, label: `.init_array girisi (${d.name})` }))
    .filter((x) => x.idx >= 0);
  const flow = buildFlow(nodes, edges, entryIdx, preInit);

  return {
    format: "dumperpro-callgraph",
    version: 1,
    arch: elfArchLabel(elf),
    nodes,
    edges,
    truncated,
    flow,
  };
}

// ------------------------- giris noktasi -------------------------

/**
 * Cagri grafigi + akis izi uretir. PE oncelidir; pe null ise ELF denenir.
 * Hicbir durumda throw etmez; hata toleransli calisir (errors.push ile bildirir).
 */
export function buildCallGraph(
  buf: Buffer,
  pe: PeInfo | null,
  elf: ElfInfo | null,
  errors: string[],
): CallGraphData | null {
  if (!pe && !elf) return null;
  try {
    if (pe) return buildPeGraph(buf, pe, errors);
    if (elf) return buildElfGraph(buf, elf, errors);
    return null;
  } catch (e) {
    errors.push(`cagri grafigi: ${e instanceof Error ? e.message : String(e)}`);
    return null;
  }
}
