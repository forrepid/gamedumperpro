// ----------------------------------------------------------------------------
// DumperPro Online - Cokme gunlugu (crash log) + .NET stack trace demystify
//
// Kapsam: .NET/Mono stack trace satirlarini ("at Type.Method(...)" bicimi)
// okunur hale getirir (Ben.Demystifier davranisi referans, kod kopyalamasi
// yok; Apache-2.0 kaynak sadece davranis teyidi icin incelemistir) ve Unity /
// .NET / Unreal cokme gunluklerini istisna gruplarina ayirir.
//
// Demystify kurallari (Ben.Demystifier "EnhancedStackTrace" semantigi):
//   - "at " oneki temizlenir; " in <dosya>:line <n>" / " in <dosya>:<n>[:<col>]"
//     kuyrugu aynen korunur (":0" dahil; PDB yoksa kaynak satirlari budur).
//   - <Method>d__N.MoveNext()  -> async      : Type.Method()
//     (ihtiyari [[...]] jenerik durum-makinesi argumanlari silinir; "d__" +
//     MoveNext olmayan varyantlar iterator sayilir)
//   - <Method>b__N[_M]()       -> lambda     : Type.Method()+lambda[M]
//     ("+<>c__DisplayClassN_M" ara sinif oneki tipten dusurulur)
//   - <Method>g__Local|N_M()   -> localfunc  : Type.Method()+LocalFunc(Local)
//   - Backtick jenerikler: List`1[System.Int32] -> List<int>;
//     Dictionary`2[System.String,System.Int32] -> Dictionary<string, int>;
//     derleme niteleyicileri (",mscorlib...") ve bilinen CLR tip adlari
//     kisaltilir (Int32->int, String->string, Int64->long, Boolean->bool,
//     Object->object, Single->float, Double->double).
//   - Dusuk degerli frame'ler (Ben.Demystifier "no value" grubu)
//     ExceptionDispatchInfo.Throw, TaskAwaiter.HandleNonSuccessAndDebugger-
//     Notification / ThrowForNonSuccess / GetResult, Task.ValidateEnd/Throw,
//     RuntimeMethodHandle.InvokeMethod, ThrowHelper.Throw*, ValueTask.Unwrap,
//     AwaitTaskContinuation.Invoke -> kind "system", cozulen listeden
//     ayiklanir (notes'ta bildirilir).
//   - "--- End of stack trace from previous location..." satiri frame degil,
//     ayri cagri zinciri ayiricisidir (notes'ta "ic istisnadan devam" + yeni
//     segment).
//
// parseCrashLog: metin (utf8, bozuk baytta latin1 denemesi) satir satir
// taranir; "Tip: mesaj" istisna basliklari + "at " frameleri istisna
// gruplarina baglanir; ayni tip+mesaj tekrarlari count++ ile birlestirilir.
// Motor tespiti: unity (UnityEngine., com.unity, UnityPlayer, il2cpp, Mono),
// ue (Fatal error / Assertion failed / Ensure), dotnet (System./Microsoft.).
// Platform ipuclari: Android (AndroidRuntime, /data/app/), iOS (UIKit,
// CoreFoundation), Windows (KERNELBASE, ntdll), macOS, Linux.
// Unity player.log logcat basliklari ("--------- beginning of") es gecilir.
//
// Kapsamlar: taranan metin ilk 8 MB, en fazla 500 istisna, istisna basina en
// fazla 200 frame. never-throw; .NET stack kalibi yoksa null doner.
// ----------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// tipler
// ---------------------------------------------------------------------------

export type DemystKind = "normal" | "async" | "iterator" | "lambda" | "localfunc" | "system" | "unknown";

export interface DemystFrame {
  original: string;
  resolved: string;
  kind: DemystKind;
}

export interface CrashException {
  type: string;
  message: string;
  frames: DemystFrame[];
  rawFrames: string[];
  count: number;
  firstLine: number;
  /** demystify sonrasi " in <dosya>:line" kuyrugu olan ilk frame */
  topSourceFrame?: string;
}

export interface CrashLogInfo {
  kind: "crashlog";
  valid: boolean;
  engine: "unity" | "dotnet" | "ue" | "unknown";
  exceptionCount: number;
  /** en fazla 500 (asimda notes'a not) */
  exceptions: CrashException[];
  platformHints: string[];
  notes: string[];
  error?: string;
}

// --- kapsam sabitleri -------------------------------------------------------

const MAX_LOG_BYTES = 8 * 1024 * 1024;
const MAX_EXCEPTIONS = 500;
const MAX_FRAMES_PER_EXCEPTION = 200;
const MAX_NOTES = 48;

// ---------------------------------------------------------------------------
// backtick jenerik cozumu: List`1[System.Int32] -> List<int>
// ---------------------------------------------------------------------------

const CLR_SHORT_NAMES: Record<string, string> = {
  Int32: "int",
  String: "string",
  Int64: "long",
  Boolean: "bool",
  Object: "object",
  Single: "float",
  Double: "double",
  Int16: "short",
  UInt32: "uint",
  UInt64: "ulong",
  Byte: "byte",
  Char: "char",
};

function abbreviateArg(arg: string): string {
  const dot = arg.lastIndexOf(".");
  const last = dot >= 0 ? arg.slice(dot + 1) : arg;
  return CLR_SHORT_NAMES[last] ?? arg;
}

/** "[...]" icindeki top-level virgullerle ayirir; derleme niteleyicisi silinir. */
function parseBracketArgs(text: string, start: number): { args: string[]; end: number } | null {
  if (text[start] !== "[") return null;
  let depth = 0;
  const args: string[] = [];
  let cur = "";
  for (let j = start; j < text.length; j++) {
    const c = text[j]!;
    if (c === "[") {
      depth++;
      if (depth === 1) continue;
    } else if (c === "]") {
      depth--;
      if (depth === 0) {
        args.push(cur);
        return { args, end: j + 1 };
      }
    }
    if (c === "," && depth === 1) {
      args.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  return null;
}

/** [[Tip,asm],[Tip2,asm2]] bicimli tek arguani temizler (FQ4 niteleyicisi). */
function cleanAssemblyQualified(arg: string): string {
  let a = arg.trim();
  if (a.startsWith("[") && a.endsWith("]")) a = a.slice(1, -1);
  // ilk top-level virgulden sonrasi derleme niteleyicisi
  let depth = 0;
  for (let i = 0; i < a.length; i++) {
    const c = a[i]!;
    if (c === "[") depth++;
    else if (c === "]") depth--;
    else if (c === "," && depth === 0) return a.slice(0, i).trim();
  }
  return a;
}

function expandGenerics(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const tick = text.indexOf("`", i);
    if (tick < 0) {
      out += text.slice(i);
      break;
    }
    // sayi + "[" ardindan mi?
    let d = tick + 1;
    while (d < text.length && text[d]! >= "0" && text[d]! <= "9") d++;
    if (d === tick + 1 || text[d] !== "[") {
      out += text.slice(i, d);
      i = d;
      continue;
    }
    // backtick oncesi tanimlayici (korunur)
    let idStart = tick;
    while (idStart > i && /[\w.+\-]/.test(text[idStart - 1]!)) idStart--;
    out += text.slice(i, idStart);
    const parsed = parseBracketArgs(text, d);
    if (!parsed) {
      out += text.slice(idStart, d + 1);
      i = d + 1;
      continue;
    }
    const args = parsed.args
      .map((a) => expandGenerics(cleanAssemblyQualified(a)))
      .map((a) => abbreviateArg(a));
    out += `${text.slice(idStart, tick)}<${args.join(", ")}>`;
    i = parsed.end;
  }
  return out;
}

// ---------------------------------------------------------------------------
// tekil frame cozumu
// ---------------------------------------------------------------------------

const LOW_VALUE_PATTERNS: RegExp[] = [
  /ExceptionDispatchInfo\.Throw\s*\(/,
  /TaskAwaiter\.(HandleNonSuccessAndDebuggerNotification|ThrowForNonSuccess|GetResult)\s*\(/,
  /(?:^|[+.<])Task\.(ValidateEnd|Throw)\s*\(/,
  /RuntimeMethodHandle\.InvokeMethod\s*\(/,
  /ThrowHelper\.Throw\w*\s*\(/,
  /(?:^|[+.<])ValueTask\.Unwrap\s*\(/,
  /AwaitTaskContinuation\.Invoke/,
];

const END_OF_STACK_RE = /^---\s*End of stack trace/i;
const END_OF_STACK_PREV_RE = /^---\s*End of stack trace from previous location/i;

/** Tipten kapanis makinesi/lambda ara sinif oneklerini dusurur. */
function cleanTypePrefix(prefix: string): string {
  let p = prefix.trim();
  p = p.replace(/\+<>c(__DisplayClass\d+_\d+)?$/, "");
  p = p.replace(/[./+]$/, "");
  return p;
}

/** " in <dosya>:line <n>" / " in <dosya>:<n>[:<col>]" kuyrugu; yoksa "". */
function splitLocationTail(s: string): { base: string; tail: string } {
  const m = /\s+in\s+([^\r\n]+?)\s*:\s*(?:line\s*)?(\d+)\s*$/.exec(s);
  if (!m) return { base: s, tail: "" };
  return { base: s.slice(0, m.index), tail: s.slice(m.index) };
}

function resolveStateMachine(base: string, tail: string): DemystFrame {
  const m = /<([A-Za-z_]\w*)>([dg])__(\d+)/.exec(base);
  if (!m) {
    const expanded = expandGenerics(base);
    const kind: DemystKind = expanded.includes("(") ? "normal" : "unknown";
    return { original: base, resolved: expanded + tail, kind };
  }
  const methodName = m[1]!;
  // ihtiyari [[...]] jenerik argumanlarini dengeli sekilde sil
  let pos = m.index + m[0].length;
  if (base[pos] === "[") {
    const parsed = parseBracketArgs(base, pos);
    if (parsed) pos = parsed.end;
  }
  const rest = base.slice(pos);
  const isMoveNext = /[:.]\s*MoveNext\s*\(/.test(rest);
  const typeName = cleanTypePrefix(base.slice(0, m.index));
  const kind: DemystKind = isMoveNext ? "async" : "iterator";
  return {
    original: base,
    resolved: `${typeName}.${methodName}()${tail}`,
    kind,
  };
}

export function demystifyFrame(raw: string): DemystFrame {
  const original = raw.trim();
  if (END_OF_STACK_RE.test(original)) {
    return { original, resolved: original, kind: "system" };
  }
  // "at " onekini temizle
  let s = original.replace(/^at\s+/i, "");
  const { base, tail } = splitLocationTail(s);

  // dusuk degerli (system) frame'ler
  for (const re of LOW_VALUE_PATTERNS) {
    if (re.test(base)) {
      return { original, resolved: expandGenerics(base) + tail, kind: "system" };
    }
  }

  // local function: <Outer>g__Local|N_M
  const g = /<([A-Za-z_]\w*)>g__([A-Za-z_]\w*)\|/.exec(base);
  if (g) {
    const typeName = cleanTypePrefix(base.slice(0, g.index));
    return {
      original,
      resolved: `${typeName}.${g[1]}()+LocalFunc(${g[2]})${tail}`,
      kind: "localfunc",
    };
  }

  // lambda: <Method>b__N[_M]  (+<>c__DisplayClassN_M ara sinifi tipi bulaniklastirir)
  const b = /<([A-Za-z_]\w*)>b__(\d+)(?:_(\d+))?/.exec(base);
  if (b) {
    const typeName = cleanTypePrefix(base.slice(0, b.index));
    const idx = b[3] ?? b[2]!;
    return {
      original,
      resolved: `${typeName}.${b[1]}()+lambda[${idx}]${tail}`,
      kind: "lambda",
    };
  }

  // async / iterator durum makineleri
  if (/<[A-Za-z_]\w*>d__\d+/.test(base)) {
    return resolveStateMachine(base, tail);
  }

  const expanded = expandGenerics(base);
  const kind: DemystKind = expanded.includes("(") ? "normal" : "unknown";
  return { original, resolved: expanded + tail, kind };
}

// ---------------------------------------------------------------------------
// iz demystify + ayiklama
// ---------------------------------------------------------------------------

export function demystifyTrace(frames: string[]): { frames: DemystFrame[]; notes: string[] } {
  const out: DemystFrame[] = [];
  const notes: string[] = [];
  let segment = 1;
  let systemCount = 0;
  let systemSample = "";

  for (const raw of frames) {
    const line = raw.trim();
    if (END_OF_STACK_RE.test(line)) {
      segment++;
      const flavor = END_OF_STACK_PREV_RE.test(line) ? "ic istisnadan devam" : "istisna zinciri devami";
      notes.push(`ayirici @${out.length}: ${flavor} (yeni cagri zinciri #${segment})`);
      continue;
    }
    const f = demystifyFrame(raw);
    if (f.kind === "system") {
      systemCount++;
      if (!systemSample) systemSample = f.resolved;
      continue;
    }
    out.push(f);
  }

  if (systemCount > 0) {
    notes.unshift(
      `${systemCount} dusuk degerli frame ayiklandi (system)${systemSample ? `; ilk: ${systemSample}` : ""}`,
    );
  }
  return { frames: out, notes };
}

// ---------------------------------------------------------------------------
// cokme gunlugu tarayici
// ---------------------------------------------------------------------------

interface CrashGroup {
  type: string;
  message: string;
  firstLine: number;
  rawFrames: string[];
  count: number;
  framesTruncated: boolean;
}

const UNHANDLED_RE = /^\s*Unhandled\s+(?:exception|Exception|error|Error)\s*[.:]\s*/i;
const RETHROW_RE = /^\s*Rethrow as\s+/i;
const HEADER_RE = /^\s*([A-Za-z_][\w.]*(?:Exception|Error))\s*[::]\s*(.*)$/;
const UE_FATAL_RE = /^\s*Fatal error\s*[::]\s*(.*)$/i;
const UE_ASSERT_RE = /^\s*(Assertion failed|Ensure condition failed)\s*[::]\s*(.*)$/i;
const FRAME_RE = /^\s*at\s+(.+)$/i;
const LOGCAT_HEADER_RE = /^\s*-{3,}\s*beginning of\b/i;

function decodeLogText(buf: Buffer, notes: string[]): string {
  let src = buf;
  if (buf.length > MAX_LOG_BYTES) {
    src = buf.subarray(0, MAX_LOG_BYTES);
    notes.push(`gunluk ilk ${MAX_LOG_BYTES} bayt ile sinirlandi (toplam ${buf.length})`);
  }
  let s = src.toString("utf8");
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  if (s.includes("\uFFFD")) {
    const alt = src.toString("latin1");
    if (!alt.includes("\uFFFD")) {
      s = alt;
      notes.push("utf8 cozumunde bozuk bayt - latin1 ile devam edildi");
    }
  }
  return s;
}

function detectEngine(text: string, notes: string[]): "unity" | "dotnet" | "ue" | "unknown" {
  const unityHit = /UnityEngine\.|UnityEditor\.|com\.unity|UnityPlayer|Unity Player|libunity|il2cpp|\bMono\b/i.test(text);
  const ueHit = /Fatal error|Assertion failed|Ensure condition failed|Callstack:/i.test(text);
  const dotnetHit = /(System|Microsoft)\.[A-Z]\w|\b\.NET\b|AppDomain/i.test(text);
  if (unityHit) {
    notes.push("motor: unity (UnityEngine/Mono ipuclari)");
    return "unity";
  }
  if (ueHit) {
    notes.push("motor: ue (Unreal cokme ipuclari)");
    return "ue";
  }
  if (dotnetHit) {
    notes.push("motor: dotnet (System/Microsoft ipuclari)");
    return "dotnet";
  }
  notes.push("motor: bilinmiyor");
  return "unknown";
}

function detectPlatformHints(text: string): string[] {
  const hints: string[] = [];
  const push = (re: RegExp, hint: string): void => {
    if (hints.length < 8 && re.test(text) && !hints.includes(hint)) hints.push(hint);
  };
  push(/AndroidRuntime|\/data\/app\/|libunity\.so|com\.unity3d|\bAndroid\b/i, "Android");
  push(/UIKit|CoreFoundation|\/var\/containers\/|libsystem_kernel|\biOS\b/i, "iOS");
  push(/KERNELBASE|ntdll\.dll|UnityPlayer\.dll|Win32|\bWindows\b|[A-Z]:\\/i, "Windows");
  push(/libsystem_\w+\.dylib|\/Applications\/|\bDarwin\b|\bmacOS\b/i, "macOS");
  push(/libc\.so\.6|\/usr\/lib|\bLinux\b/i, "Linux");
  return hints;
}

export function parseCrashLog(buf: Buffer): CrashLogInfo | null {
  const notes: string[] = [];
  if (!buf || buf.length === 0) return null;

  const text = decodeLogText(buf, notes);
  const lines = text.split(/\r?\n/);

  const engine = detectEngine(text, notes);
  const platformHints = detectPlatformHints(text);
  if (platformHints.length) notes.push(`platform ipuclari: ${platformHints.join(", ")}`);

  const groupsByKey = new Map<string, CrashGroup>();
  const order: CrashGroup[] = [];
  let totalOccurrences = 0;
  let distinctSeen = 0;
  let sawFrame = false;
  let sawHeader = false;

  for (let li = 0; li < lines.length; li++) {
    const line = lines[li]!;
    if (LOGCAT_HEADER_RE.test(line)) continue;

    // istisna basligi (on-ekler soyulur)
    let candidate = line.replace(UNHANDLED_RE, "").replace(RETHROW_RE, "");
    let type: string | null = null;
    let message = "";
    const hm = HEADER_RE.exec(candidate);
    if (hm) {
      type = hm[1]!;
      message = hm[2] ?? "";
    } else {
      const fm = UE_FATAL_RE.exec(candidate);
      if (fm) {
        type = "Fatal error";
        message = fm[1] ?? "";
      } else {
        const am = UE_ASSERT_RE.exec(candidate);
        if (am) {
          type = am[1]!;
          message = am[2] ?? "";
        }
      }
    }

    if (type !== null) {
      sawHeader = true;
      totalOccurrences++;
      const key = `${type}\u0000${message}`;
      const existing = groupsByKey.get(key);
      if (existing) {
        existing.count++;
        continue;
      }
      distinctSeen++;
      if (distinctSeen > MAX_EXCEPTIONS) {
        continue;
      }
      const group: CrashGroup = {
        type,
        message,
        firstLine: li + 1,
        rawFrames: [],
        count: 1,
        framesTruncated: false,
      };
      groupsByKey.set(key, group);
      order.push(group);
      continue;
    }

    // frame satiri
    const fr = FRAME_RE.exec(line);
    if (fr && order.length > 0) {
      sawFrame = true;
      const group = order[order.length - 1]!;
      if (group.rawFrames.length < MAX_FRAMES_PER_EXCEPTION) {
        group.rawFrames.push(line.trim());
      } else if (!group.framesTruncated) {
        group.framesTruncated = true;
        notes.push(`"${group.type}" frame listesi ${MAX_FRAMES_PER_EXCEPTION} ile sinirlandi`);
      }
    }
  }

  if (!sawHeader && !sawFrame) return null;

  const exceptions: CrashException[] = [];
  for (const group of order.slice(0, MAX_EXCEPTIONS)) {
    const trace = demystifyTrace(group.rawFrames);
    for (const n of trace.notes) {
      if (notes.length < MAX_NOTES) notes.push(`[${group.type}] ${n}`);
    }
    const topSourceFrame = trace.frames.find((f) => f.resolved.includes(" in "))?.resolved;
    const exc: CrashException = {
      type: group.type,
      message: group.message,
      frames: trace.frames,
      rawFrames: group.rawFrames,
      count: group.count,
      firstLine: group.firstLine,
    };
    if (topSourceFrame) exc.topSourceFrame = topSourceFrame;
    exceptions.push(exc);
  }
  if (order.length > MAX_EXCEPTIONS) {
    notes.push(`istisna listesi ${MAX_EXCEPTIONS} ile sinirlandi (toplam ${order.length} farkli)`);
  }

  const info: CrashLogInfo = {
    kind: "crashlog",
    valid: true,
    engine,
    exceptionCount: totalOccurrences,
    exceptions,
    platformHints,
    notes,
  };
  return info;
}

// ---------------------------------------------------------------------------
// 0.7.0 D-6 faz 2: analiz hatti hata mesajlarini tek satir
// "ne oldu - neden - ne yapmali" zincirine cevirir (Ben.Demystifier'in
// "insan-okur istisna" felsefesinin kendi modul hatalarina uyarlanmasi).
// Rapot sekmesindeki "Kismi parse uyarilari" satirlari bu formatta.
// ---------------------------------------------------------------------------

export interface DemystifiedError {
  raw: string;
  /** ne oldu (kisa) */
  what: string;
  /** neden */
  why?: string;
  /** ne yapmali */
  hint?: string;
}

interface ErrRule {
  re: RegExp;
  what: string;
  why?: string;
  hint?: string;
}

/** Kendi modullerimizin urettigi bilinen hata kaliplari (en cok eslesen once). */
const ERR_RULES: ErrRule[] = [
  {
    re: /index sifreli.*anahtar/i,
    what: "PAK index'i AES ile sifreli",
    why: "oyun paklayicisi birincil/dizin indexini sifrelemis",
    hint: "'AES anahtari' alanina 32 baytlik (64 hex) index anahtari girin; anahtar diskte saklanmaz",
  },
  {
    re: /anahtar hatali olabilir/i,
    what: "Sifreli index dogrulanamadi",
    why: "girilen anahtar bu pak icin yanlis",
    hint: "anahtari dogrulayin (EncryptionKeyGuid eslesmesi); ayni oyunun baska pakleri ayni anahtari kullanir",
  },
  {
    re: /Oodle ile sikistirilmis|Oodle.*desteklenmiyor/i,
    what: "Birincil index Oodle ile sikistirilmis",
    why: "Oodle codec'i web platformunda bulunmuyor",
    hint: "zlib paklayicili pak kullanin veya C++ PakLister ciktisini (--pakey) inceleyin",
  },
  {
    re: /dizin indexi.*cozulemedi|dizin indexi kayitlari dogrulanamadi/i,
    what: "PAK dizin indexi okunamadi",
    why: "blogu sifreli (anahtar yok) veya layout farki",
    hint: "anahtarla tekrar deneyin; hata surerse paketi 'repak -v' ile dogrulayin",
  },
  {
    re: /Doku konteyneri tespit edilmedi/i,
    what: "Doku konteyneri taninamadi",
    why: "DDS/KTX/KTX2/PVR/ASTC magic'i bulunamadi",
    hint: "ham GPU verisi ise baslik (header) bilgisi olmadan cozulemez; 'Doku' sekmesinde yine de baslik ozeti gosterilir",
  },
  {
    re: /cozulemedi \(format\/boyut limiti\)|cozulemez \(format/i,
    what: "Doku cozulemedi",
    why: "format faz 2 kapsaminda (BC7/BC6H/ASTC) veya boyut limiti asti",
    hint: "BC1/BC3/BC4/BC5 + ETC1/ETC2 tam desteklenir; 64 MB ustu mip'ler atlanir",
  },
  {
    re: /module image is not a x64 PE/i,
    what: "Bellek modulu x64 PE degil",
    why: "Linux hedefte ana modul ELF (PE degil)",
    hint: "ELF snapshot hattini kullanin (0.6.8 A-2: <adi>_mapped.so + elf_report.txt)",
  },
  {
    re: /PAK index offset\/boyut gecersiz|index offset\/boyut gecersiz/i,
    what: "PAK index konumu gecersiz",
    why: "footer'daki IndexOffset/IndexSize dosya sinirlari disinda",
    hint: "paket bozuk olabilir; kaynak paketi yeniden dogrulayin (hash)",
  },
  {
    re: /PackageFileSummary okunamadi/i,
    what: "UAsset ozet alani okunamadi",
    why: "magic 0x9E2A83C1 eslesmedi veya surum alanlari taninmadi",
    hint: "unversioned asset'ler desteklenmez; .uasset/.umap uzantisini teyit edin",
  },
  {
    re: /UTOC basligi okunamadi/i,
    what: "UTOC basligi okunamadi",
    why: "magic 'UTOC' eslesmedi veya v2+ alanlari beklenmedik",
    hint: ".utoc yukleyin; .ucas yalnizca veri konteyneridir (TOC olmadan chunk maplenemez)",
  },
  {
    re: /footer bulunamadi|footer magic bulunamadi/i,
    what: "PAK footer bulunamadi",
    why: "dosyanin son 1 KB'inde 0x5A6F12E1 magic'i yok",
    hint: "uzantinin .pak oldugunu teyit edin; parcalanmis/kesik dosya olabilir",
  },
  {
    re: /Oyun dosyasi parse hatasi|cozumleme hatasi/i,
    what: "Parse istisnasi",
    why: "modul beklenmedik bicim durdurdu (buffer limiti/alan sapmasi)",
    hint: "dosyayi kucuk bir ornekle tekrar deneyin; sorun kaliciyse loglari bildirin",
  },
];

/**
 * Analiz modullerinin urettigi hata/uyari metnini tek satir
 * "ne oldu - neden - ne yapmali" zincirine cevirir. Bilinen kaliplar
 * tablodan; bilinmeyenler "X hatasi: Y" / "Y - Z" bolunmesiyle genel dusus.
 * never-throw.
 */
export function demystifyAnalysisError(raw: string): DemystifiedError {
  const s = (raw ?? "").trim();
  if (!s) return { raw: "", what: "(bos uyari)" };
  for (const r of ERR_RULES) {
    if (r.re.test(s)) return { raw: s, what: r.what, why: r.why, hint: r.hint };
  }
  const colon = s.match(/^([A-Za-z\u00C7\u011E\u0130\u00D6\u015E\u00DC\u00E7\u011F\u0131\u00F6\u015F\u00FC0-9 ._/-]+?) hatas(?:i|\u0131)[:.]\s*(.+)$/u);
  if (colon) return { raw: s, what: `${colon[1]!.trim()} basarisiz`, why: colon[2]!.trim() };
  const parts = s.split(/\s+-\s+/);
  return { raw: s, what: parts[0] ?? s, why: parts[1], hint: parts[2] };
}
