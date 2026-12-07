// ----------------------------------------------------------------------------
// DumperPro Online - Kismet (Blueprint) bytecode okuyucu (0.7.2, D-3 faz 2)
//
// UAssetAPI (MIT) + CUE4Parse (MIT) DAVRANISI referans alinmistir (kod
// kopyalamasi yok); opcode tablosu + operand duzenleri upstream kaynak
// incelemesiyle dogrulandi:
//   - CUE4Parse UE4/Kismet/EExprToken.cs         (opcode <-> byte esleme)
//   - CUE4Parse UE4/Kismet/KismetExpression.cs   (operand duzenleri, 100 expr)
//   - UAssetAPI AssetBinaryReader.XFER_PROP_POINTER (KismetPropertyPointer:
//     UE4.26+ (FileVersionUE4 >= 522, bkz. CUE4Parse EGame.cs eslemesi) =>
//     FFieldPath: i32 count + countxFName + i32 owner; oncesi: i32 raw idx)
//   - UAssetAPI ExportTypes/StructExport.Read    (script konumu: property
//     listesinden sonra i32 iCodeSize + i32 storageSize + storage baytlari)
//   - CUE4Parse MappingsProvider/Usmap EPropertyType (0.7.2 usmap ile ayni
//     ordinal tablosu DEGIL - kismet tablosu Script.h tabanlidir)
//
//Surum esikleri (CUE4Parse EGame.cs FileVersionUE4 eslemesinden):
//   UE4.21-4.23 -> 517 | UE4.24-4.25 -> 518 | UE4.26+ -> 522 | UE5 -> ayrı
//   FFieldPath + SetArray-yeni-form: ue4 >= 522 veya UE5
//   FVector/FRotator/FQuat double (LWC): yalnizca UE5
//
// SINIRLAR (durst):
//   1) Yalnizca OKUMA/gosterim - yazma/duzenleme kapsam disi.
//   2) Kepenkler: ust-seviye komut 2000, ic-ice derinlik 24, metin 240
//      karakter, toplam opcode cozumu 50k. Asla throw etmez; uyumsuzlukta
//      yuruyusu keser + stopReason/notes yazar.
//   3) Bilinmeyen opcode => yuruyus durur (komut listesi o ana kadardir;
//      sessizce yanlis cozmek yerine durust durus).
// ----------------------------------------------------------------------------

import type { KismetInsn } from "./types";

// --- opcode tablosu (CUE4Parse EExprToken.cs birebir) -----------------------

export const EX_NAMES: Record<number, string> = {
  0x00: "EX_LocalVariable",
  0x01: "EX_InstanceVariable",
  0x02: "EX_DefaultVariable",
  0x04: "EX_Return",
  0x06: "EX_Jump",
  0x07: "EX_JumpIfNot",
  0x09: "EX_Assert",
  0x0b: "EX_Nothing",
  0x0c: "EX_NothingInt32",
  0x0f: "EX_Let",
  0x11: "EX_BitFieldConst",
  0x12: "EX_ClassContext",
  0x13: "EX_MetaCast",
  0x14: "EX_LetBool",
  0x15: "EX_EndParmValue",
  0x16: "EX_EndFunctionParms",
  0x17: "EX_Self",
  0x18: "EX_Skip",
  0x19: "EX_Context",
  0x1a: "EX_Context_FailSilent",
  0x1b: "EX_VirtualFunction",
  0x1c: "EX_FinalFunction",
  0x1d: "EX_IntConst",
  0x1e: "EX_FloatConst",
  0x1f: "EX_StringConst",
  0x20: "EX_ObjectConst",
  0x21: "EX_NameConst",
  0x22: "EX_RotationConst",
  0x23: "EX_VectorConst",
  0x24: "EX_ByteConst",
  0x25: "EX_IntZero",
  0x26: "EX_IntOne",
  0x27: "EX_True",
  0x28: "EX_False",
  0x29: "EX_TextConst",
  0x2a: "EX_NoObject",
  0x2b: "EX_TransformConst",
  0x2c: "EX_IntConstByte",
  0x2d: "EX_NoInterface",
  0x2e: "EX_DynamicCast",
  0x2f: "EX_StructConst",
  0x30: "EX_EndStructConst",
  0x31: "EX_SetArray",
  0x32: "EX_EndArray",
  0x33: "EX_PropertyConst",
  0x34: "EX_UnicodeStringConst",
  0x35: "EX_Int64Const",
  0x36: "EX_UInt64Const",
  0x37: "EX_DoubleConst",
  0x38: "EX_Cast",
  0x39: "EX_SetSet",
  0x3a: "EX_EndSet",
  0x3b: "EX_SetMap",
  0x3c: "EX_EndMap",
  0x3d: "EX_SetConst",
  0x3e: "EX_EndSetConst",
  0x3f: "EX_MapConst",
  0x40: "EX_EndMapConst",
  0x41: "EX_Vector3fConst",
  0x42: "EX_StructMemberContext",
  0x43: "EX_LetMulticastDelegate",
  0x44: "EX_LetDelegate",
  0x45: "EX_LocalVirtualFunction",
  0x46: "EX_LocalFinalFunction",
  0x48: "EX_LocalOutVariable",
  0x4a: "EX_DeprecatedOp4A",
  0x4b: "EX_InstanceDelegate",
  0x4c: "EX_PushExecutionFlow",
  0x4d: "EX_PopExecutionFlow",
  0x4e: "EX_ComputedJump",
  0x4f: "EX_PopExecutionFlowIfNot",
  0x50: "EX_Breakpoint",
  0x51: "EX_InterfaceContext",
  0x52: "EX_ObjToInterfaceCast",
  0x53: "EX_EndOfScript",
  0x54: "EX_CrossInterfaceCast",
  0x55: "EX_InterfaceToObjCast",
  0x5a: "EX_WireTracepoint",
  0x5b: "EX_SkipOffsetConst",
  0x5c: "EX_AddMulticastDelegate",
  0x5d: "EX_ClearMulticastDelegate",
  0x5e: "EX_Tracepoint",
  0x5f: "EX_LetObj",
  0x60: "EX_LetWeakObjPtr",
  0x61: "EX_BindDelegate",
  0x62: "EX_RemoveMulticastDelegate",
  0x63: "EX_CallMulticastDelegate",
  0x64: "EX_LetValueOnPersistentFrame",
  0x65: "EX_ArrayConst",
  0x66: "EX_EndArrayConst",
  0x67: "EX_SoftObjectConst",
  0x68: "EX_CallMath",
  0x69: "EX_SwitchValue",
  0x6a: "EX_InstrumentationEvent",
  0x6b: "EX_ArrayGetByRef",
  0x6c: "EX_ClassSparseDataVariable",
  0x6d: "EX_FieldPathConst",
  0x70: "EX_AutoRtfmTransact",
  0x71: "EX_AutoRtfmStopTransact",
  0x72: "EX_AutoRtfmAbortIfNot",
  0x73: "EX_AutoRtfmAbort",
};

// --- kepenkler ---------------------------------------------------------------

const CAP_MAX_STMT = 2_000; // ust-seviye komut kepeni
const CAP_MAX_NEST = 24; // ic-ice ifade derinligi
const CAP_MAX_TEXT = 240; // tek komut metin uzunlugu
const CAP_MAX_TOTAL_OPS = 50_000; // toplam opcode cozumu
const CAP_MAX_CALLS = 512;
const CAP_MAX_VARS = 256;
const CAP_MAX_PARAM = 256; // fonksiyon cagrisi parametre kepeni

// --- giris sozlesmesi ---------------------------------------------------------

export interface KismetCtx {
  ue4: number;
  ue5?: number;
  fname(idx: number, num: number): string;
  pkgIndex(idx: number): string | null; // >0 export adi, <0 import adi, 0 null
}

export interface KismetWalk {
  insns: KismetInsn[];
  insnCount: number;
  complete: boolean;
  stopReason?: string;
  calls: string[];
  vars: string[];
  notes: string[];
}

// --- alt duzey okuyucu --------------------------------------------------------

interface RC {
  buf: Buffer;
  p: number;
  end: number;
}

function rU8(c: RC): number | null {
  if (c.p + 1 > c.end) return null;
  return c.buf[c.p++];
}
function rI16(c: RC): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readInt16LE(c.p);
  c.p += 2;
  return v;
}
function rU16(c: RC): number | null {
  if (c.p + 2 > c.end) return null;
  const v = c.buf.readUInt16LE(c.p);
  c.p += 2;
  return v;
}
function rI32(c: RC): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readInt32LE(c.p);
  c.p += 4;
  return v;
}
function rU32(c: RC): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readUInt32LE(c.p);
  c.p += 4;
  return v;
}
function rI64(c: RC): number | null {
  if (c.p + 8 > c.end) return null;
  const v = Number(c.buf.readBigInt64LE(c.p));
  c.p += 8;
  return v;
}
function rU64(c: RC): number | null {
  if (c.p + 8 > c.end) return null;
  const v = c.buf.readBigUInt64LE(c.p);
  c.p += 8;
  return Number(v);
}
function rF32(c: RC): number | null {
  if (c.p + 4 > c.end) return null;
  const v = c.buf.readFloatLE(c.p);
  c.p += 4;
  return v;
}
function rF64(c: RC): number | null {
  if (c.p + 8 > c.end) return null;
  const v = c.buf.readDoubleLE(c.p);
  c.p += 8;
  return v;
}

// FReal (LWC): UE5 => double, UE4 => float
function rReal(c: RC, ue5: boolean): number | null {
  return ue5 ? rF64(c) : rF32(c);
}

// XFERSTRING: null-terminatorlu ASCII; terminator tuketilir (CUE4Parse: read
// + Position++ ile ayni)
function rStringConst(c: RC, max = 4096): string | null {
  const start = c.p;
  while (c.p < c.end && c.buf[c.p] !== 0 && c.p - start < max) c.p++;
  if (c.p >= c.end) return null;
  const s = c.buf.toString("latin1", start, c.p);
  c.p++; // null terminator
  return s;
}

// XFERUNICODESTRING: null-terminatorlu UTF-16LE; 2-bayt terminator tuketilir
function rUnicodeStringConst(c: RC, max = 4096): string | null {
  const start = c.p;
  while (c.p + 1 < c.end && c.buf.readUInt16LE(c.p) !== 0 && (c.p - start) / 2 < max) c.p += 2;
  if (c.p + 1 >= c.end) return null;
  let s = "";
  for (let j = start; j < c.p; j += 2) s += String.fromCharCode(c.buf.readUInt16LE(j));
  c.p += 2; // terminator
  return s;
}

// --- yuruyus ------------------------------------------------------------------

// Toplam opcode cozum sayaci (tum ic-ice okumalar dahil)
interface Acc {
  ops: number;
  calls: string[];
  vars: string[];
}

function pushCall(acc: Acc, name: string, cap: number): void {
  if (acc.calls.length < cap && !acc.calls.includes(name)) acc.calls.push(name);
}
function pushVar(acc: Acc, name: string, cap: number): void {
  if (acc.vars.length < cap && !acc.vars.includes(name)) acc.vars.push(name);
}

function clip(s: string): string {
  if (s.length <= CAP_MAX_TEXT) return s;
  return `${s.slice(0, CAP_MAX_TEXT - 3)}...`;
}

function fmtF(v: number): string {
  return Number.isInteger(v) ? `${v}` : String(Math.round(v * 1e5) / 1e5);
}

// KismetPropertyPointer: ue4>=522/UE5 => FFieldPath (count + countxFName +
// owner), degilse i32 package index. state.form dinamik cevrilebilir (ilk
// okumada sahicilik kontrolu; anomalide legacy'e duser).
interface WalkState {
  useFieldPath: boolean;
  ue5: boolean;
  flipped: boolean;
  notes: string[];
}

function readKismetPropPtr(c: RC, ctx: KismetCtx, st: WalkState): string | null {
  if (st.useFieldPath) {
    const save = c.p;
    const cnt = rI32(c);
    if (cnt === null || cnt < 0 || cnt > 8 || c.p + cnt * 8 + 4 > c.end) {
      // sahicilik hatasi: legacy forma don (UE4.25- dosyalarinda count alanı
      // package index olarak okunur; kucuk negatif/pozitif degerler duzeltir)
      c.p = save;
      if (!st.flipped) {
        st.flipped = true;
        st.useFieldPath = false;
        st.notes.push("KismetPropertyPointer FFieldPath formu gecersiz - legacy i32 forma donuldu");
        return readKismetPropPtr(c, ctx, st);
      }
      return null;
    }
    const parts: string[] = [];
    for (let i = 0; i < cnt; i++) {
      const idx = rI32(c);
      const num = rU32(c);
      if (idx === null || num === null) return null;
      parts.push(ctx.fname(idx, num));
    }
    const owner = rI32(c);
    if (owner === null) return null;
    const ownerName = owner !== 0 ? ctx.pkgIndex(owner) : null;
    const path = parts.join(".");
    return ownerName ? `${ownerName}.${path}` : path || "(bos alan yolu)";
  }
  const idx = rI32(c);
  if (idx === null) return null;
  return ctx.pkgIndex(idx) ?? "(bos)";
}

// fonksiyon cagrisi parametre listesi: ifadeler EX_EndFunctionParms'e kadar
function readParams(c: RC, ctx: KismetCtx, st: WalkState, acc: Acc, depth: number, terminator: number): string[] | null {
  const out: string[] = [];
  let guard = CAP_MAX_PARAM;
  while (c.p < c.end && guard-- > 0) {
    const nxt = rU8(c);
    if (nxt === null) return null;
    if (nxt === terminator) return out;
    c.p--; // expr okuyucu opcode'u kendisi tuketir
    const e = readExpr(c, ctx, st, acc, depth + 1);
    if (e === null) return null;
    out.push(e);
    if (acc.ops > CAP_MAX_TOTAL_OPS) return null;
  }
  return null; // sonlandirici yok - desync
}

// tek ifade oku + metin uret; null = uyumsuzluk (yuruyus kesilir)
function readExpr(c: RC, ctx: KismetCtx, st: WalkState, acc: Acc, depth: number): string | null {
  acc.ops++;
  if (acc.ops > CAP_MAX_TOTAL_OPS) return null;
  if (depth > CAP_MAX_NEST) return null;
  const off = c.p;
  const op = rU8(c);
  if (op === null) return null;
  void off;

  switch (op) {
    // --- degisken referanslari (EX_VariableBase: KismetPropertyPointer) ---
    case 0x00: // LocalVariable
    case 0x01: // InstanceVariable
    case 0x02: // DefaultVariable
    case 0x48: // LocalOutVariable
    case 0x6c: {
      // ClassSparseDataVariable
      const v = readKismetPropPtr(c, ctx, st);
      if (v === null) return null;
      pushVar(acc, v, CAP_MAX_VARS);
      const tag = op === 0x00 ? "local" : op === 0x01 ? "member" : op === 0x02 ? "default" : op === 0x48 ? "out" : "sparse";
      return `${tag} ${v}`;
    }

    // --- akis ---
    case 0x04: {
      // Return: nested (shipped'de genelde EX_Nothing)
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `return ${e}`;
    }
    case 0x06: {
      const t = rU32(c);
      if (t === null) return null;
      return `jump 0x${t.toString(16)}`;
    }
    case 0x07: {
      const t = rU32(c);
      if (t === null) return null;
      const cond = readExpr(c, ctx, st, acc, depth + 1);
      if (cond === null) return null;
      return `jumpIfNot 0x${t.toString(16)} if (!(${cond}))`;
    }
    case 0x09: {
      const line = rU16(c);
      const dbg = rU8(c);
      if (line === null || dbg === null) return null;
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `assert line=${line}${dbg ? " debug" : ""} (${e})`;
    }
    case 0x0b:
      return "nop";
    case 0x0c: {
      const n = rI32(c);
      if (n === null) return null;
      return `nop ${n}`;
    }
    case 0x18: {
      // Skip: u32 (base Jump CodeOffset) + u32 (skip offset) + nested
      const t1 = rU32(c);
      const t2 = rU32(c);
      if (t1 === null || t2 === null) return null;
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `skip 0x${t2.toString(16)} { ${e} }`;
    }
    case 0x4c: {
      const t = rU32(c);
      if (t === null) return null;
      return `pushExec 0x${t.toString(16)}`;
    }
    case 0x4d:
      return "popExec";
    case 0x4f: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `popExecIfNot (${e})`;
    }
    case 0x4e: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `computedJump (${e})`;
    }
    case 0x50:
    case 0x5a:
    case 0x5e:
      return op === 0x50 ? "breakpoint" : "tracepoint";

    // --- atama ailesi (EX_LetBase: Variable + Assignment) ---
    case 0x0f: {
      // EX_Let: KismetPropertyPointer (UE4.9+; bizim ust esigimiz 522 zaten
      // 4.26 - UE4.9 kontrolu gereksiz) + Variable + Assignment
      const prop = readKismetPropPtr(c, ctx, st);
      if (prop === null) return null;
      const target = readExpr(c, ctx, st, acc, depth + 1);
      if (target === null) return null;
      const value = readExpr(c, ctx, st, acc, depth + 1);
      if (value === null) return null;
      void prop;
      return `let ${target} = ${value}`;
    }
    case 0x11: {
      const prop = readKismetPropPtr(c, ctx, st);
      const v = rU8(c);
      if (prop === null || v === null) return null;
      return `bitfield ${prop} = ${v}`;
    }
    case 0x14:
    case 0x43:
    case 0x44:
    case 0x5f:
    case 0x60: {
      // LetBool / LetMulticastDelegate / LetDelegate / LetObj / LetWeakObjPtr
      const target = readExpr(c, ctx, st, acc, depth + 1);
      if (target === null) return null;
      const value = readExpr(c, ctx, st, acc, depth + 1);
      if (value === null) return null;
      const nm = op === 0x14 ? "letBool" : op === 0x43 ? "letMcastDelegate" : op === 0x44 ? "letDelegate" : op === 0x5f ? "letObj" : "letWeakObj";
      return `${nm} ${target} = ${value}`;
    }
    case 0x64: {
      const prop = readKismetPropPtr(c, ctx, st);
      if (prop === null) return null;
      const value = readExpr(c, ctx, st, acc, depth + 1);
      if (value === null) return null;
      return `letPersistent ${prop} = ${value}`;
    }

    // --- cagri ailesi ---
    case 0x1b: // VirtualFunction: FName + params
    case 0x45: {
      const idx = rI32(c);
      const num = rU32(c);
      if (idx === null || num === null) return null;
      const fn = ctx.fname(idx, num);
      const params = readParams(c, ctx, st, acc, depth, 0x16);
      if (params === null) return null;
      pushCall(acc, fn, CAP_MAX_CALLS);
      return `${op === 0x1b ? "callvirt" : "callvirtlocal"} ${fn}(${params.join(", ")})`;
    }
    case 0x1c: // FinalFunction: FPackageIndex + params
    case 0x46: // LocalFinalFunction
    case 0x68: {
      // CallMath
      const fi = rI32(c);
      if (fi === null) return null;
      const fn = ctx.pkgIndex(fi) ?? `?func${fi}?`;
      const params = readParams(c, ctx, st, acc, depth, 0x16);
      if (params === null) return null;
      pushCall(acc, fn, CAP_MAX_CALLS);
      const tag = op === 0x1c ? "call" : op === 0x46 ? "calllocal" : "pure";
      return `${tag} ${fn}(${params.join(", ")})`;
    }
    case 0x63: {
      const fi = rI32(c);
      if (fi === null) return null;
      const fn = ctx.pkgIndex(fi) ?? `?func${fi}?`;
      const dlg = readExpr(c, ctx, st, acc, depth + 1);
      if (dlg === null) return null;
      const params = readParams(c, ctx, st, acc, depth, 0x16);
      if (params === null) return null;
      pushCall(acc, fn, CAP_MAX_CALLS);
      return `callmcast ${fn}(${params.join(", ")}) on ${dlg}`;
    }
    case 0x4b: {
      const idx = rI32(c);
      const num = rU32(c);
      if (idx === null || num === null) return null;
      const fn = ctx.fname(idx, num);
      pushCall(acc, fn, CAP_MAX_CALLS);
      return `instancedelegate ${fn}`;
    }
    case 0x61: {
      const idx = rI32(c);
      const num = rU32(c);
      if (idx === null || num === null) return null;
      const fn = ctx.fname(idx, num);
      const dlg = readExpr(c, ctx, st, acc, depth + 1);
      if (dlg === null) return null;
      const obj = readExpr(c, ctx, st, acc, depth + 1);
      if (obj === null) return null;
      pushCall(acc, fn, CAP_MAX_CALLS);
      return `bind ${dlg} to ${obj}.${fn}`;
    }

    // --- konteks / cast ailesi ---
    case 0x19:
    case 0x1a:
    case 0x12: {
      // Context / FailSilent / ClassContext: ObjectExpr + u32 Offset +
      // KismetPropertyPointer (+u8 UE4<4.9) + ContextExpr
      const obj = readExpr(c, ctx, st, acc, depth + 1);
      if (obj === null) return null;
      const offset = rU32(c);
      if (offset === null) return null;
      const prop = readKismetPropPtr(c, ctx, st);
      if (prop === null) return null;
      const body = readExpr(c, ctx, st, acc, depth + 1);
      if (body === null) return null;
      const tag = op === 0x19 ? "ctx" : op === 0x1a ? "ctxSilent" : "classCtx";
      return `${tag} ${obj} +0x${offset.toString(16)} ${body}`;
    }
    case 0x42: {
      const prop = readKismetPropPtr(c, ctx, st);
      if (prop === null) return null;
      const base = readExpr(c, ctx, st, acc, depth + 1);
      if (base === null) return null;
      return `structCtx ${base}.${prop}`;
    }
    case 0x13: // MetaCast
    case 0x2e: // DynamicCast
    case 0x52: // ObjToInterfaceCast
    case 0x54: // CrossInterfaceCast
    case 0x55: {
      // InterfaceToObjCast
      const ci = rI32(c);
      if (ci === null) return null;
      const cls = ctx.pkgIndex(ci) ?? `?class${ci}?`;
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      const nm =
        op === 0x13 ? "metaCast" : op === 0x2e ? "dynCast" : op === 0x52 ? "objToIface" : op === 0x54 ? "ifaceToIface" : "ifaceToObj";
      return `${nm}<${cls}> (${e})`;
    }
    case 0x38: {
      const castToken = rU8(c);
      if (castToken === null) return null;
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `primCast 0x${castToken.toString(16)} (${e})`;
    }

    // --- sabitler ---
    case 0x17:
      return "self";
    case 0x25:
      return "0i";
    case 0x26:
      return "1i";
    case 0x27:
      return "true";
    case 0x28:
      return "false";
    case 0x2a:
      return "noObject";
    case 0x2d:
      return "noInterface";
    case 0x1d: {
      const v = rI32(c);
      if (v === null) return null;
      return `${v}i`;
    }
    case 0x2c: {
      const v = rU8(c);
      if (v === null) return null;
      return `${v}b`;
    }
    case 0x24: {
      const v = rU8(c);
      if (v === null) return null;
      return `${v}b`;
    }
    case 0x1e: {
      const v = rF32(c);
      if (v === null) return null;
      return `${fmtF(v)}f`;
    }
    case 0x37: {
      const v = rF64(c);
      if (v === null) return null;
      return `${fmtF(v)}d`;
    }
    case 0x35: {
      const v = rI64(c);
      if (v === null) return null;
      return `${v}L`;
    }
    case 0x36: {
      const v = rU64(c);
      if (v === null) return null;
      return `${v}UL`;
    }
    case 0x21: {
      const idx = rI32(c);
      const num = rU32(c);
      if (idx === null || num === null) return null;
      return `name ${ctx.fname(idx, num)}`;
    }
    case 0x20: {
      const v = rI32(c);
      if (v === null) return null;
      return `object ${ctx.pkgIndex(v) ?? `(pak ${v})`}`;
    }
    case 0x1f: {
      const s = rStringConst(c);
      if (s === null) return null;
      return `"${s}"`;
    }
    case 0x34: {
      const s = rUnicodeStringConst(c);
      if (s === null) return null;
      return `u"${s}"`;
    }
    case 0x23: {
      const x = rReal(c, st.ue5);
      const y = rReal(c, st.ue5);
      const z = rReal(c, st.ue5);
      if (x === null || y === null || z === null) return null;
      return `vec(${fmtF(x)}, ${fmtF(y)}, ${fmtF(z)})`;
    }
    case 0x41: {
      const x = rF32(c);
      const y = rF32(c);
      const z = rF32(c);
      if (x === null || y === null || z === null) return null;
      return `vec3f(${fmtF(x)}, ${fmtF(y)}, ${fmtF(z)})`;
    }
    case 0x22: {
      const p = rReal(c, st.ue5);
      const y = rReal(c, st.ue5);
      const r = rReal(c, st.ue5);
      if (p === null || y === null || r === null) return null;
      return `rot(${fmtF(p)}, ${fmtF(y)}, ${fmtF(r)})`;
    }
    case 0x2b: {
      // TransformConst: FQuat(4) + Translation(3) + Scale3D(3)
      const q: (number | null)[] = [];
      for (let i = 0; i < 4; i++) q.push(rReal(c, st.ue5));
      const t: (number | null)[] = [];
      for (let i = 0; i < 3; i++) t.push(rReal(c, st.ue5));
      const s: (number | null)[] = [];
      for (let i = 0; i < 3; i++) s.push(rReal(c, st.ue5));
      if (q.some((v) => v === null) || t.some((v) => v === null) || s.some((v) => v === null)) return null;
      return `transform(q=[${q.map((v) => fmtF(v as number)).join(", ")}] t=[${t.map((v) => fmtF(v as number)).join(", ")}])`;
    }

    // --- kapsayici sabitleri ---
    case 0x2f: {
      const si = rI32(c);
      const size = rI32(c);
      if (si === null || size === null) return null;
      const members: string[] = [];
      let guard = 4096;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x30) break; // EndStructConst
        c.p--;
        const e = readExpr(c, ctx, st, acc, depth + 1);
        if (e === null) return null;
        members.push(e);
      }
      return `struct ${ctx.pkgIndex(si) ?? "?"}(${size} B) { ${members.join(", ")} }`;
    }
    case 0x65: {
      const innerProp = readKismetPropPtr(c, ctx, st);
      const cnt = rI32(c);
      if (innerProp === null || cnt === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x66) break; // EndArrayConst
        c.p--;
        const e = readExpr(c, ctx, st, acc, depth + 1);
        if (e === null) return null;
        elems.push(e);
      }
      return `arrayConst(${innerProp})[${cnt}] { ${elems.join(", ")} }`;
    }
    case 0x3d: {
      const innerProp = readKismetPropPtr(c, ctx, st);
      const cnt = rI32(c);
      if (innerProp === null || cnt === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x3e) break; // EndSetConst
        c.p--;
        const e = readExpr(c, ctx, st, acc, depth + 1);
        if (e === null) return null;
        elems.push(e);
      }
      return `setConst(${innerProp})[${cnt}] { ${elems.join(", ")} }`;
    }
    case 0x3f: {
      const kp = readKismetPropPtr(c, ctx, st);
      const vp = readKismetPropPtr(c, ctx, st);
      const cnt = rI32(c);
      if (kp === null || vp === null || cnt === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x40) break; // EndMapConst
        c.p--;
        const k = readExpr(c, ctx, st, acc, depth + 1);
        if (k === null) return null;
        const v = readExpr(c, ctx, st, acc, depth + 1);
        if (v === null) return null;
        elems.push(`${k} => ${v}`);
      }
      return `mapConst(${kp} => ${vp})[${cnt}] { ${elems.join(", ")} }`;
    }
    case 0x31: {
      // SetArray: UE4.26+/UE5 => nested AssigningProperty; oncesi FPackageIndex
      let target: string | null;
      if (st.useFieldPath) {
        target = readExpr(c, ctx, st, acc, depth + 1);
      } else {
        const fi = rI32(c);
        target = fi === null ? null : (ctx.pkgIndex(fi) ?? `(pak ${fi})`);
      }
      if (target === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x32) break; // EndArray
        c.p--;
        const e = readExpr(c, ctx, st, acc, depth + 1);
        if (e === null) return null;
        elems.push(e);
      }
      return `setArray ${target} [${elems.join(", ")}]`;
    }
    case 0x39: {
      const prop = readExpr(c, ctx, st, acc, depth + 1);
      const cnt = rI32(c);
      if (prop === null || cnt === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x3a) break; // EndSet
        c.p--;
        const e = readExpr(c, ctx, st, acc, depth + 1);
        if (e === null) return null;
        elems.push(e);
      }
      return `setSet ${prop} [${elems.join(", ")}]`;
    }
    case 0x3b: {
      const prop = readExpr(c, ctx, st, acc, depth + 1);
      const cnt = rI32(c);
      if (prop === null || cnt === null) return null;
      const elems: string[] = [];
      let guard = 1024;
      while (c.p < c.end && guard-- > 0) {
        const nxt = rU8(c);
        if (nxt === null) return null;
        if (nxt === 0x3c) break; // EndMap
        c.p--;
        const k = readExpr(c, ctx, st, acc, depth + 1);
        if (k === null) return null;
        const v = readExpr(c, ctx, st, acc, depth + 1);
        if (v === null) return null;
        elems.push(`${k} => ${v}`);
      }
      return `setMap ${prop} [${elems.join(", ")}]`;
    }
    case 0x69: {
      // SwitchValue: u16 numCases + u32 endGoto + IndexTerm + case'ler + Default
      const numCases = rU16(c);
      const endGoto = rU32(c);
      if (numCases === null || endGoto === null) return null;
      const idx = readExpr(c, ctx, st, acc, depth + 1);
      if (idx === null) return null;
      const cases: string[] = [];
      for (let i = 0; i < numCases; i++) {
        const cv = readExpr(c, ctx, st, acc, depth + 1);
        const next = rU32(c);
        if (cv === null || next === null) return null;
        const term = readExpr(c, ctx, st, acc, depth + 1);
        if (term === null) return null;
        cases.push(`${cv} -> 0x${next.toString(16)} { ${term} }`);
      }
      const def = readExpr(c, ctx, st, acc, depth + 1);
      if (def === null) return null;
      return `switch (${idx}) [${cases.join("; ")}] def 0x${endGoto.toString(16)} { ${def} }`;
    }
    case 0x6a: {
      const evType = rU8(c);
      if (evType === null) return null;
      if (evType === 4) {
        // InlineEvent: FName
        const idx = rI32(c);
        const num = rU32(c);
        if (idx === null || num === null) return null;
        return `event inline ${ctx.fname(idx, num)}`;
      }
      return `event ${evType}`;
    }
    case 0x6b: {
      const arr = readExpr(c, ctx, st, acc, depth + 1);
      if (arr === null) return null;
      const ix = readExpr(c, ctx, st, acc, depth + 1);
      if (ix === null) return null;
      return `arrayGetByRef ${arr}[${ix}]`;
    }

    // --- metin sabiti (FScriptText) ---
    case 0x29: {
      // UE4.12+: u8 tip (1 Localized, 2 Invariant, 3 Literal, 4 StringTable;
      // UE5.8+: 0 Empty, 5 LocalizedWithNotes)
      const litType = rU8(c);
      if (litType === null) return null;
      const parts: string[] = [];
      const rdStr = (): string | null => {
        const nxt = rU8(c);
        if (nxt === null) return null;
        c.p--;
        return readExpr(c, ctx, st, acc, depth + 1);
      };
      if (litType === 0) {
        return "text(empty)";
      } else if (litType === 1 || litType === 5) {
        const src = rdStr();
        const key = rdStr();
        const ns = rdStr();
        if (src === null || key === null || ns === null) return null;
        parts.push(src, key, ns);
        if (litType === 5) {
          const dev = rdStr();
          if (dev === null) return null;
          parts.push(dev);
        }
        return `text(loc ${parts.join(" | ")})`;
      } else if (litType === 2 || litType === 3) {
        const src = rdStr();
        if (src === null) return null;
        return `text(${litType === 2 ? "inv" : "lit"} ${src})`;
      } else if (litType === 4) {
        const tbl = rI32(c);
        if (tbl === null) return null;
        const tid = rdStr();
        const key = rdStr();
        if (tid === null || key === null) return null;
        return `text(strtable ${ctx.pkgIndex(tbl) ?? "?"} ${tid} | ${key})`;
      }
      return null; // bilinmeyen metin tipi - kes
    }

    // --- tekil basitler ---
    case 0x33: {
      const prop = readKismetPropPtr(c, ctx, st);
      if (prop === null) return null;
      return `prop ${prop}`;
    }
    case 0x67: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `soft (${e})`;
    }
    case 0x6d: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `fieldpath (${e})`;
    }
    case 0x5b: {
      const v = rU32(c);
      if (v === null) return null;
      return `skipOff 0x${v.toString(16)}`;
    }
    case 0x5c: {
      const dlg = readExpr(c, ctx, st, acc, depth + 1);
      if (dlg === null) return null;
      const add = readExpr(c, ctx, st, acc, depth + 1);
      if (add === null) return null;
      return `addMcastDelegate ${add} to ${dlg}`;
    }
    case 0x5d: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `clearMcastDelegate (${e})`;
    }
    case 0x62: {
      const dlg = readExpr(c, ctx, st, acc, depth + 1);
      if (dlg === null) return null;
      const rem = readExpr(c, ctx, st, acc, depth + 1);
      if (rem === null) return null;
      return `removeMcastDelegate ${rem} from ${dlg}`;
    }
    case 0x51: {
      const e = readExpr(c, ctx, st, acc, depth + 1);
      if (e === null) return null;
      return `ifaceCtx (${e})`;
    }
    case 0x4a:
      return "deprecated4A";

    // --- AutoRTFM (UE5.6+) ---
    case 0x70: {
      const id = rI32(c);
      const off = rU32(c);
      if (id === null || off === null) return null;
      const params = readParams(c, ctx, st, acc, depth, 0x71);
      if (params === null) return null;
      return `rtfmTransact id=${id} 0x${off.toString(16)} (${params.join(", ")})`;
    }
    case 0x71: {
      const id = rI32(c);
      const mode = rU8(c);
      if (id === null || mode === null) return null;
      return `rtfmStop id=${id} mode=${mode}`;
    }
    case 0x72:
      return "rtfmAbortIfNot";
    case 0x73:
      return "rtfmAbort";

    case 0x53: // EndOfScript
    case 0x16: // EndFunctionParms ust-seviyede desync
    case 0x15: // EndParmValue ust-seviyede desync
    case 0x30: // EndStructConst
    case 0x32: // EndArray
    case 0x3a:
    case 0x3c:
    case 0x3e:
    case 0x40:
    case 0x66:
      if (op === 0x53) {
        return "(endOfScript)";
      }
      return null; // sonlandirici ust-seviyede => desync

    default:
      return null; // bilinmeyen opcode - durust durus
  }
}

// --- ana giris ----------------------------------------------------------------

export function walkKismet(script: Buffer, ctx: KismetCtx): KismetWalk {
  const notes: string[] = [];
  const acc: Acc = { ops: 0, calls: [], vars: [] };
  const st: WalkState = {
    useFieldPath: ctx.ue5 !== undefined || ctx.ue4 >= 522,
    ue5: ctx.ue5 !== undefined,
    flipped: false,
    notes,
  };
  const c: RC = { buf: script, p: 0, end: script.length };
  const insns: KismetInsn[] = [];
  let complete = false;
  let stopReason: string | undefined;

  while (c.p < c.end && insns.length < CAP_MAX_STMT) {
    const off = c.p;
    const opByte = script[off];
    const text = readExpr(c, ctx, st, acc, 0);
    if (text === null) {
      stopReason =
        acc.ops > CAP_MAX_TOTAL_OPS
          ? `toplam opcode kepeni (${CAP_MAX_TOTAL_OPS})`
          : `0x${off.toString(16)} @ opcode 0x${opByte.toString(16)} (${EX_NAMES[opByte] ?? "bilinmeyen"}) cozulemedi`;
      break;
    }
    insns.push({
      offset: off,
      op: opByte,
      name: EX_NAMES[opByte] ?? `EX_0x${opByte.toString(16)}`,
      text: clip(text),
    });
    if (opByte === 0x53) {
      complete = true;
      break;
    }
  }
  if (insns.length >= CAP_MAX_STMT && c.p < c.end) {
    stopReason = `komut kepeni (${CAP_MAX_STMT})`;
  }
  if (!complete && c.p >= c.end && !stopReason) {
    // script baytlari tukendi ama EndOfScript gorulmedi - shipped'de bu normaldir
    complete = true;
  }
  if (st.flipped) notes.push("property pointer formu dinamik olarak legacy i32'ye cevrildi");
  return {
    insns,
    insnCount: insns.length,
    complete,
    stopReason,
    calls: acc.calls,
    vars: acc.vars,
    notes,
  };
}
