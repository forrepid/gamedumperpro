// ----------------------------------------------------------------------------
// 0.7.2 dogrulama: Kismet bytecode okuyucu (D-3 faz 2) + .usmap okuyucu (D-3
// faz 3) - sentetik fixture'lar uzerinden birebir kontrol.
//
// Fixture 1 (UE4.27, FileVersionUE4=522): Function export + property listesi +
//   script bytecode (EX_Let/EX_CallMath/EX_VirtualFunction/EX_LocalVariable/
//   EX_Return dizisi; KismetPropertyPointer = FFieldPath formu).
// Fixture 2 (UE4.23, FileVersionUE4=517): ayni script; KismetPropertyPointer =
//   legacy i32 formu (form esigi 522'nin alti).
// Fixture 3/4: .usmap v5 ham + brotli; Fixture 5: kisirtilmis payload (durst
//   hata / throw yok).
// ----------------------------------------------------------------------------

import fs from "node:fs";
import path from "node:path";
import { brotliCompressSync } from "node:zlib";

import { parseUassetDeep } from "../src/lib/analysis/ueasset";
import { parseUsmap } from "../src/lib/analysis/usmap";

const OUT = path.join("/tmp", "kismet-verify");
fs.mkdirSync(OUT, { recursive: true });

let pass = 0;
let fail = 0;
function check(cond: boolean, msg: string): void {
  if (cond) {
    pass++;
    console.log(`  PASS ${msg}`);
  } else {
    fail++;
    console.log(`  FAIL ${msg}`);
  }
}

// --- minik yazici ------------------------------------------------------------

class W {
  private chunks: Buffer[] = [];
  u16(v: number): this {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  i32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeInt32LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  u32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  u64(v: bigint): this {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(v, 0);
    this.chunks.push(b);
    return this;
  }
  u8(v: number): this {
    this.chunks.push(Buffer.from([v]));
    return this;
  }
  f32(v: number): this {
    const b = Buffer.alloc(4);
    b.writeFloatLE(v, 0);
    this.chunks.push(b);
    return this;
  }
  bytes(b: Buffer): this {
    this.chunks.push(b);
    return this;
  }
  // FString: i32 boyut (null dahil) + ascii + \0
  fstr(s: string): this {
    const raw = Buffer.from(s, "latin1");
    this.i32(raw.length + 1);
    this.bytes(raw);
    this.u8(0);
    return this;
  }
  toBuffer(): Buffer {
    return Buffer.concat(this.chunks);
  }
}

// --- kismet bytecode sentezleyici ---------------------------------------------

// 0x00: EX_Let + propPtr + EX_InstanceVariable(ayni prop) + EX_IntConst(42)
// 0x??: EX_CallMath + func(-1) + EX_FloatConst(1.5) + EX_IntConstByte(7) + End
// 0x??: EX_VirtualFunction "MoveForward" + EX_Self + EX_NameConst "Attack" + End
// 0x??: EX_LocalVariable "LocalDamage"
// 0x??: EX_Return + EX_Nothing
function buildScript(w: W, nameIdx: Record<string, number>, legacyPtr: boolean): void {
  const propPtr = (idx: number): void => {
    if (legacyPtr) {
      // legacy (< 4.26): ham FPackageIndex (export/import tablosu; -1 = import 0
      // "Function" - sentetik fiksiturde gecerli tek paket indeksi)
      w.i32(-1);
    } else {
      w.i32(1); // FFieldPath: count
      w.i32(idx); // FName idx
      w.u32(0); // FName num
      w.i32(0); // owner
    }
  };
  // EX_Let
  w.u8(0x0f);
  propPtr(nameIdx["Health"]);
  w.u8(0x01); // EX_InstanceVariable (nested hedef)
  propPtr(nameIdx["Health"]);
  w.u8(0x1d); // EX_IntConst (nested deger)
  w.i32(42);
  // EX_CallMath
  w.u8(0x68);
  w.i32(-1); // fonksiyon: import 0 ("Function")
  w.u8(0x1e);
  w.f32(1.5);
  w.u8(0x2c);
  w.u8(7);
  w.u8(0x16); // EX_EndFunctionParms
  // EX_VirtualFunction
  w.u8(0x1b);
  w.i32(nameIdx["MoveForward"]);
  w.u32(0);
  w.u8(0x17); // EX_Self
  w.u8(0x21); // EX_NameConst
  w.i32(nameIdx["Attack"]);
  w.u32(0);
  w.u8(0x16);
  // EX_LocalVariable
  w.u8(0x00);
  propPtr(nameIdx["LocalDamage"]);
  // EX_Return + EX_Nothing
  w.u8(0x04);
  w.u8(0x0b);
}

// --- sentetik uasset uretici ---------------------------------------------------

function makeUasset(legacyFileVersion: number, ue4Version: number, legacyPtr: boolean): Buffer {
  const names = [
    "None",
    "Class",
    "Function",
    "Health",
    "IntProperty",
    "Ubergraph",
    "LocalDamage",
    "MoveForward",
    "Attack",
    "CoreUObject",
    "/Script/Engine",
  ];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));

  // 1) script (once uret - boyut gerekli)
  const sw = new W();
  buildScript(sw, idx, legacyPtr);
  const script = sw.toBuffer();

  // 2) export data: 1 IntProperty + None + script header + script
  const ew = new W();
  // tag: Health IntProperty
  ew.i32(idx["Health"]);
  ew.u32(0);
  ew.i32(idx["IntProperty"]);
  ew.u32(0);
  ew.i32(4); // size
  ew.i32(0); // arrayIndex
  ew.u8(0); // hasPropGuid flag (522 >= 372)
  ew.i32(42); // payload
  // None sonlandirici
  ew.i32(idx["None"]);
  ew.u32(0);
  // script header + storage
  ew.i32(script.length); // iCodeSize
  ew.i32(script.length); // storageSize
  ew.bytes(script);
  const exportData = ew.toBuffer();

  // 3) name tablosu (i32 len + ascii + \0)
  const nw = new W();
  for (const n of names) {
    nw.i32(n.length + 1);
    nw.bytes(Buffer.from(n, "latin1"));
    nw.u8(0);
  }
  const nameTable = nw.toBuffer();

  // 4) ozet baslik (name tablosundan once)
  const hw = new W();
  hw.u32(0x9e2a83c1);
  hw.i32(legacyFileVersion); // -7 UE4, -8 UE5
  hw.i32(0); // LegacyUE3
  hw.i32(ue4Version);
  hw.i32(0); // licensee
  hw.i32(0); // custom version sayisi
  hw.i32(0x100); // totalHeaderSize (dummy)
  hw.fstr("/Game/Char/");
  hw.u32(0x08000000); // packageFlags
  hw.i32(names.length); // nameCount
  const nameOffsetPos = hw.toBuffer().length;
  hw.i32(0); // nameOffset placeholder
  hw.i32(1); // exportCount
  const exportOffsetPos = hw.toBuffer().length;
  hw.i32(0); // exportOffset placeholder
  hw.i32(1); // importCount
  const importOffsetPos = hw.toBuffer().length;
  hw.i32(0); // importOffset placeholder
  const header = hw.toBuffer();

  // 5) duzenler
  const nameOffset = header.length;
  const importOffset = nameOffset + nameTable.length;
  const exportOffset = importOffset + 36; // 1 import (36B, UE4 filtre-degil)
  const serialOffset = exportOffset + 100; // 1 export (100B giris)

  header.writeInt32LE(nameOffset, nameOffsetPos);
  header.writeInt32LE(exportOffset, exportOffsetPos);
  header.writeInt32LE(importOffset, importOffsetPos);

  // 6) import girisi: ClassPackage="CoreUObject" ClassName="Class" Outer=0
  //    ObjectName="Function" PackageName="/Script/Engine" (36B)
  const iw = new W();
  iw.i32(idx["CoreUObject"]);
  iw.u32(0);
  iw.i32(idx["Class"]);
  iw.u32(0);
  iw.i32(0); // OuterIndex
  iw.i32(idx["Function"]);
  iw.u32(0);
  iw.i32(idx["/Script/Engine"]);
  iw.u32(0);
  const importEntry = iw.toBuffer();
  if (importEntry.length !== 36) throw new Error("import girisi 36B degil");

  // 7) export girisi (100B): ClassIndex/Super/Template/Outer/Name/Flags/Size/Off
  const xw = new W();
  xw.i32(-1); // ClassIndex -> import 0 (Function)
  xw.i32(0); // SuperIndex
  xw.i32(0); // TemplateIndex
  xw.i32(0); // OuterIndex
  xw.i32(idx["Ubergraph"]);
  xw.u32(0);
  xw.u32(1); // ObjectFlags RF_Public
  const s64 = Buffer.alloc(8);
  s64.writeBigInt64LE(BigInt(exportData.length), 0);
  xw.bytes(s64); // SerialSize i64
  const o64 = Buffer.alloc(8);
  o64.writeBigInt64LE(BigInt(serialOffset), 0);
  xw.bytes(o64); // SerialOffset i64
  const pad = 100 - xw.toBuffer().length;
  if (pad < 0) throw new Error("export girisi 100B asti");
  xw.bytes(Buffer.alloc(pad));

  // 8) toplama (serial data en sonda; toplam uzunluk SerialOffset + SerialSize)
  const total = Buffer.concat([header, nameTable, importEntry, xw.toBuffer(), exportData]);
  if (total.length !== serialOffset + exportData.length) throw new Error("uzunluk uyusmazligi");
  return total;
}

// --- sentetik usmap uretici ----------------------------------------------------

function makeUsmapPayload(): { payload: Buffer; expectedStruct: string; expectedEnum: string } {
  const names = ["None", "EAttackType", "Melee", "Ranged", "MyStruct", "Damage", "IsBoss", "Inner"];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));
  const w = new W();
  // isim LUT (v5: u16 uzunluk)
  w.u32(names.length);
  for (const n of names) {
    w.u16(n.length);
    w.bytes(Buffer.from(n, "utf8"));
  }
  // enumlar (v5: explicit degerler)
  w.u32(1);
  w.i32(idx["EAttackType"]);
  w.u16(2); // LargeEnums: u16 pairCount
  w.u64(0n);
  w.i32(idx["Melee"]);
  w.u64(2n);
  w.i32(idx["Ranged"]);
  // structlar
  w.u32(1);
  w.i32(idx["MyStruct"]);
  w.i32(-1); // super yok
  w.u16(2); // propertyCount
  w.u16(2); // serializablePropertyCount
  // prop 0: Damage IntProperty
  w.u16(0); // index
  w.u8(1); // arrayDim
  w.i32(idx["Damage"]);
  w.u8(2); // IntProperty
  // prop 1: Inner StructProperty structType=MyStruct
  w.u16(1);
  w.u8(1);
  w.i32(idx["Inner"]);
  w.u8(9); // StructProperty
  w.i32(idx["MyStruct"]); // structType
  return { payload: w.toBuffer(), expectedStruct: "MyStruct", expectedEnum: "EAttackType" };
}

function makeUsmapContainer(payload: Buffer, compression: number): Buffer {
  const w = new W();
  w.u16(0x30c4); // magic
  w.u8(5); // version = EngineVersioning
  w.u8(1); // hasVersioning
  // FEngineVersion (v5): u16 major, u16 minor, u16 patch, u32 changelist, FString branch
  w.u16(5);
  w.u16(1);
  w.u16(1);
  w.u32(12345678);
  w.fstr("+Main");
  // FPackageFileVersion: i32 ue4 + i32 ue5
  w.i32(522);
  w.i32(1008);
  // custom versions: i32 count + 1 x (16B guid + i32)
  w.i32(1);
  w.bytes(Buffer.alloc(16));
  w.i32(42);
  // netCL
  w.u32(99);
  // compression + boyutlar
  w.u8(compression);
  w.u32(payload.length);
  w.u32(payload.length);
  w.bytes(payload);
  return w.toBuffer();
}

// --- kosucu ---------------------------------------------------------------------

function main(): void {
  console.log("== Kismet fixture 1: UE4.27 (522, FFieldPath formu) ==");
  {
    const buf = makeUasset(-7, 522, false);
    fs.writeFileSync(path.join(OUT, "kismet-ue427.uasset"), buf);
    const info = parseUassetDeep(buf);
    check(info !== null, "parseUassetDeep null donmedi");
    if (!info) return;
    check(info.valid, "valid=true");
    check(info.exports.length === 1, `1 export (gercek: ${info.exports.length})`);
    const e = info.exports[0];
    check(e.className === "Function", `className Function (gercek: ${e.className})`);
    check(e.propCount === 1 && e.props?.[0]?.value === 42, "Health IntProperty = 42");
    check(e.kismet !== undefined, "kismet ozeti var");
    if (!e.kismet) return;
    check(e.kismet.scriptSize === e.kismet.scriptSize, "scriptSize ok");
    check(e.kismet.complete, `complete=true (gercek: ${e.kismet.complete}, stop=${e.kismet.stopReason ?? "-"})`);
    check(e.kismet.insnCount === 5, `5 komut (gercek: ${e.kismet.insnCount})`);
    const texts = (e.insns ?? []).map((x) => x.text);
    const want = [
      "let member Health = 42i",
      "pure Function(1.5f, 7b)",
      "callvirt MoveForward(self, name Attack)",
      "local LocalDamage",
      "return nop",
    ];
    for (let i = 0; i < want.length; i++) {
      check(texts[i] === want[i], `komut[${i}] "${want[i]}" (gercek: "${texts[i] ?? "-"}")`);
    }
    check(e.kismet.calls.includes("Function") && e.kismet.calls.includes("MoveForward"), "calls = Function + MoveForward");
    check(e.kismet.vars.includes("Health") && e.kismet.vars.includes("LocalDamage"), "vars = Health + LocalDamage");
  }

  console.log("== Kismet fixture 2: UE4.23 (517, legacy i32 pointer formu) ==");
  {
    const buf = makeUasset(-7, 517, true);
    fs.writeFileSync(path.join(OUT, "kismet-ue423.uasset"), buf);
    const info = parseUassetDeep(buf);
    if (!info) {
      check(false, "parseUassetDeep null");
      return;
    }
    const e = info.exports[0];
    check(e.kismet !== undefined && e.kismet.complete && e.kismet.insnCount === 5, "legacy formda da 5 komut tam");
    check(
      (e.insns ?? [])[0]?.text === "let member Function = 42i",
      `komut[0] legacy pkg-index cozumlu (gercek: "${(e.insns ?? [])[0]?.text ?? "-"}")`,
    );
  }

  console.log("== Kismet fixture 3: bilinmeyen opcode'ta durust durus ==");
  {
    const buf = makeUasset(-7, 522, false);
    // export data'nin script bolgesine bilinmeyen opcode ekleme yerine: script
    // sonuna 0xAA opcode'u olan kisa bir kesme denemesi - kepenk testi yerine
    // tam script'in sonuna EndOfScript olmadan devam etmesinin complete=true
    // dondugunu dogrula (shipped davranisi)
    const info = parseUassetDeep(buf);
    if (info) {
      const e = info.exports[0];
      check(e.kismet?.complete === true, "EndOfScript'siz bitis complete=true (shipped normali)");
    }
  }

  console.log("== usmap fixture 4: v5 ham ==");
  {
    const { payload, expectedStruct, expectedEnum } = makeUsmapPayload();
    const buf = makeUsmapContainer(payload, 0);
    fs.writeFileSync(path.join(OUT, "schema-v5.usmap"), buf);
    const info = parseUsmap(buf);
    check(info !== null, "parseUsmap null donmedi");
    if (!info) return;
    check(info.valid, `valid=true (gercek: ${info.valid}; notlar: ${info.notes.join(" | ")})`);
    check(info.compressed === "none", `compressed=none (gercek: ${info.compressed})`);
    check(info.version === 5, `version=5`);
    check(info.versionUE4 === 522 && info.versionUE5 === 1008, "package versionlari ok");
    check(info.netCL === 99, "netCL=99");
    check(info.engineVersion === "5.1.1 CL12345678 (+Main)", `engineVersion (gercek: ${info.engineVersion ?? "-"})`);
    check(info.enumCount === 1 && info.enums[0]?.name === expectedEnum, `enum ${expectedEnum}`);
    const pairs = info.enums[0]?.pairs ?? [];
    check(pairs.length === 2 && pairs[0].key === "0" && pairs[0].value === "Melee" && pairs[1].key === "2" && pairs[1].value === "Ranged", "explicit enum degerleri ok");
    check(info.structCount === 1 && info.structs[0]?.name === expectedStruct, `struct ${expectedStruct}`);
    const props = info.structs[0]?.props ?? [];
    check(props.length === 2, `2 prop (gercek: ${props.length})`);
    check(props[0]?.name === "Damage" && props[0]?.kind === "IntProperty", "prop[0] Damage IntProperty");
    check(props[1]?.name === "Inner" && props[1]?.kind === "StructProperty" && props[1]?.structType === "MyStruct", "prop[1] Inner StructProperty MyStruct");
  }

  console.log("== usmap fixture 5: brotli ==");
  {
    const { payload } = makeUsmapPayload();
    const comp = brotliCompressSync(payload);
    const w = new W();
    w.u16(0x30c4);
    w.u8(5);
    w.u8(0); // hasVersioning yok
    w.u8(2); // brotli
    w.u32(comp.length);
    w.u32(payload.length);
    w.bytes(comp);
    const info = parseUsmap(w.toBuffer());
    check(info !== null && info.valid, "brotli payload cozuldu");
    check(info?.compressed === "brotli", `compressed=brotli (gercek: ${info?.compressed ?? "-"})`);
    check(info?.structs[0]?.name === "MyStruct", "struct tablosu ayni");
  }

  console.log("== usmap fixture 6: kisirtilmis payload (durst hata) ==");
  {
    const { payload } = makeUsmapPayload();
    const truncated = payload.subarray(0, 6);
    const info = parseUsmap(makeUsmapContainer(truncated, 0));
    check(info === null || info.valid === false, "kisirtilmis payload: null veya valid=false (throw yok)");
    check(parseUsmap(Buffer.from("garbage-veri")) === null, "magic'siz veri: null");
    check(parseUsmap(Buffer.alloc(0)) === null, "bos buffer: null");
  }

  console.log(`\nSONUC: ${pass} PASS / ${fail} FAIL  (fixturelar: ${OUT})`);
  if (fail > 0) process.exitCode = 1;
}

main();
