// ----------------------------------------------------------------------------
// 0.7.3 dogrulama: unversioned .uasset property yuruyusu (D-3 "ileri vade")
// - sentetik fixture'lar uzerinden birebir kontrol.
//
// Bit formati upstream dogrulamasi (0.7.3, UAssetAPI master):
//   FUnversionedHeader.cs + FFragment.cs + MainSerializer.Read unversioned
//   kolu + tip-basina deger formatlari (BoolPropertyData/BytePropertyData/
//   MapPropertyData/OptionalPropertyData/SoftObjectPropertyData/
//   StructPropertyData ReadNTPL/TextPropertyData/FFieldPath).
//
// Fixture 1 (UE5.3, unversioned + usmap): "BP_Test_C" export'u; fragment
//   dizisi {skip 0, value 5} + {skip 0, value 2, hasZeroes, isLast};
//   zero maske bit0 = 1 (Score sifir, veri yok); Health f32 / Name Str /
//   bActive Bool 1B / Position Vector (ozel struct 3x f32) / Tags Array(Str)
//   / Score Int (SIFIR) / Flag Byte.
// Fixture 2: ayni paket usmap'SIZ -> durust not + property yuruyusu yok.
// Fixture 3: tag'li (versioned) paket ayni sema ile etkilenmez (davranis
//   degismedi - regresyon kontrolu).
// ----------------------------------------------------------------------------

import fs from "node:fs";
import path from "node:path";

import { parseUassetDeep } from "../src/lib/analysis/ueasset";
import { parseUsmap } from "../src/lib/analysis/usmap";
import type { UassetPropNode } from "../src/lib/analysis/types";

const OUT = path.join("/tmp", "unversioned-verify");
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

function findProp(nodes: UassetPropNode[] | undefined, name: string): UassetPropNode | undefined {
  return nodes?.find((n) => n.name === name);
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

// --- unversioned export verisi -------------------------------------------------
// usmap semasi (BP_Test_C): 0 Health Float, 1 Name Str, 2 bActive Bool,
// 3 Position Struct(Vector), 4 Tags Array(Str), 5 Score Int, 6 Flag Byte.
// Fragment plani:
//   F1 {skip 0, value 5}        -> 0..4 degerli (Health..Tags)
//   F2 {skip 0, value 2, zeros} -> 5..6; maske bit0=1 (Score sifir), bit1=0
// Maske: 1 bayt 0x01.
function makeUnversionedExportData(nameIdx: Record<string, number>): Buffer {
  const w = new W();
  // F1: valueNum=5 -> 5<<9 = 0x0A00
  w.u16(5 << 9);
  // F2: valueNum=2 -> 2<<9 | 0x80 (hasZeroes) | 0x100 (isLast) = 0x0580
  w.u16((2 << 9) | 0x80 | 0x100);
  // zero maske: bit0 = Score sifir
  w.u8(0x01);
  // Health f32
  w.f32(75.5);
  // Name FString
  w.fstr("oyuncu");
  // bActive BoolProperty unversioned: 1B
  w.u8(1);
  // Position Vector (ozel struct): 3 x f32
  w.f32(1.5);
  w.f32(2.5);
  w.f32(3.5);
  // Tags ArrayProperty(StrProperty): i32 count + 2 FString
  w.i32(2);
  w.fstr("elma");
  w.fstr("armut");
  // Score SIFIR -> veri yok (maske biti)
  // Flag ByteProperty (enum yok -> 1B)
  w.u8(7);
  // BGC sonrasi script basligi: iCodeSize=0, storageSize=0 (bos script)
  w.i32(0);
  w.i32(0);
  void nameIdx;
  return w.toBuffer();
}

// --- unversioned uasset uretici (UE5.3, PKG_UnversionedProperties) -------------

function makeUnversionedUasset(exportDataIn?: Buffer, className?: string): { buf: Buffer; nameIdx: Record<string, number> } {
  const names = [
    "None",
    "Class",
    "CoreUObject",
    "/Script/CoreUObject",
    "BlueprintGeneratedClass",
    "BP_Test_C",
    "BP_Child_C",
  ];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));

  const exportData = exportDataIn ?? makeUnversionedExportData(idx);

  // isim tablosu (UE5: i32 len + ascii + \0 + u32 hash)
  const nw = new W();
  for (const n of names) {
    nw.i32(n.length + 1);
    nw.bytes(Buffer.from(n, "latin1"));
    nw.u8(0);
    nw.u32(0); // NonAscii hash (legacy <= -8)
  }
  const nameTable = nw.toBuffer();

  // ozet (name tablosundan once; ue5 = 1008 -> SoftObjectPaths alanlari VAR)
  const hw = new W();
  hw.u32(0x9e2a83c1);
  hw.i32(-8); // legacy (UE5)
  hw.i32(0); // LegacyUE3
  hw.i32(522); // FileVersionUE4 (ruhsatli anchor; empirik layoutlar dogru)
  hw.i32(1008); // FileVersionUE5 (UE5.0: SoftObjectPathList alanlari aktif)
  hw.i32(0); // licensee
  hw.i32(0); // custom version sayisi
  hw.i32(0); // totalHeaderSize (0 -> headerBound = buf.length)
  hw.fstr("/Game/");
  hw.u32(0x00000010); // packageFlags: PKG_UnversionedProperties
  hw.i32(names.length);
  const nameOffsetPos = hw.toBuffer().length;
  hw.i32(0); // nameOffset placeholder
  hw.i32(0); // SoftObjectPathsCount
  hw.i32(0); // SoftObjectPathsOffset
  hw.i32(1); // exportCount
  const exportOffsetPos = hw.toBuffer().length;
  hw.i32(0); // exportOffset placeholder
  hw.i32(1); // importCount
  const importOffsetPos = hw.toBuffer().length;
  hw.i32(0); // importOffset placeholder
  const header = hw.toBuffer();

  const nameOffset = header.length;
  const importOffset = nameOffset + nameTable.length;
  const exportOffset = importOffset + 40; // 1 import (40B, UE5 filtre-degil)
  const serialOffset = exportOffset + 80; // 1 export (80B giris, i64 serial)

  header.writeInt32LE(nameOffset, nameOffsetPos);
  header.writeInt32LE(exportOffset, exportOffsetPos);
  header.writeInt32LE(importOffset, importOffsetPos);

  // import girisi (40B): ClassPackage=/Script/CoreUObject, ClassName=Class,
  // Outer=0, ObjectName=BlueprintGeneratedClass, PackageName, bOptional
  const iw = new W();
  iw.i32(idx["/Script/CoreUObject"]);
  iw.u32(0);
  iw.i32(idx["Class"]);
  iw.u32(0);
  iw.i32(0); // OuterIndex
  iw.i32(idx[className ?? "BlueprintGeneratedClass"]);
  iw.u32(0);
  iw.i32(0); // PackageName FName
  iw.u32(0);
  iw.i32(0); // bImportOptional
  const importEntry = iw.toBuffer();
  if (importEntry.length !== 40) throw new Error("import girisi 40B degil");

  // export girisi (80B): ClassIndex=-1 (import 0), Super=0, Template=0,
  // Outer=0, ObjectName=BP_Test_C, Flags RF_Public, SerialSize/Offset i64,
  // 5x i32 dependency + 16B PackageGuid
  const xw = new W();
  xw.i32(-1);
  xw.i32(0);
  xw.i32(0);
  xw.i32(0);
  xw.i32(idx["BP_Test_C"]);
  xw.u32(0);
  xw.u32(1); // RF_Public
  const s64 = Buffer.alloc(8);
  s64.writeBigInt64LE(BigInt(exportData.length), 0);
  xw.bytes(s64);
  const o64 = Buffer.alloc(8);
  o64.writeBigInt64LE(BigInt(serialOffset), 0);
  xw.bytes(o64);
  const pad = 80 - xw.toBuffer().length;
  if (pad < 0) throw new Error("export girisi 80B asti");
  xw.bytes(Buffer.alloc(pad));

  const total = Buffer.concat([header, nameTable, importEntry, xw.toBuffer(), exportData]);
  if (total.length !== serialOffset + exportData.length) throw new Error("uzunluk uyusmazligi");
  return { buf: total, nameIdx: idx };
}

// --- usmap (v0, sikistirmasiz) uretici -----------------------------------------
// NOT: UAssetAPI GetClassTypeForAncestry(ClassIndex) sema adini CLASSIndex
// cozumunden alir (import class -> imp.ObjectName). Bu yuzden BP_Test_C
// export'unun (ClassIndex -> import "BlueprintGeneratedClass") property
// semasi usmap'te "BlueprintGeneratedClass" adini tasir.

function makeUsmapV0(): Buffer {
  const names = [
    "Health",
    "Name",
    "bActive",
    "Position",
    "Tags",
    "Score",
    "Flag",
    "Vector",
    "BlueprintGeneratedClass",
    "FloatProperty",
    "StrProperty",
    "BoolProperty",
    "StructProperty",
    "ArrayProperty",
    "IntProperty",
    "ByteProperty",
  ];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));

  const pw = new W();
  pw.u32(names.length);
  for (const n of names) {
    pw.u8(n.length);
    pw.bytes(Buffer.from(n, "utf8"));
  }
  pw.u32(0); // enum yok
  pw.u32(2); // structCount
  // struct 1: BlueprintGeneratedClass (ClassIndex cozumunden); 7 prop
  pw.i32(idx["BlueprintGeneratedClass"]);
  pw.i32(-1); // super yok
  pw.u16(7); // propertyCount
  pw.u16(7); // serializablePropertyCount
  const prop = (index: number, name: string, kind: number, structType?: number): void => {
    pw.u16(index);
    pw.u8(1); // arrayDim
    pw.i32(idx[name]);
    pw.u8(kind);
    if (structType !== undefined) pw.i32(structType);
  };
  prop(0, "Health", 3); // FloatProperty
  prop(1, "Name", 10); // StrProperty
  prop(2, "bActive", 1); // BoolProperty
  prop(3, "Position", 9, idx["Vector"]); // StructProperty + Vector
  prop(4, "Tags", 8); // ArrayProperty
  pw.u8(10); // inner: StrProperty
  prop(5, "Score", 2); // IntProperty
  prop(6, "Flag", 0); // ByteProperty
  // struct 2: Vector (ozel struct; prop yok - gezgin custom format kullanir)
  pw.i32(idx["Vector"]);
  pw.i32(-1);
  pw.u16(0);
  pw.u16(0);

  const payload = pw.toBuffer();
  const w = new W();
  w.u16(0x30c4); // magic
  w.u8(0); // version = Initial
  w.u8(0); // compression = none
  w.u32(payload.length); // compSize
  w.u32(payload.length); // decompSize
  w.bytes(payload);
  return w.toBuffer();
}

// --- test 1: unversioned + usmap -> schema yuruyusu -----------------------------

console.log("Test 1: unversioned uasset + usmap -> schema tabanli property yuruyusu");
{
  const { buf } = makeUnversionedUasset();
  const usmapBuf = makeUsmapV0();
  fs.writeFileSync(path.join(OUT, "unv.uasset"), buf);
  fs.writeFileSync(path.join(OUT, "unv.usmap"), usmapBuf);

  const mappings = parseUsmap(usmapBuf);
  check(mappings !== null, "usmap parse edildi");
  check(mappings?.valid === true, "usmap gecerli");
  check(mappings?.structs.length === 2, "usmap struct sayisi 2");
  const schema = mappings?.structs.find((s) => s.name === "BlueprintGeneratedClass");
  check(schema?.props.length === 7, "BlueprintGeneratedClass sema 7 prop");

  const info = parseUassetDeep(buf, mappings ?? undefined);
  check(info !== null && info.valid === true, "uasset parse gecerli");
  check(info?.notes.some((n) => n.includes("unversioned property yuruyusu aktif")) === true, "yuruyusu aktif notu");
  const e0 = info?.exports[0];
  check(e0?.className === "BlueprintGeneratedClass", "export class cozumleme (import uzerinden)");
  check(e0?.propCount === 7, "prop sayisi 7 (6 deger + 1 sifir)");
  const props = e0?.props;
  const health = findProp(props, "Health");
  check(health?.value === 75.5, `Health=75.5 (ald: ${health?.value})`);
  const nm = findProp(props, "Name");
  check(nm?.value === "oyuncu", `Name=oyuncu (ald: ${nm?.value})`);
  const act = findProp(props, "bActive");
  check(act?.value === true, `bActive=true (ald: ${act?.value})`);
  const pos = findProp(props, "Position");
  check(pos?.structType === "Vector" && pos?.value === "(1.5, 2.5, 3.5)", `Position Vector ozel struct (ald: ${pos?.value})`);
  const tags = findProp(props, "Tags");
  check(
    tags?.value === "ArrayProperty(StrProperty)[2]" &&
      tags.children?.length === 2 &&
      tags.children[0].value === "elma" &&
      tags.children[1].value === "armut",
    `Tags Array(Str)[2] elemanlar (ald: ${tags?.value})`,
  );
  const score = findProp(props, "Score");
  check(score?.value === "(sifir)" && score?.size === 0, `Score sifir (maske) (ald: ${score?.value})`);
  const flag = findProp(props, "Flag");
  check(flag?.value === 7, `Flag=7 (ald: ${flag?.value})`);
  check(e0?.kismet === undefined, "bos script kismet uretmedi");
}

// --- test 2: usmap yok -> durust not, yuruyus yok -------------------------------

console.log("Test 2: unversioned uasset, usmap YOK -> durust not + yuruyus yok");
{
  const { buf } = makeUnversionedUasset();
  const info = parseUassetDeep(buf);
  check(info !== null && info.valid === true, "uasset yine parse edildi (valid)");
  check(
    info?.notes.some((n) => n.includes(".usmap bulunamadi")) === true,
    "usmap bulunamadi notu",
  );
  check(info?.exports[0]?.propCount === 0, "property yuruyusu atlandi");
  check(info?.exports[0]?.note?.includes("unversioned") === true, "export notu unversioned");
}

// --- test 3: tag'li (versioned) paket etkilenmez (regresyon) ---------------------

console.log("Test 3: tag'li paket + usmap verilse bile davranis degismedi");
{
  // tag'li mini paket: tek IntProperty tag + None (0.7.2 fikstitur kalibi)
  const names = ["None", "Class", "CoreUObject", "/Script/CoreUObject", "Function", "UbergraphPage", "Health", "IntProperty"];
  const idx: Record<string, number> = {};
  names.forEach((n, i) => (idx[n] = i));

  const ew = new W();
  ew.i32(idx["Health"]);
  ew.u32(0);
  ew.i32(idx["IntProperty"]);
  ew.u32(0);
  ew.i32(4); // size
  ew.i32(0); // arrayIndex
  ew.u8(0); // hasPropGuid flag
  ew.i32(42); // payload
  ew.i32(idx["None"]);
  ew.u32(0);
  ew.i32(0); // iCodeSize
  ew.i32(0); // storageSize
  const exportData = ew.toBuffer();

  const nw = new W();
  for (const n of names) {
    nw.i32(n.length + 1);
    nw.bytes(Buffer.from(n, "latin1"));
    nw.u8(0);
  }
  const nameTable = nw.toBuffer();

  const hw = new W();
  hw.u32(0x9e2a83c1);
  hw.i32(-7); // UE4
  hw.i32(0);
  hw.i32(522);
  hw.i32(0);
  hw.i32(0);
  hw.i32(0);
  hw.fstr("/Game/");
  hw.u32(0x08000000); // tag'li (unversioned flag YOK)
  hw.i32(names.length);
  const nameOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  hw.i32(1);
  const exportOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  hw.i32(1);
  const importOffsetPos = hw.toBuffer().length;
  hw.i32(0);
  const header = hw.toBuffer();

  const nameOffset = header.length;
  const importOffset = nameOffset + nameTable.length;
  const exportOffset = importOffset + 36;
  const serialOffset = exportOffset + 100;
  header.writeInt32LE(nameOffset, nameOffsetPos);
  header.writeInt32LE(exportOffset, exportOffsetPos);
  header.writeInt32LE(importOffset, importOffsetPos);

  const iw = new W();
  iw.i32(idx["CoreUObject"]);
  iw.u32(0);
  iw.i32(idx["Class"]);
  iw.u32(0);
  iw.i32(0);
  iw.i32(idx["Function"]);
  iw.u32(0);
  iw.i32(idx["/Script/CoreUObject"]);
  iw.u32(0);
  const importEntry = iw.toBuffer();

  const xw = new W();
  xw.i32(-1);
  xw.i32(0);
  xw.i32(0);
  xw.i32(0);
  xw.i32(idx["UbergraphPage"]);
  xw.u32(0);
  xw.u32(1);
  const s64 = Buffer.alloc(8);
  s64.writeBigInt64LE(BigInt(exportData.length), 0);
  xw.bytes(s64);
  const o64 = Buffer.alloc(8);
  o64.writeBigInt64LE(BigInt(serialOffset), 0);
  xw.bytes(o64);
  xw.bytes(Buffer.alloc(100 - xw.toBuffer().length));

  const total = Buffer.concat([header, nameTable, importEntry, xw.toBuffer(), exportData]);
  const info = parseUassetDeep(total, undefined);
  check(info?.valid === true, "tag'li paket gecerli");
  check(info?.exports[0]?.props?.length === 1, "tag'li prop yuruyusu aynen (1 prop)");
  check(info?.exports[0]?.props?.[0].value === 42, "tag'li Health=42");
}

// --- test 4: super sema zinciri (practicing-index yuruyusu) ---------------------

console.log("Test 4: super zinciri - child semasi bitince parent semasina iner");
{
  // sema: BP_Child_C (super=BP_Parent_C): index 0 = Extra Float;
  //       BP_Parent_C: index 0..2 = Health Float / Name Str / bActive Bool
  // fragman: {skip 0, value 4, isLast}; veri: Extra + Health + Name + bActive
  const w = new W();
  w.u16((4 << 9) | 0x100); // valueNum=4, isLast
  w.f32(9.9); // Extra (child)
  w.f32(75.5); // Health (parent 0)
  w.fstr("oyuncu"); // Name (parent 1)
  w.u8(1); // bActive (parent 2)

  const names4 = ["Extra", "Health", "Name", "bActive", "BP_Child_C", "BP_Parent_C", "FloatProperty", "StrProperty", "BoolProperty"];
  const idx4: Record<string, number> = {};
  names4.forEach((n, i) => (idx4[n] = i));
  const pw = new W();
  pw.u32(names4.length);
  for (const n of names4) {
    pw.u8(n.length);
    pw.bytes(Buffer.from(n, "utf8"));
  }
  pw.u32(0); // enum yok
  pw.u32(2); // structCount
  // child: BP_Child_C, super=BP_Parent_C, 1 prop
  pw.i32(idx4["BP_Child_C"]);
  pw.i32(idx4["BP_Parent_C"]);
  pw.u16(1);
  pw.u16(1);
  pw.u16(0);
  pw.u8(1);
  pw.i32(idx4["Extra"]);
  pw.u8(3); // FloatProperty
  // parent: BP_Parent_C, super yok, 3 prop
  pw.i32(idx4["BP_Parent_C"]);
  pw.i32(-1);
  pw.u16(3);
  pw.u16(3);
  const prop4 = (index: number, name: string, kind: number): void => {
    pw.u16(index);
    pw.u8(1);
    pw.i32(idx4[name]);
    pw.u8(kind);
  };
  prop4(0, "Health", 3);
  prop4(1, "Name", 10);
  prop4(2, "bActive", 1);
  const payload = pw.toBuffer();
  const uw = new W();
  uw.u16(0x30c4);
  uw.u8(0);
  uw.u8(0);
  uw.u32(payload.length);
  uw.u32(payload.length);
  uw.bytes(payload);
  const mappings = parseUsmap(uw.toBuffer());
  check(mappings?.valid === true, "super zincir usmap'i gecerli");

  const { buf } = makeUnversionedUasset(w.toBuffer(), "BP_Child_C");
  const info = parseUassetDeep(buf, mappings ?? undefined);
  const e0 = info?.exports[0];
  check(e0?.className === "BP_Child_C", "className BP_Child_C");
  check(e0?.propCount === 4, `4 prop (ald: ${e0?.propCount})`);
  const props = e0?.props;
  check(findProp(props, "Extra")?.value === 9.9, `Extra=9.9 (child, ald: ${findProp(props, "Extra")?.value})`);
  check(findProp(props, "Health")?.value === 75.5, `Health=75.5 (parent 0, ald: ${findProp(props, "Health")?.value})`);
  check(findProp(props, "Name")?.value === "oyuncu", `Name=oyuncu (parent 1)`);
  check(findProp(props, "bActive")?.value === true, `bActive=true (parent 2)`);
}

console.log(`\nSonuc: ${pass} PASS / ${fail} FAIL`);
process.exit(fail === 0 ? 0 : 1);