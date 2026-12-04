#!/usr/bin/env python3
# ============================================================================
# DumperPro - fn_fixture.py
#
# Kapali (sifreli) FName havuzu dogrulama fiksturu (roadmap 2.3 - RESEARCH.md
# bolum 3). Sentez PE uzerinden 3 havuz varyanti uretir ve layout dosyalari
# yazar; tests/fn_harness.cpp gercek NameArray hattini surer:
#
#   plain    : normal (sifresiz) FNamePool - regresyon (davranis degismedigi)
#   xor32    : veri baytlari dword-hizali 32-bit XOR'lu, HEADER'LAR KORUNUR
#              ("Len alani degil veri baytlari" modeli); harness bu havuzdan
#              "None" anchor + printable-oracle ile anahtari kurtarir
#   unknown  : header'lar makul ama veri rastgele (RSA/rolling-anahtar tarzi
#              kurtarilamaz sifreleme) - harness "SIFRELI HAVUZ" etiketi
#              uretir ve isim cikisi 0 kalir (sessiz bozuk isim YOK)
#
# XOR-32 kurtarma ilkesi (harness ile birebir): UE FName havuzunun ilk
# girdisi her zaman ANSI "None" (4 bayt) oldugundan, veri ofsetleri 2..5'te
# 4 bilinen bayt 4 anahtar bayt posuna (2,3,0,1) dagilir ve anahtar tam
# kurtarilir; printable-oran + giris yuruyusu dogrulamasi filtreler.
#
# Kullanim:
#   python3 tests/fn_fixture.py --out tests/
#   g++ ... tests/fn_harness.cpp src/ue/*.cpp src/core/FileReader.cpp
#           src/core/MemoryReader.cpp src/core/PEFile.cpp src/utils/*.cpp
#   ./build/fn_harness tests/ /tmp/fnharness
# ============================================================================

import argparse
import json
import os
import random
import struct

BASE = 0x140000000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
DATA_VS = 0x2000
SIZEOF_HEADERS = 0x400
SIZEOF_IMAGE = 0x4000

POOL_HDR = 0x000
BLOCK0 = 0x020
BLOCK0_CAP = 0x400            # NameArray probe penceresi

NAMES = [
    "None", "BoolProperty", "ByteProperty", "FloatProperty", "DoubleProperty",
    "ObjectProperty", "NameProperty", "StrProperty", "IntProperty", "Int64Property",
    "EnumProperty", "StructProperty", "ArrayProperty", "MapProperty", "SetProperty",
    "TestEngine", "GameFramework", "Pawn", "Controller", "WeaponBase",
]

# XOR-32 anahtari (fixture'a ozel; harness kurtarmasinin bunu bulmasi beklenir)
XOR_KEY = 0x1A2B3C4D


def va(off):
    return BASE + DATA_RVA + off


def build_pool_blob(names, key=0):
    """FNamePool blok0 girişleri. key != 0 ise HEADER HARIC tum blob baytlari
    (veri + align pad'leri) dword-hizali XOR'lu (anahtar bayt pos = blok-ici
    global ofset % 4) - gercek oyuncu sifrelemesi tüm blok verisine uygular.
    Donen: blob + plaintext isimler."""
    blob = bytearray()
    plain = []
    for n in names:
        raw = n.encode("ascii")
        entry_off = len(blob)
        blob += struct.pack("<H", len(raw) << 6)      # header korunur
        stride = (2 + len(raw) + 1) & ~1              # align 2
        tail = bytearray(raw) + bytearray(stride - 2 - len(raw))
        if key:
            for j in range(len(tail)):
                p = (entry_off + 2 + j) % 4
                tail[j] ^= (key >> (8 * p)) & 0xFF
        blob += tail
        plain.append(n)
    assert len(blob) < BLOCK0_CAP - 0x10, "havuz blok0 penceresini asiyor"
    return bytes(blob), plain


def build_pe(data_raw):
    """Minimal x64 PE32+ (DOS + NT + .text/.data). Dosya duzeninde doner
    (cdo_fixture.py build_pe ile ayni yerlesim)."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    nt = bytearray(0x18 + 0xF0)
    nt[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", nt, 4, 0x8664)     # machine AMD64
    struct.pack_into("<H", nt, 6, 2)          # numSections
    struct.pack_into("<H", nt, 20, 0xF0)      # sizeOfOptionalHeader
    struct.pack_into("<H", nt, 22, 0x2022)    # chars: DLL|EXEC_IMG|LARGE_ADR
    opt = 0x18
    struct.pack_into("<H", nt, opt + 0, 0x20B)        # PE32+
    nt[opt + 2] = 14                                   # linker major
    struct.pack_into("<I", nt, opt + 4, 0x200)        # SizeOfCode
    struct.pack_into("<I", nt, opt + 8, 0x2200)       # SizeOfInitializedData
    struct.pack_into("<I", nt, opt + 0x14, TEXT_RVA)  # BaseOfCode
    struct.pack_into("<Q", nt, opt + 0x18, BASE)      # ImageBase
    struct.pack_into("<I", nt, opt + 0x20, 0x1000)    # SectionAlignment
    struct.pack_into("<I", nt, opt + 0x24, 0x200)     # FileAlignment
    struct.pack_into("<H", nt, opt + 0x28, 6)         # OS major
    struct.pack_into("<H", nt, opt + 0x30, 6)         # Subsys major
    struct.pack_into("<I", nt, opt + 0x38, SIZEOF_IMAGE)
    struct.pack_into("<I", nt, opt + 0x3C, SIZEOF_HEADERS)
    struct.pack_into("<H", nt, opt + 0x44, 3)         # subsystem console
    struct.pack_into("<Q", nt, opt + 0x48, 0x100000)  # stack reserve
    struct.pack_into("<Q", nt, opt + 0x50, 0x1000)    # stack commit
    struct.pack_into("<Q", nt, opt + 0x58, 0x100000)  # heap reserve
    struct.pack_into("<Q", nt, opt + 0x60, 0x1000)    # heap commit
    struct.pack_into("<I", nt, opt + 0x6C, 16)        # NumberOfRvaAndSizes

    text = bytearray(0x200)                    # .text: kod yok, exec bayragi 1
    sec = bytearray(80)
    sec[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", sec, 8, 0x1000, TEXT_RVA, 0x200, 0x400)
    struct.pack_into("<I", sec, 36, 0x60000020)
    sec[40:48] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", sec, 48, DATA_VS, DATA_RVA, len(data_raw), 0x600)
    struct.pack_into("<I", sec, 76, 0xC0000040)

    hdr = bytearray(SIZEOF_HEADERS)
    hdr[0:0x80] = dos
    hdr[0x80:0x80 + len(nt)] = nt
    hdr[0x188:0x188 + 80] = sec

    text_pad = bytearray(0x200)
    out = bytearray()
    out += hdr                # 0x000..0x400
    out += text               # 0x400..0x600 (raw .text)
    out += data_raw           # 0x600..0x600+len (raw .data)
    assert len(out) == 0x600 + len(data_raw)
    return bytes(out)


def make_variant(kind):
    """Havuz verisini uretir. Donen: (data_raw, pe_bytes, layout satirlari)."""
    rng = random.Random(0xF10F10)  # deterministik

    if kind == "unknown":
        # header'lar makul (ilk giris len 4 ANSI), veri rastgele (kurtarilamaz)
        blob = bytearray()
        # ilk giris: header 4<<6, veri rastgele 4 bayt
        blob += struct.pack("<H", 4 << 6)
        blob += bytes(rng.randrange(1, 256) for _ in range(4))
        blob += b"\x00"  # align2 pad
        # ardindan makul-len'li girdiler (rastgele veri) - printable-oran dusuk
        for L in (6, 8, 5, 7, 6, 9, 8, 5, 7, 6, 8, 6, 5, 7, 8, 6, 7, 5, 6, 8):
            blob += struct.pack("<H", L << 6)
            blob += bytes(rng.randrange(0, 256) for _ in range(L))
            pad = ((2 + L + 1) & ~1) - (2 + L)
            blob += bytes(rng.randrange(0, 256) for _ in range(pad))
        # blob'u blok0 penceresine kadar rastgele veriyle doldur (0x00 dolgu:
        # printable-oran testini yuksek gostermesin - sinyal gereksinimi)
        filler_start = len(blob)
        filler = bytes(rng.randrange(0, 256) for _ in range(BLOCK0_CAP - filler_start))
        blob += filler
        data = bytearray(0x800)
        data[BLOCK0:BLOCK0 + len(blob)] = blob[:BLOCK0_CAP - BLOCK0]
        # POOL_HDR alanlari MAKUL olmali: sinyal tespiti blok0 pointer ister
        data[POOL_HDR + 0x00:POOL_HDR + 0x08] = struct.pack("<Q", 0)   # locks
        data[POOL_HDR + 0x08:POOL_HDR + 0x0C] = struct.pack("<I", 1)   # CurrentBlock
        data[POOL_HDR + 0x0C:POOL_HDR + 0x10] = struct.pack("<I", len(blob))
        data[POOL_HDR + 0x10:POOL_HDR + 0x18] = struct.pack("<Q", va(BLOCK0))
    else:
        key = XOR_KEY if kind == "xor32" else 0
        blob, plain = build_pool_blob(NAMES, key=key)
        data = bytearray(0x800)
        data[BLOCK0:BLOCK0 + len(blob)] = blob
        data[POOL_HDR + 0x00:POOL_HDR + 0x08] = struct.pack("<Q", 0)   # locks
        data[POOL_HDR + 0x08:POOL_HDR + 0x0C] = struct.pack("<I", 1)   # CurrentBlock
        data[POOL_HDR + 0x0C:POOL_HDR + 0x10] = struct.pack("<I", len(blob))  # cursor
        data[POOL_HDR + 0x10:POOL_HDR + 0x18] = struct.pack("<Q", va(BLOCK0))  # Blocks[0]

    pe = build_pe(bytes(data))
    gnames_va = va(POOL_HDR)
    lines = ["pe=%s" % ("fn_%s.dll" % kind),
             "gnames=0x%X" % gnames_va,
             "expect=%s" % kind]
    if kind != "unknown":
        lines.append("key=0x%X" % XOR_KEY)
        lines.append("count=%d" % len(NAMES))
        for n in NAMES:
            lines.append("name=%s" % n)
    else:
        lines.append("count=0")
    return pe, lines


def main():
    ap = argparse.ArgumentParser(description="Kapali FName havuzu sentez fixture")
    ap.add_argument("--out", default="tests", help="cikti klasoru (fixture dosyalari)")
    args = ap.parse_args()

    out = args.out
    os.makedirs(out, exist_ok=True)
    for kind in ("plain", "xor32", "unknown"):
        pe, lines = make_variant(kind)
        pe_name = "fn_%s.dll" % kind
        lay_name = "fn_%s.layout" % kind
        with open(os.path.join(out, pe_name), "wb") as f:
            f.write(pe)
        with open(os.path.join(out, lay_name), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print("yazildi: %s (%d bayt), %s" % (pe_name, len(pe), lay_name))

    meta = {"xorKey": "0x%X" % XOR_KEY, "variants": ["plain", "xor32", "unknown"],
            "names": len(NAMES)}
    with open(os.path.join(out, "fn_fixture_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print("ok: 3 havuz varyanti uretildi")


if __name__ == "__main__":
    main()
