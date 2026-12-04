#!/usr/bin/env python3
# ============================================================================
# DumperPro - pak_fixture.py
#
# UE paket konteyneri listeleme (PakLister) dogrulama fiksturu (roadmap 2.3 -
# RESEARCH.md bolum 5, FModel hizasi: YALNIZCA icerik listesi).
#
# Uretici (sentez, pycryptodome sadece ECB sifreleme icin; gercek UnrealPak
# ayarina birebir):
#   pak-v11     : primary index (mount + PathHashSeed + hasPathHash + dirIndex
#                 referanslari + encodedPakEntries + 1 non-encoded tam FPakEntry)
#                 + ayrik directory index bolgesi + footer 221 bayt (v8a/v10/v11)
#   pak-v8      : klasik index (mount + path'ler + tam FPakEntry'ler) +
#                 footer 189 bayt (v8, 4 comp ad)
#   pak-v11-enc : pak-v11'in index + directory index bolgeleri AES-128-ECB
#                 sifreli (footer EncryptedIndex=1)
#   utoc        : IoStore Zen TOC (header 144 "-==--==--==--==-" + ChunkId 12B
#                 + OffsetAndLength 10B BE + comp adlari + directory index
#                 agaci; surum DirectoryIndex=2, Indexed bayragi)
#   utoc-enc    : utoc'un directory index bolgesi AES-128-ECB sifreli
#                 (surum ContainerEncryptionMethod=10, Encrypted+Indexed,
#                  method=1 AES/ECB)
#   bozuk       : footer magic'i bozuk pak (bilinmeyen tur -> zarif hata)
#
# Dogrulama (--verify):
#   DumperPro --file X --json --out DIR ciktilari parse edilir:
#   - analysis_report.txt  : beklenen yollar + ozet satirlari
#   - analysis_report.json : "packages" blok alanlari
#   - <stem>_packages.txt  : kayit sayisi + ilk yollar
#   - <stem>_packages.json : tam kayitlar (path/offset/size/chunkType)
#   - sifreli varyantlar : anahtarsiz -> listedOk=false + packages.txt YAZILMAZ;
#                          --pakey ile -> tam liste (AES-ECB cozum kanitlanir)
#   - negatif: bozuk dosyada "cozumlenemedi" + exit 0
#
# Format referanslari: CUE4Parse (FPakInfo.cs / FPakEntry.cs / PakFileReader.cs /
# FIoStoreTocHeader.cs / FIoStoreTocResource.cs / IoStoreReader.cs) - alan
# siralari ve bayt boylari kaynaktan birebir alindi.
# ============================================================================

import argparse
import json
import os
import struct
import subprocess
import sys

PAK_MAGIC = 0x5A6F12E1
TOC_MAGIC = bytes([0x2D, 0x3D, 0x3D, 0x2D, 0x2D, 0x3D, 0x3D, 0x2D,
                   0x2D, 0x3D, 0x3D, 0x2D, 0x2D, 0x3D, 0x3D, 0x2D])  # "-==--==--==--==-"

# pak-v11-enc ve utoc-enc icin sabit AES-128 anahtari (fixture'a ozel)
FIX_KEY_HEX = "00112233445566778899aabbccddeeff"
FIX_KEY = bytes.fromhex(FIX_KEY_HEX)

try:
    from Crypto.Cipher import AES
except ImportError:
    AES = None


# ---------------------------------------------------------------------------
# yardimcilar
# ---------------------------------------------------------------------------
def fstring(s: bytes) -> bytes:
    """UE FString: i32 len (null dahil) + baytlar (null dahil)."""
    return struct.pack("<i", len(s)) + s


def sha_pad20(b: bytes) -> bytes:
    return (b + bytes(20))[:20]


def footer(version: int, index_offset: int, index_size: int,
           comp_names, encrypted: bool, guid=b"\x11" * 16) -> bytes:
    """FPakInfo footer (CUE4Parse ReadFPakInfo sirasi; v8+ ad boyutlari 32)."""
    out = bytearray()
    out += guid                                   # v7+: EncryptionKeyGuid (16)
    out += b"\x01" if encrypted else b"\x00"      # EncryptedIndex (1)
    out += struct.pack("<I", PAK_MAGIC)           # Magic
    out += struct.pack("<i", version)             # Version
    out += struct.pack("<q", index_offset)        # IndexOffset
    out += struct.pack("<q", index_size)          # IndexSize
    out += sha_pad20(b"pak-index-hash")           # IndexHash (20)
    for n in comp_names:                          # v8+: 32 bayt/ad
        out += n.encode()[:32].ljust(32, b"\x00")
    return bytes(out)


def full_pak_entry(offset: int, size: int, uncomp: int, comp_idx: int,
                   blocks, flags: int, comp_idx_bytes: int = 4) -> bytes:
    """FPakEntry tam serilestirme (v3+; v8 standartta compIdx u8)."""
    out = bytearray()
    out += struct.pack("<q", offset)              # Offset
    out += struct.pack("<q", size)                # Size (compressed)
    out += struct.pack("<q", uncomp)              # UncompressedSize
    if comp_idx_bytes == 1:
        out += struct.pack("<B", comp_idx)        # v8 standart: u8
    else:
        out += struct.pack("<I", comp_idx)        # v9+/v8a/v7-: i32
    out += sha_pad20(b"entry-hash")               # Hash (20)
    if comp_idx != 0:
        out += struct.pack("<i", len(blocks))
        for (s, e) in blocks:
            out += struct.pack("<q", s) + struct.pack("<q", e)
    out += struct.pack("<B", flags)               # Flags (0x01 enc, 0x02 del)
    out += struct.pack("<I", 0x2000)              # CompressionBlockSize
    return bytes(out)


def encoded_pak_entry(comp_idx: int, offset: int, uncomp: int, comp_size=None,
                      enc: bool = False, block_size_kb: int = 0) -> bytes:
    """Encoded FPakEntry (UE FPakFile::DecodePakEntry bitfield'i, tersine uretim).
    bitfield: [0-5] blockSize>>11 (0x3f -> ayri u32), [22] encrypted,
    [23-28] compIdx, [29] size32, [30] uncompSize32, [31] offset32.
    Alan sirasi: [blockSize u32] -> Offset -> UncompSize -> CompSize."""
    bf = (comp_idx & 0x3F) << 23
    if enc:
        bf |= 1 << 22
    bf |= (block_size_kb & 0x3F)
    off32 = 0 <= offset < (1 << 31)
    unc32 = 0 <= uncomp < (1 << 31)
    out = bytearray()
    off_field_done = False
    unc_field_done = False
    size_field_written = False
    if comp_idx != 0:
        if comp_size is None:
            comp_size = uncomp
        siz32 = 0 <= comp_size < (1 << 31)
        if siz32:
            bf |= 1 << 29
    if off32:
        bf |= 1 << 31
    if unc32:
        bf |= 1 << 30
    out += struct.pack("<I", bf)
    # alan sirasi CUE4Parse: Offset -> UncompSize -> (CompSize if compressed)
    out += (struct.pack("<I", offset) if off32 else struct.pack("<q", offset))
    out += (struct.pack("<I", uncomp) if unc32 else struct.pack("<q", uncomp))
    if comp_idx != 0:
        out += (struct.pack("<I", comp_size) if (bf & (1 << 29)) else struct.pack("<q", comp_size))
    size_field_written = True
    assert off_field_done is False and unc_field_done is False  # (flag akisi amacli bos)
    return bytes(out)


def primary_index_v11(mount: bytes, entries_encoded: bytes, non_encoded: bytes,
                      dir_offset: int, dir_size: int) -> bytes:
    """v10/v11 primary index (CUE4Parse ReadIndexUpdated sirasi)."""
    out = bytearray()
    out += fstring(mount)                                   # MountPoint
    out += struct.pack("<i", 3)                             # fileCount
    out += bytes(8)                                         # PathHashSeed
    out += b"\x01"                                          # HasPathHashIndex
    out += struct.pack("<q", dir_offset) + struct.pack("<q", 0)  # PH offset/size
    out += sha_pad20(b"ph-hash")                            # (36 skip bolge)
    out += b"\x01"                                          # HasDirectoryIndex
    out += struct.pack("<q", dir_offset) + struct.pack("<q", dir_size)
    out += sha_pad20(b"dir-hash")                           # (20 skip)
    out += struct.pack("<i", len(entries_encoded))          # EncodedPakEntriesSize
    out += entries_encoded
    out += struct.pack("<i", 1)                             # FilesNum (NonEncoded)
    out += non_encoded
    return bytes(out)


def directory_index(dirs):
    """v10+ directory index: [(dirName, [(fileName, relInt)]), ...]"""
    out = bytearray()
    out += struct.pack("<i", len(dirs))
    for (dname, files) in dirs:
        out += fstring(dname.encode() + b"\x00")
        out += struct.pack("<i", len(files))
        for (fname, rel) in files:
            out += fstring(fname.encode() + b"\x00")
            out += struct.pack("<i", rel)
    return bytes(out)


def aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    if AES is None:
        raise SystemExit("pycryptodome gerekli (sifreli varyantlar icin)")
    pad = (-len(data)) % 16
    data = data + bytes(pad)
    return AES.new(key, AES.MODE_ECB).encrypt(data)


# ---------------------------------------------------------------------------
# uretici
# ---------------------------------------------------------------------------
def make_pak_v11(out_dir):
    mount = b"/Game/"
    encA = encoded_pak_entry(0, 0x1000, 0x2A)                       # Main.uasset (None)
    encB = encoded_pak_entry(1, 0x120000000, 0x100000000, 0x40000000)  # Loader.uexp (Zlib, 64-bit alanlar)
    nonC = full_pak_entry(0x2000, 0x4000, 0x4000, 0, [], 0x00)      # Big.uasset (non-encoded)
    primary = primary_index_v11(mount, encA + encB, nonC, 0, 0)     # dir_offset gecici
    dindex = directory_index([
        ("UI/", [("Main.uasset", 0), ("Loader.uexp", len(encA))]),
        ("Data/", [("Big.uasset", -1)]),                            # NonEncoded[0]
    ])
    index_size = len(primary)
    dir_offset = index_size
    # dirOffset'i primary'ye geri yaz (sabit konum: 2. q = PathHashIndexSize
    # degil DirectoryIndexOffset; primary icinde iki q cifti var -> basitlik
    # icin primary'yi dogru ofsetle yeniden kur)
    primary = primary_index_v11(mount, encA + encB, nonC, dir_offset, len(dindex))
    index_size = len(primary)
    body = primary + dindex
    f = footer(11, 0, index_size, ["None", "Zlib", "Gzip", "Oodle", "LZ4"], False)
    path = os.path.join(out_dir, "test_v11.pak")
    with open(path, "wb") as fh:
        fh.write(body + f)
    return {
        "kind": "pak",
        "file": "test_v11.pak",
        "paths": ["/Game/UI/Main.uasset", "/Game/UI/Loader.uexp", "/Game/Data/Big.uasset"],
        "entryCount": 3, "fileCount": 3, "entriesTotal": 3, "encryptedFileCount": 0,
        "version": 11, "mount": "/Game/", "listedOk": True,
        "lines": ["  /Game/UI/Main.uasset  [None 42 B]",
                  "  /Game/UI/Loader.uexp  [Zlib 4.00 GB]",
                  "  /Game/Data/Big.uasset  [None 16.00 KB]"],
    }


def make_pak_v8(out_dir):
    mount = b"/Game/"
    e1 = full_pak_entry(0x100, 0x300, 0x300, 0, [], 0x00, comp_idx_bytes=1)
    e2 = full_pak_entry(0x500, 0x800, 0x1000, 1, [(0, 0x800)], 0x00, comp_idx_bytes=1)
    idx = fstring(mount) + struct.pack("<i", 2)
    idx += fstring(b"Legacy.uasset\x00") + e1
    idx += fstring(b"Comp.uexp\x00") + e2
    f = footer(8, 0, len(idx), ["None", "Zlib", "Gzip", "Oodle"], False)
    path = os.path.join(out_dir, "test_v8.pak")
    with open(path, "wb") as fh:
        fh.write(idx + f)
    return {
        "kind": "pak",
        "file": "test_v8.pak",
        "paths": ["/Game/Legacy.uasset", "/Game/Comp.uexp"],
        "entryCount": 2, "fileCount": 2, "entriesTotal": 2, "encryptedFileCount": 0,
        "version": 8, "mount": "/Game/", "listedOk": True,
        "lines": ["  /Game/Legacy.uasset  [None 768 B]",
                  "  /Game/Comp.uexp  [Zlib 4.00 KB]"],
    }


def make_pak_v11_enc(out_dir):
    mount = b"/Game/"
    encA = encoded_pak_entry(0, 0x1000, 0x2A)
    encB = encoded_pak_entry(1, 0x120000000, 0x100000000, 0x40000000)
    nonC = full_pak_entry(0x2000, 0x4000, 0x4000, 0, [], 0x00)
    dindex = directory_index([
        ("UI/", [("Main.uasset", 0), ("Loader.uexp", len(encA))]),
        ("Data/", [("Big.uasset", -1)]),
    ])
    # UE FAES::EncryptData sifreli index'i 16 bayt blok-hizali yazar (0-pad)
    def pad16(b):
        return b + bytes((-len(b)) % 16)
    primary = primary_index_v11(mount, encA + encB, nonC, 0, len(dindex))
    primary = pad16(primary)
    dir_offset = len(primary)
    # sifreli bolge boyutlari UE'de PAD'LI yazilir (dirSize = hizali boyut)
    dir_size_padded = len(dindex) + (-len(dindex)) % 16
    primary = primary_index_v11(mount, encA + encB, nonC, dir_offset, dir_size_padded)
    primary = pad16(primary)
    # UE'de sifreli index'te primary'nin TAMAMI AES-ECB sifrelidir
    primary_enc = aes_ecb_encrypt(primary, FIX_KEY)
    dindex_enc = aes_ecb_encrypt(dindex, FIX_KEY)   # pad icinde
    body = primary_enc + dindex_enc
    f = footer(11, 0, len(primary), ["None", "Zlib", "Gzip", "Oodle", "LZ4"], True)
    path = os.path.join(out_dir, "test_v11_enc.pak")
    with open(path, "wb") as fh:
        fh.write(body + f)
    return {
        "kind": "pak",
        "file": "test_v11_enc.pak",
        "paths": ["/Game/UI/Main.uasset", "/Game/UI/Loader.uexp", "/Game/Data/Big.uasset"],
        "entryCount": 3, "fileCount": 3, "entriesTotal": 3, "encryptedFileCount": 0,
        "version": 11, "mount": "/Game/", "listedOk": True, "encrypted": True,
        "lines": ["  /Game/UI/Main.uasset  [None 42 B]",
                  "  /Game/UI/Loader.uexp  [Zlib 4.00 GB]",
                  "  /Game/Data/Big.uasset  [None 16.00 KB]"],
    }


def make_utoc(out_dir, encrypted: bool, name: str):
    # --- ChunkIds (12 bayt) + OffsetAndLength (10 bayt BE) ---
    chunks = [(0xABC001, 1), (0xABC002, 2), (0xABC003, 9)]  # (id, EIoChunkType5)
    offlens = [(0x1000, 0x8000), (0x9000, 0x10000), (0x19000, 0x400)]
    ids = bytearray()
    for (cid, ctype) in chunks:
        ids += struct.pack("<QHBB", cid, 0, 0, ctype)       # id(8) + idx(2) + pad(1) + type(1) = 12
    ols = bytearray()
    for (off, ln) in offlens:
        ols += off.to_bytes(5, "big") + ln.to_bytes(5, "big")

    # --- compression adlari ---
    names = "Oodle".encode()[:32].ljust(32, b"\x00")

    # --- directory index (montaj: mount + dirs + files + strings) ---
    strings = ["../../../Game/", "Maps/", "Shaders/", "TestMap.uasset",
               "TestMap.uexp", "Shader.bin"]
    dirs = [
        [0xFFFFFFFF, 1, 0xFFFFFFFF, 0xFFFFFFFF],   # root (mount)
        [1, 0xFFFFFFFF, 2, 0],                     # Maps/ -> files 0(+1); kardes: Shaders
        [2, 0xFFFFFFFF, 0xFFFFFFFF, 2],            # Shaders/ -> file 2
    ]
    files = [
        [3, 1, 0],                                 # TestMap.uasset -> chunk 0
        [4, 0xFFFFFFFF, 1],                        # TestMap.uexp -> chunk 1
        [5, 0xFFFFFFFF, 2],                        # Shader.bin -> chunk 2
    ]
    di = bytearray()
    di += fstring(strings[0].encode() + b"\x00")            # MountPoint
    di += struct.pack("<i", len(dirs))
    for d in dirs:
        di += struct.pack("<IIII", *d)
    di += struct.pack("<i", len(files))
    for fent in files:
        di += struct.pack("<III", *fent)
    di += struct.pack("<i", len(strings))
    for s in strings:
        di += fstring(s.encode() + b"\x00")

    # sifreli varyant: directory index bolgesi ECB (C++ ayri decrypt eder)
    if encrypted:
        di_bytes = aes_ecb_encrypt(bytes(di), FIX_KEY)
    else:
        di_bytes = bytes(di)

    # --- header (144 bayt; CUE4Parse FIoStoreTocHeader duzeni; DirectoryIndexSize
    #     gercek boyutla yazilir) ---
    h = bytearray()
    h += TOC_MAGIC                                          # TocMagic (16)
    h += struct.pack("<B", 2 if not encrypted else 10)      # Version
    h += bytes(3)                                           # reserved
    h += struct.pack("<I", 144)                             # TocHeaderSize
    h += struct.pack("<I", 3)                               # TocEntryCount
    h += struct.pack("<I", 0)                               # TocCompressedBlockEntryCount
    h += struct.pack("<I", 12)                              # TocCompressedBlockEntrySize
    h += struct.pack("<I", 1)                               # CompressionMethodNameCount
    h += struct.pack("<I", 32)                              # CompressionMethodNameLength
    h += struct.pack("<I", 0x10000)                         # CompressionBlockSize
    h += struct.pack("<I", len(di_bytes))                   # DirectoryIndexSize
    h += struct.pack("<I", 1)                               # PartitionCount
    h += struct.pack("<Q", 0x1122334455667788)              # ContainerId
    h += b"\x22" * 16                                       # EncryptionKeyGuid
    flags = 0x08 | (0x02 if encrypted else 0)               # Indexed | Encrypted
    h += struct.pack("<B", flags)                           # ContainerFlags
    h += struct.pack("<B", 1 if encrypted else 0)           # EncryptionMethod (1=ECB)
    h += struct.pack("<H", 0)                               # reserved
    h += struct.pack("<I", 0)                               # TocChunkPerfectHashSeedsCount
    h += struct.pack("<Q", 0xFFFFFFFFFFFFFFFF)              # PartitionSize
    h += struct.pack("<I", 0)                               # TocChunksWithoutPerfectHashCount
    h += struct.pack("<I", 0)                               # reserved
    h += bytes(40)                                          # CustomGameData (5 x u64)
    assert len(h) == 144, "TOC header 144 bayt olmali"

    toc = bytes(h) + bytes(ids) + bytes(ols) + names + di_bytes
    path = os.path.join(out_dir, name)
    with open(path, "wb") as fh:
        fh.write(toc)
    return {
        "kind": "utoc",
        "file": name,
        "paths": ["../../../Game/Maps/TestMap.uasset",
                  "../../../Game/Maps/TestMap.uexp",
                  "../../../Game/Shaders/Shader.bin"],
        "chunkTypes": ["ExportBundleData", "BulkData", "ShaderCode"],
        "lens": [0x8000, 0x10000, 0x400],
        "offsets": [0x1000, 0x9000, 0x19000],
        "fileCount": 3, "chunkCount": 3, "containerId": "0x1122334455667788",
        "version": 10 if encrypted else 2,
        "versionName": "ContainerEncryptionMethod" if encrypted else "DirectoryIndex",
        "encryptionMethod": "AES (ECB)" if encrypted else "None",
        "listedOk": True, "encrypted": encrypted,
    }


def make_broken_pak(out_dir):
    # footer magici bozuk: sniff + parse zarif hata vermeli (kind=unknown)
    path = os.path.join(out_dir, "broken.bin")
    with open(path, "wb") as fh:
        fh.write(bytes(512))
    return {"kind": "unknown", "file": "broken.bin"}


# ---------------------------------------------------------------------------
# dogrulama
# ---------------------------------------------------------------------------
def run_dumper(exe, pak_path, out_dir, key=None, json_flag=True):
    cmd = [exe, "--file", pak_path, "--out", out_dir]
    if json_flag:
        cmd.append("--json")
    if key:
        cmd += ["--pakey", key]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return r


def check(name, cond, detail=""):
    print("  %-46s : %s%s" % (name, "PASS" if cond else "FAIL", "" if cond else "  " + detail))
    return cond


def verify(exe, fixtures, tmp):
    ok = True
    for fx in fixtures:
        if fx["kind"] == "unknown":
            outdir = os.path.join(tmp, "out_" + fx["file"])
            r = run_dumper(exe, os.path.join(tmp, fx["file"]), outdir, json_flag=False)
            txt = open(os.path.join(outdir, "analysis_report.txt"), encoding="utf-8", errors="replace").read()
            ok &= check("bozuk/%s: zarif hata + exit 0" % fx["file"],
                        r.returncode == 0 and ("bilinmeyen" in txt or "eslesmedi" in txt),
                        "rc=%d" % r.returncode)
            continue

        encrypted = fx.get("encrypted", False)
        if encrypted:
            # 1) anahtarsiz: footer metasi OK, liste YOK, packages.txt YAZILMAZ
            outdir = os.path.join(tmp, "out_" + fx["file"] + "_nokey")
            r = run_dumper(exe, os.path.join(tmp, fx["file"]), outdir, json_flag=True)
            pkg_txt = os.path.join(outdir, fx["file"].rsplit(".", 1)[0] + "_packages.txt")
            jr = json.load(open(os.path.join(outdir, "analysis_report.json"), encoding="utf-8"))
            pkg = jr.get("packages", {})
            ok &= check("%s anahtarsiz: listedOk=false" % fx["file"],
                        r.returncode == 0 and pkg.get("listedOk") is False, str(pkg))
            ok &= check("%s anahtarsiz: keyUsed=false" % fx["file"],
                        pkg.get("keyUsed") is False, str(pkg))
            ok &= check("%s anahtarsiz: packages.txt YAZILMADI" % fx["file"],
                        not os.path.exists(pkg_txt), "dosya var: %s" % pkg_txt)

            # 2) --pakey ile: tam liste
            outdir = os.path.join(tmp, "out_" + fx["file"] + "_key")
            r = run_dumper(exe, os.path.join(tmp, fx["file"]), outdir, key=FIX_KEY_HEX)
            jr = json.load(open(os.path.join(outdir, "analysis_report.json"), encoding="utf-8"))
            pkg = jr.get("packages", {})
            ok &= check("%s anahtarli: listedOk=true" % fx["file"],
                        r.returncode == 0 and pkg.get("listedOk") is True and pkg.get("keyUsed") is True,
                        str(pkg))
        else:
            outdir = os.path.join(tmp, "out_" + fx["file"])
            r = run_dumper(exe, os.path.join(tmp, fx["file"]), outdir, json_flag=True)

        # ortak: rapor + JSON + packages ciktilari
        stem = fx["file"].rsplit(".", 1)[0]
        outdir = os.path.join(tmp, ("out_" + fx["file"] + "_key") if encrypted else ("out_" + fx["file"]))
        txt = open(os.path.join(outdir, "analysis_report.txt"), encoding="utf-8", errors="replace").read()
        jr = json.load(open(os.path.join(outdir, "analysis_report.json"), encoding="utf-8"))
        pkg = jr.get("packages", {})
        pkg_txt = os.path.join(outdir, stem + "_packages.txt")
        pkg_json = os.path.join(outdir, stem + "_packages.json")

        ok &= check("%s: kind dogru" % fx["file"], jr.get("kind") == fx["kind"], jr.get("kind", ""))
        for p in fx["paths"]:
            ok &= check("%s: raporda %s" % (fx["file"], p), p in txt)
        if fx["kind"] == "pak":
            ok &= check("%s: entryCount=%d" % (fx["file"], fx["entryCount"]),
                        pkg.get("entryCount") == fx["entryCount"], str(pkg.get("entryCount")))
            ok &= check("%s: fileCount=%d" % (fx["file"], fx["fileCount"]),
                        pkg.get("fileCount") == fx["fileCount"], str(pkg.get("fileCount")))
            ok &= check("%s: entriesTotal=%d" % (fx["file"], fx["entriesTotal"]),
                        pkg.get("entriesTotal") == fx["entriesTotal"], str(pkg.get("entriesTotal")))
            ok &= check("%s: encryptedFileCount=%d" % (fx["file"], fx["encryptedFileCount"]),
                        pkg.get("encryptedFileCount") == fx["encryptedFileCount"], str(pkg.get("encryptedFileCount")))
            ok &= check("%s: mountPoint" % fx["file"], pkg.get("mountPoint") == fx["mount"], str(pkg.get("mountPoint")))
            ok &= check("%s: version=%d" % (fx["file"], fx["version"]),
                        pkg.get("version") == fx["version"], str(pkg.get("version")))
            if not encrypted:
                pj = json.load(open(pkg_json, encoding="utf-8"))
                got_paths = [e["path"] for e in pj["entries"]]
                ok &= check("%s: packages.json yollari" % fx["file"], got_paths == fx["paths"], str(got_paths))
                ok &= check("%s: packages.json offsets" % fx["file"],
                            [e["offset"] for e in pj["entries"]] ==
                            ([0x1000, 0x120000000, 0x2000] if "v11" in fx["file"] else [0x100, 0x500]),
                            str([e["offset"] for e in pj["entries"]]))
        else:
            ok &= check("%s: fileCount=%d" % (fx["file"], fx["fileCount"]),
                        pkg.get("fileCount") == fx["fileCount"], str(pkg.get("fileCount")))
            ok &= check("%s: chunkCount=%d" % (fx["file"], fx["chunkCount"]),
                        pkg.get("chunkCount") == fx["chunkCount"], str(pkg.get("chunkCount")))
            ok &= check("%s: containerId" % fx["file"],
                        pkg.get("containerId") == fx["containerId"], str(pkg.get("containerId")))
            ok &= check("%s: tocVersionName" % fx["file"],
                        pkg.get("tocVersionName") == fx["versionName"], str(pkg.get("tocVersionName")))
            ok &= check("%s: encryptionMethod" % fx["file"],
                        pkg.get("encryptionMethod") == fx["encryptionMethod"], str(pkg.get("encryptionMethod")))
            pj = json.load(open(pkg_json, encoding="utf-8"))
            got = [(e["path"], e["chunkType"], e["offset"], e["length"]) for e in pj["files"]]
            want = list(zip(fx["paths"], fx["chunkTypes"], fx["offsets"], fx["lens"]))
            ok &= check("%s: packages.json kayitlari" % fx["file"], got == want,
                        "got=%s" % (got[:4],))
        # packages.txt icerik
        pt = open(pkg_txt, encoding="utf-8", errors="replace").read()
        first_path = fx["paths"][0]
        ok &= check("%s: packages.txt yol" % fx["file"], first_path in pt)
        ok &= check("%s: packages.txt kayit sayisi" % fx["file"],
                    str(fx["entryCount"] if fx["kind"] == "pak" else fx["fileCount"]) in pt)

    return ok


def main():
    ap = argparse.ArgumentParser(description="PakLister sentez fixture + e2e dogrulama")
    ap.add_argument("--out", default="/tmp/pakfix", help="sentez dosyalarinin yazilacagi klasor")
    ap.add_argument("--exe", default=None, help="DumperPro binary (verilirse e2e dogrulama yapar)")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    fx = [
        make_pak_v11(args.out),
        make_pak_v8(args.out),
        make_pak_v11_enc(args.out),
        make_utoc(args.out, False, "test_toc.utoc"),
        make_utoc(args.out, True, "test_toc_enc.utoc"),
        make_broken_pak(args.out),
    ]
    print("Sentez dosyalar uretildi -> %s" % args.out)
    for f in fx:
        print("  - %s" % f["file"])

    if args.exe:
        print("\nE2E dogrulama (%s):" % args.exe)
        ok = verify(args.exe, fx, args.out)
        print("\n%s" % ("TUM DOGRULAMALAR PASS" if ok else "HATALAR VAR"))
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
