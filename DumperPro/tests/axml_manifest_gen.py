#!/usr/bin/env python3
# ============================================================================
# DumperPro - axml_manifest_gen.py
#
# AXML test manifest ureteci (yalnizca Python stdlib). AOSP
# frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h duzenine
# birebir uygun bayt yazar:
#   - RES_XML_TYPE (0x0003) ust chunk (headerSize 8, size = dosya)
#   - RES_STRING_POOL_TYPE (0x0001): UTF-8 ve UTF-16 modlari; UTF-16 girdi
#     uzunlugu varint (ilk u16 yuksek biti -> ikinci u16), UTF-8 girdisinde
#     iki varint (A = UTF-16 birim, B = UTF-8 bayt) + sonlandiricilar;
#     girdiler aapt uyumlu 4 bayt hizali
#   - RES_XML_RESOURCE_MAP_TYPE (0x0180): string indeksi -> android kimlik
#   - START/END_NAMESPACE (0x0100/0x0101), START/END_ELEMENT (0x0102/0x0103)
#     Res_value tipli degerler (STRING/INT_DEC/INT_BOOLEAN/REFERENCE/DIMENSION)
#
# Uretilenler (bu dizin):
#   test_apk_utf8.apk    : UTF-8 havuzlu duzgun manifest + classes.dex stub
#   test_apk_utf16.apk   : UTF-16 havuzlu ayni manifest + classes.dex stub
#   test_apk_bad.apk     : SON 30 BAYT KESIK manifest (AndroidManifest.xml)
#                          + bozuk-dengeli varyant (AndroidManifest_badbalanced.xml,
#                          kapanis etiketleri eksik) + classes.dex stub
#   test_apk_typed.apk   : ek dogrulama - tipli deger gosterimi (REFERENCE,
#                          DIMENSION, FRACTION, FLOAT, INT_HEX, ATTRIBUTE,
#                          DYNAMIC_REFERENCE) rapor satirlarinda gorunur
#
# Kullanim: python3 tests/axml_manifest_gen.py
# ============================================================================

import os
import struct
import zipfile

# ---- chunk turleri (ResourceTypes.h) ----
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# ---- Res_value::dataType ----
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_FLOAT = 0x04
TYPE_ATTRIBUTE = 0x02
TYPE_INT_HEX = 0x11
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12

ANDROID_URI = "http://schemas.android.com/apk/res/android"

# android ozellik kimlikleri (curate edilen semantik tablo + birkac gercek ID)
ATTR_IDS = {
    "name": 0x01010003,
    "label": 0x01010001,
    "debuggable": 0x0101000f,
    "extractNativeLibs": 0x010102d4,
    "versionCode": 0x0101021b,
    "versionName": 0x0101021c,
    "minSdkVersion": 0x0101020c,
    "targetSdkVersion": 0x01010270,
    "compileSdkVersion": 0x01010572,
    "compileSdkVersionCodename": 0x01010573,
    "value": 0x01010024,        # bilinen gercek ID (curate tablosunda yok)
    "theme": 0x01010000,        # bilinen gercek ID (curate tablosunda yok)
    "layoutWidth": 0x01010069,  # sentetik (DIMENSION tipi testi icin)
}

PERMISSIONS = [
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.WAKE_LOCK",
]

# ~40 baytlik classes.dex stub'i (gercek "dex\n035\0" magic'i)
DEX_STUB = b"dex\n035\x00" + b"\x00" * 32


# ---------------------------------------------------------------------------
# String havuzu kurucu
# ---------------------------------------------------------------------------
class StringPool:
    """AXML string havuzu; UTF-8 ve UTF-16 modlari, 4 bayt hizali girdiler."""

    def __init__(self, utf8):
        self.utf8 = utf8
        self.strings = []
        self.index = {}

    def add(self, s):
        # tekillestir (aapt gibi); indeks dondurur
        if s not in self.index:
            self.index[s] = len(self.strings)
            self.strings.append(s)
        return self.index[s]

    @staticmethod
    def _u16_varint(n):
        # UTF-16 girdi uzunlugu: n < 0x8000 -> tek u16; degilse ilk u16'nin
        # yuksek biti isaretli + ikinci u16 (len = ((f & 0x7FFF) << 16) | s)
        if n < 0x8000:
            return struct.pack('<H', n)
        return struct.pack('<HH', 0x8000 | (n >> 16), n & 0xFFFF)

    @staticmethod
    def _u8_varint(n):
        # UTF-8 girdi uzunlugu varint: n < 0x80 -> tek bayt; degilse 2 bayt
        # (len = ((b0 & 0x7F) << 8) | b1)
        if n < 0x80:
            return struct.pack('<B', n)
        return struct.pack('<BB', 0x80 | (n >> 8), n & 0xFF)

    def _encode(self, s):
        if self.utf8:
            # varint A = UTF-16 kod birim sayisi, varint B = UTF-8 bayt sayisi,
            # sonra B bayt + 0x00 sonlandirici
            data = s.encode('utf-8')
            units_utf16 = len(s)  # test stringleri BMP'de (surrogat yok)
            return (self._u8_varint(units_utf16) + self._u8_varint(len(data)) +
                    data + b'\x00')
        # varint uzunluk + UTF-16LE birimler + 0x0000 sonlandirici
        u = s.encode('utf-16-le')
        return self._u16_varint(len(u) // 2) + u + b'\x00\x00'

    def build(self):
        # ResStringPool_header(28) + offset tablosu (stil yok) + veri
        base = 28 + 4 * len(self.strings)  # stringsStart (chunk basina gore)
        offs = []
        data = bytearray()
        for s in self.strings:
            while len(data) & 3:   # girdiler 4 bayt hizali (aapt uyumu)
                data.append(0)
            # girdi offset'i stringsStart'a GOREDIR (chunkStart + stringsStart)
            offs.append(len(data))
            data += self._encode(s)
        # chunk sonu da 4 bayt hizali olsun (arkasindaki chunk icin)
        while (base + len(data)) & 3:
            data.append(0)
        chunk_size = base + len(data)
        flags = 0x100 if self.utf8 else 0
        hdr = struct.pack('<HHIIIIII', RES_STRING_POOL_TYPE, 28, chunk_size,
                          len(self.strings), 0, flags, base, 0)
        tbl = b''.join(struct.pack('<I', o) for o in offs)
        return hdr + tbl + bytes(data)


# ---------------------------------------------------------------------------
# node chunk kuruculari
# ---------------------------------------------------------------------------
def ns_chunk(ctype, line, prefix_idx, uri_idx):
    # node(16) + prefix(4) + uri(4) = 24
    return struct.pack('<HHIIi', ctype, 24, 24, line, -1) + \
        struct.pack('<ii', prefix_idx, uri_idx)


def start_el(line, ns_idx, name_idx, attrs):
    # attrs: (ns_idx, name_idx, raw_idx | -1, dataType, data) listesi
    ext = struct.pack('<iiHHHHHH', ns_idx, name_idx,
                      20, 20, len(attrs), 0, 0, 0)  # ResXMLTree_attrExt
    body = b''
    for (a_ns, a_name, a_raw, a_type, a_data) in attrs:
        # ResXMLTree_attribute(20): ns name rawValue + Res_value(8)
        body += struct.pack('<iiiHBBI', a_ns, a_name, a_raw, 8, 0, a_type, a_data)
    size = 36 + len(body)
    return struct.pack('<HHIIi', RES_XML_START_ELEMENT_TYPE, 36, size, line, -1) + ext + body


def end_el(line, ns_idx, name_idx):
    # node(16) + ns(4) + name(4) = 24
    return struct.pack('<HHIIi', RES_XML_END_ELEMENT_TYPE, 24, 24, line, -1) + \
        struct.pack('<ii', ns_idx, name_idx)


# ---------------------------------------------------------------------------
# manifest insasi (havuz + node'lar, sonra kaynak haritasi)
# ---------------------------------------------------------------------------
def build_manifest(utf8, balanced=True, typed=False):
    pool = StringPool(utf8)
    idx = {}

    # etiket adlari (deterministik havuz sirasi)
    for t in ["manifest", "uses-sdk", "uses-permission", "application",
              "meta-data", "activity", "intent-filter", "action", "category",
              "service", "receiver", "provider"]:
        idx["tag:" + t] = pool.add(t)
    # ozellik adlari
    for a in ["package", "versionCode", "versionName", "compileSdkVersion",
              "compileSdkVersionCodename", "minSdkVersion", "targetSdkVersion",
              "label", "debuggable", "extractNativeLibs", "name", "value",
              "theme", "layoutWidth"]:
        idx["attr:" + a] = pool.add(a)
    idx["uri"] = pool.add(ANDROID_URI)
    idx["prefix"] = pool.add("android")

    # ---- ozellik kuruculari (ham string + tipli deger, aapt davrasi) ----
    def a_android(name):
        return (idx["uri"], idx["attr:" + name])

    def attr_nons_str(name, s):
        # ns'siz ozellik, STRING tipli + ham string (package gibi)
        si = pool.add(s)
        return (-1, idx["attr:" + name], si, TYPE_STRING, si)

    def attr_str(name, s):
        # android-ns STRING ozellik (raw + tipli ayni indeks)
        si = pool.add(s)
        ns_i, nm_i = a_android(name)
        return (ns_i, nm_i, si, TYPE_STRING, si)

    def attr_int_str(name, v):
        # INT_DEC ozellik + ham string (versionCode="12" gibi)
        rs = str(v)
        ri = pool.add(rs)
        ns_i, nm_i = a_android(name)
        return (ns_i, nm_i, ri, TYPE_INT_DEC, v & 0xFFFFFFFF)

    def attr_bool(name, b):
        return attr_str(name, "true" if b else "false")

    def attr_ref(name, res_id):
        # REFERENCE ozellik, ham string YOK (typedDisplay testi)
        ns_i, nm_i = a_android(name)
        return (ns_i, nm_i, -1, TYPE_REFERENCE, res_id)

    def attr_dim(name, data):
        # DIMENSION ozellik, ham string YOK (radix/birim cozme testi)
        ns_i, nm_i = a_android(name)
        return (ns_i, nm_i, -1, TYPE_DIMENSION, data)

    def attr_typed(name, dtype, data):
        # istenen tipli ozellik, ham string YOK (typedDisplay testi)
        ns_i, nm_i = a_android(name)
        return (ns_i, nm_i, -1, dtype, data & 0xFFFFFFFF)

    # ---- agac node'lari (bildirimden kapanisa) ----
    chunks = []
    line = [0]

    def nxt():
        line[0] += 1
        return line[0]

    def start(tag, attrs):
        chunks.append(start_el(nxt(), -1, idx["tag:" + tag], attrs))

    def end(tag):
        chunks.append(end_el(nxt(), -1, idx["tag:" + tag]))

    # <manifest xmlns:android=... package=... versionCode=... ...>
    start("manifest", [
        attr_nons_str("package", "com.example.game"),
        attr_int_str("versionCode", 12),
        attr_str("versionName", "1.2.3"),
        attr_int_str("compileSdkVersion", 34),
        attr_str("compileSdkVersionCodename", "34"),
    ])
    # <uses-sdk minSdkVersion targetSdkVersion />
    start("uses-sdk", [
        attr_int_str("minSdkVersion", 21),
        attr_int_str("targetSdkVersion", 34),
    ])
    end("uses-sdk")
    # <uses-permission .../> x 8
    for p in PERMISSIONS:
        start("uses-permission", [attr_str("name", p)])
        end("uses-permission")
    # <application label debuggable extractNativeLibs>
    app_attrs = [
        attr_str("label", "Oyun Adi"),
        attr_bool("debuggable", False),
        attr_bool("extractNativeLibs", True),
    ]
    meta_pairs = [("com.example.game.API_KEY", "abcd1234"),
                  ("com.unity3d.player.UnityPlayerActivity", "true"),
                  # UTF-8 havuzda u16len(20) != u8len(27) -> varint sirasi testi:
                  # ilk varint UTF-16 birim sayisi, ikincisi UTF-8 bayt sayisi
                  ("com.example.game.OyunAdi", "Kılıç Bıçağı Görevi")]
    if typed:
        # tipli deger gosterim testi: label REFERENCE; meta-data degerleri
        # DIMENSION/FRACTION/INT_HEX/FLOAT/ATTRIBUTE/DYNAMIC_REFERENCE
        f2_5 = struct.unpack('<I', struct.pack('<f', 2.5))[0]
        app_attrs[0] = attr_typed("label", TYPE_REFERENCE, 0x7F0C0001)
        # AOSP Res_value gercek bit duzeni: mantissa = deger<<8 (bits 8-31),
        # radix = bits 4-7 (& 0x3), birim = LOW nibble (bits 0-3)
        # "14sp": 14*256 | radix0 | sp(2) ; "50%" = 0.5 kesir: 0.5*2^15 = 16384,
        # 16384*256 | radix2 | %(0)
        meta_pairs = [
            ("test.dimension", attr_typed("value", TYPE_DIMENSION, (14 << 8) | 0x02)),
            ("test.fraction", attr_typed("value", TYPE_FRACTION, (16384 << 8) | (2 << 4) | 0x00)),
            ("test.inthex", attr_typed("value", TYPE_INT_HEX, 0xDEADBEEF)),
            ("test.float", attr_typed("value", TYPE_FLOAT, f2_5)),
            ("test.attribute", attr_typed("value", TYPE_ATTRIBUTE, 0x01010000)),
            ("test.dynref", attr_typed("value", TYPE_DYNAMIC_REFERENCE, 0x0101F000)),
        ]
    start("application", app_attrs)
    # <meta-data .../> x N
    for pair in meta_pairs:
        if typed:
            nm, val_attr = pair
            start("meta-data", [attr_str("name", nm), val_attr])
        else:
            nm, val = pair
            start("meta-data", [attr_str("name", nm), attr_str("value", val)])
        end("meta-data")
    # baslatici activity: intent-filter(action MAIN + category LAUNCHER)
    start("activity", [attr_str("name", "com.example.game.MainActivity")])
    start("intent-filter", [])
    start("action", [attr_str("name", "android.intent.action.MAIN")])
    end("action")
    start("category", [attr_str("name", "android.intent.category.LAUNCHER")])
    end("category")
    end("intent-filter")
    end("activity")
    # ikinci activity: REFERENCE + DIMENSION tipli degerler
    start("activity", [
        attr_str("name", "com.example.game.SettingsActivity"),
        attr_ref("theme", 0x7F0B0001),
        # 48dip: mantissa 48*256, radix 0, birim 1 (dip) - LOW nibble
        attr_dim("layoutWidth", (48 << 8) | 0x01),
    ])
    end("activity")
    start("service", [attr_str("name", "com.unity3d.player.UnityPlayerService")])
    end("service")
    start("receiver", [attr_str("name", "com.example.game.AlarmReceiver")])
    end("receiver")
    start("provider", [attr_str("name", "com.example.game.DataProvider")])
    end("provider")
    end("application")
    end("manifest")

    # bozuk-dengeli varyant: son iki kapanis etiketi YOK (START_ELEMENT
    # END'siz kalir; parser bunu "dengesiz" olarak isaretlemeli)
    if not balanced:
        chunks = chunks[:-2]

    # ---- namespace bildirimleri (agactan once acilir, sonda kapanir) ----
    ns_start = ns_chunk(RES_XML_START_NAMESPACE_TYPE, 1,
                        idx["prefix"], idx["uri"])
    ns_end = ns_chunk(RES_XML_END_NAMESPACE_TYPE, line[0] + 1,
                      idx["prefix"], idx["uri"])

    # ---- kaynak haritasi: string havuzu indeksi -> android kimligi ----
    res_ids = [ATTR_IDS.get(s, 0) for s in pool.strings]
    res_payload = b''.join(struct.pack('<I', v) for v in res_ids)
    res_chunk = struct.pack('<HHI', RES_XML_RESOURCE_MAP_TYPE, 8,
                            8 + len(res_payload)) + res_payload

    # ---- dosya bicimi: [XML hdr][havuz][harita][ns][node'lar][ns end] ----
    pool_chunk = pool.build()
    body = pool_chunk + res_chunk + ns_start + b''.join(chunks) + ns_end
    total = 8 + len(body)
    xml_hdr = struct.pack('<HHI', RES_XML_TYPE, 8, total)
    return xml_hdr + body


# ---------------------------------------------------------------------------
# APK paketleme
# ---------------------------------------------------------------------------
def write_apk(path, manifest_bytes, extra_entries=None):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", manifest_bytes)
        z.writestr("classes.dex", DEX_STUB)
        for name, data in (extra_entries or []):
            z.writestr(name, data)


def main():
    here = os.path.dirname(os.path.abspath(__file__))

    bad_balanced = build_manifest(utf8=True, balanced=False)
    truncated = build_manifest(utf8=True)[:-30]  # SON 30 BAYT KESIK

    targets = [
        ("test_apk_utf8.apk", build_manifest(utf8=True), None),
        ("test_apk_utf16.apk", build_manifest(utf8=False), None),
        ("test_apk_bad.apk", truncated,
         [("AndroidManifest_badbalanced.xml", bad_balanced)]),
        # ek dogrulama: tipli deger gosterimi (REFERENCE/DIMENSION/FRACTION/
        # FLOAT/INT_HEX/ATTRIBUTE/DYNAMIC_REFERENCE) rapor satirlarinda
        ("test_apk_typed.apk", build_manifest(utf8=True, typed=True), None),
    ]
    for name, mf, extra in targets:
        path = os.path.join(here, name)
        write_apk(path, mf, extra)
        print("%s : %d bayt (manifest %d bayt)" %
              (name, os.path.getsize(path), len(mf)))
    print("ok: 4 test APK uretildi (tests/)")


if __name__ == "__main__":
    main()
