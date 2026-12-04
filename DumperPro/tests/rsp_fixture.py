#!/usr/bin/env python3
# ============================================================================
# DumperPro - rsp_fixture.py
#
# ELF canli destek (RspReader) dogrulama fiksturu: sentez GDB RSP sunucusu
# (roadmap 2.2 - RESEARCH.md bolum 2 yol (a)). Yalnizca Python stdlib;
# sandbox'ta gdbserver/qemu olmadigi icin gdbstub protokolunu birebir taklit
# eder ve tests/rsp_harness.cpp'yi bellek servisi ile surer.
#
# Paket katmani (gercek gdbserver davranisi):
#   - '$<payload>#<2-hex-checksum>' cerceveleme + '+'/-' ack
#   - RLE sikistirma (*<c> = onceki karakteri c-29 kez daha tekrarla, c<=126)
#   - escape ({<c>) - $ # * } { karakterleri icin (gdb remote_escape_output)
#   - QStartNoAckMode pazarligi (qSupported sonrasi ack kapamasi)
#
# Komutlar: qSupported, QStartNoAckMode, m/M (bellek), qOffsets,
# qXfer:libraries-svr4:read (XML, parcali m/l yanitlari), ?, D, k;
# bilinmeyen komut -> bos paket ($#00 - gdbserver "desteklenmiyor" davranisi).
#
# Kullanim:
#   python3 tests/rsp_fixture.py --port 0 --layout /tmp/rsp_test.layout \
#          --harness ./build/rsp_harness
#   (--harness verilirse sunucu hazir olunca programi calistirir, cikis kodu
#    = harness cikis kodu; verilmezse servisi 60 sn surer - manuel test icin)
#
# Bellek haritasi (layout dosyasina yazilir, harness bunlardan dogrular):
#   0x5500000000  ana modul: sentez ELF64 (1 x PT_LOAD, p_vaddr=0,
#                 p_memsz=0x2000) -> boyut sondasi 0x2000
#   0x5501000000  lib modul: sentez ELF64 (2 x PT_LOAD: 0/0x1000 ve
#                 0x2000/0x800) -> boyut sondasi 0x2800
#   0x5500000800  tipli veri: u32/u64/f32/f64/str/str16 (bilinen degerler)
#   0x5500003000  RLE testi: 0xAA x 200 (hex yanit "aa" x 200 sikistirilir)
#   0x5500004000  chunk testi: 8 KB deterministik desen ((i*7+3)&0xFF)
#   0x5500006000  scratch: yazma/okuma geri-alma bolgesi 0x200 (ilk deger 0x00)
#   0x6000000000  ESLEZIK DISI (m -> E14; sinir testleri)
# ============================================================================

import argparse
import os
import socket
import struct
import subprocess
import sys
import threading

MAIN_BASE  = 0x5500000000
LIB_BASE   = 0x5501000000
DATA_VA    = 0x5500000800
RLE_VA     = 0x5500003000
CHUNK_VA   = 0x5500004000
SCRATCH_VA = 0x5500006000
UNMAPPED_VA = 0x6000000000

U32_VAL = 0xDEADBEEF
U64_VAL = 0x1122334455667788
F32_VAL = 3.14
F64_VAL = 2.718281828
STR_VAL = b"DumperPro-RSP"
STR16_VAL = "Selam".encode("utf-16-le")

MAIN_SIZE = 0x2000
LIB_SIZE = 0x2800          # 0x2000 + 0x800 (iki PT_LOAD ucu)
CHUNK_SIZE = 0x2000        # 8 KB

LIB_XML_NAME = '/data/app/ozel#kutuphane$adi}.so'  # escape testi: $ # } payload'da

# --- sentez ELF64 dosyalari (ELF header + program header'lar yeterli) ---
def make_elf64(phdrs):
    # phdrs: [(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz), ...]
    ehsize = 64
    phentsize = 56
    phoff = ehsize
    buf = bytearray(ehsize + phentsize * len(phdrs))
    buf[0:4] = b"\x7fELF"
    buf[4] = 2          # ELFCLASS64
    buf[5] = 1          # ELFDATA2LSB
    buf[6] = 1          # EV_CURRENT
    buf[7] = 3          # ET_DYN (PIE / shared object)
    # gercek ELF64 header duzeni (gdb de acabilsin):
    buf[16:18] = struct.pack("<H", 3)           # e_type ET_DYN @0x10
    buf[18:20] = struct.pack("<H", 183)         # e_machine EM_AARCH64 @0x12
    buf[20:24] = struct.pack("<I", 1)           # e_version @0x14
    buf[24:32] = struct.pack("<Q", 0)           # e_entry @0x18
    buf[32:40] = struct.pack("<Q", phoff)       # e_phoff @0x20
    buf[40:48] = struct.pack("<Q", 0)           # e_shoff @0x28
    buf[48:52] = struct.pack("<I", 0)           # e_flags @0x30
    buf[52:54] = struct.pack("<H", 64)          # e_ehsize @0x34
    buf[54:56] = struct.pack("<H", phentsize)   # e_phentsize @0x36
    buf[56:58] = struct.pack("<H", len(phdrs))  # e_phnum @0x38
    for i, (pt, fl, off, va, fsz, msz) in enumerate(phdrs):
        o = phoff + i * phentsize
        buf[o:o+4]     = struct.pack("<I", pt)
        buf[o+4:o+8]   = struct.pack("<I", fl)
        buf[o+8:o+16]  = struct.pack("<Q", off)
        buf[o+16:o+24] = struct.pack("<Q", va)
        buf[o+24:o+32] = struct.pack("<Q", 0)    # p_paddr
        buf[o+32:o+40] = struct.pack("<Q", fsz)
        buf[o+40:o+48] = struct.pack("<Q", msz)
        buf[o+48:o+56] = struct.pack("<Q", 16)   # p_align
    return bytes(buf)

MAIN_ELF = make_elf64([(1, 5, 0, 0, MAIN_SIZE, MAIN_SIZE)])
LIB_ELF  = make_elf64([(1, 5, 0, 0, 0x1000, 0x1000),
                       (1, 6, 0x1000, 0x2000, 0x800, 0x800)])

# --- bellek modeli ---
class MemoryModel:
    def __init__(self):
        self.regions = {}  # (base, end) -> bytearray

    def add(self, base, data):
        self.regions[(base, base + len(data))] = bytearray(data)

    def find(self, va, size):
        for (b, e), buf in self.regions.items():
            if b <= va and va + size <= e:
                return b, buf
        return None

    def read(self, va, size):
        # eslezik DISIYSE None (RSP: tum paket hatadir - kismi veri yok)
        f = self.find(va, size)
        if f is None:
            return None
        b, buf = f
        return bytes(buf[va - b: va - b + size])

    def write(self, va, data):
        f = self.find(va, len(data))
        if f is None:
            return False
        b, buf = f
        buf[va - b: va - b + len(data)] = data
        return True

def build_memory():
    # GERCEK gdbstub modeli: modul bolgeleri p_memsz boyutunca TAM haritalidir
    # (ModuleImage::LoadFromReader tam imaji okuyabilir). Tek bolge = cakisma yok.
    m = MemoryModel()
    main = bytearray(MAIN_SIZE)              # [MAIN_BASE, +0x2000)
    main[0:len(MAIN_ELF)] = MAIN_ELF         # ELF header + phdr ( sondama hatti )
    o = DATA_VA - MAIN_BASE                  # 0x800: tipli veri
    struct.pack_into("<I", main, o, U32_VAL)
    struct.pack_into("<Q", main, o + 8, U64_VAL)
    struct.pack_into("<f", main, o + 16, F32_VAL)
    struct.pack_into("<d", main, o + 24, F64_VAL)
    main[o + 32: o + 32 + len(STR_VAL)] = STR_VAL
    main[o + 64: o + 64 + len(STR16_VAL)] = STR16_VAL
    m.add(MAIN_BASE, bytes(main))

    lib = bytearray(LIB_SIZE)                # [LIB_BASE, +0x2800)
    lib[0:len(LIB_ELF)] = LIB_ELF
    m.add(LIB_BASE, bytes(lib))

    m.add(RLE_VA, b"\xAA" * 200)
    m.add(CHUNK_VA, bytes((i * 7 + 3) & 0xFF for i in range(CHUNK_SIZE)))
    m.add(SCRATCH_VA, b"\x00" * 0x200)
    return m

# --- RLE + escape kodlayici (gdbserver cikti simulasyonu) ---
ESCAPED = {0x23, 0x24, 0x2A, 0x7D}  # # $ * } - RSP escape seti (remote_escape_output)
RLE_FORBID = {0x23, 0x24, 0x2A, 0x7D}  # bunlar RLE karakteri/sayaci olamaz (cerceveleme)

def escape_char(ch):
    if ch in ESCAPED:
        return chr(0x7D) + chr(ch ^ 0x20)  # '}' + XOR 0x20 (GDB Binary Data)
    return chr(ch)

def rle_encode(data):
    """RLE + escape kodlamasi (gdbserver davranisi). RLE: c * X toplam
    (X-29+1) tekrar demektir; X = 28 + take (<= 126) ve cerceveleme
    karakteri OLMAMALI. Escape: # $ * } -> '}' + (ch ^ 0x20)."""
    out = []
    i = 0
    n = len(data)
    while i < n:
        j = i
        while j < n and data[j] == data[i]:
            j += 1
        run = j - i
        c = data[i]
        if run >= 4 and c not in RLE_FORBID:
            rem = run
            pos = i
            while rem > 0:
                take = min(rem, 98)  # X = 28 + take <= 126 guvencesi
                while take > 1 and (28 + take) in RLE_FORBID:
                    take -= 1        # sayac karakteri ozel olmali
                if take >= 4:
                    out.append(escape_char(c))
                    out.append('*')
                    out.append(chr(28 + take))
                else:
                    for k in range(pos, pos + take):
                        out.append(escape_char(data[k]))
                rem -= take
                pos += take
        else:
            for k in range(i, j):
                out.append(escape_char(data[k]))
        i = j
    return "".join(out)

def checksum(s):
    return sum(ord(c) for c in s) & 0xFF

def frame(payload):
    return "$" + payload + "#%02x" % checksum(payload)

# --- sunucu ---
class RspServer(threading.Thread):
    def __init__(self, sock, model):
        super().__init__(daemon=True)
        self.sock = sock
        self.model = model
        self.no_ack = False
        self.done = threading.Event()
        self.log = []

    def _recv_bytes(self, n):
        try:
            self.sock.settimeout(60)
            return self.sock.recv(n)
        except socket.timeout:
            return b""

    def send(self, payload):
        pkt = frame(payload)
        self.sock.sendall(pkt.encode("utf-8", "surrogateescape"))
        if not self.no_ack:
            # istmeci '+' ack'i (gelmeyebilir - no-ack gecis aninda); skip-loop
            b = self._recv_bytes(1)
            while b and b != b"+":
                b = self._recv_bytes(1)

    def run(self):
        try:
            while True:
                b = self._recv_bytes(1)
                if not b:
                    break
                if b != b"$":
                    continue  # 0x03 kesme / arti ack / gurultu: yok say
                payload = b""
                while True:
                    c = self._recv_bytes(1)
                    if not c:
                        self.done.set(); return
                    if c == b"#":
                        self._recv_bytes(2)  # csum: tek yonlu akista dogrulanmaz
                        break
                    payload += c
                if not self.no_ack:
                    self.sock.sendall(b"+")  # komut icin ack (handle'dan ONCE - QStartNoAckMode gecisi)
                cmd = payload.decode("utf-8", "surrogateescape")
                self.log.append(cmd)
                if not self.handle(cmd):
                    break
        finally:
            self.done.set()
            try:
                self.sock.close()
            except OSError:
                pass

    def handle(self, cmd):
        # --- bellek okuma: m<addr-hex>,<len-hex> ---
        if cmd.startswith("m") and "," in cmd:
            try:
                addr_s, len_s = cmd[1:].split(",", 1)
                va = int(addr_s, 16)
                size = int(len_s, 16)
            except ValueError:
                self.send("E01"); return True
            if size == 0:
                self.send(""); return True
            data = self.model.read(va, size)
            if data is None:
                self.send("E14"); return True  # gdbserver davranisi
            hexs = "".join("%02x" % b for b in data).encode("ascii")
            self.send(rle_encode(hexs))
            return True
        # --- bellek yazma: M<addr-hex>,<len-hex>:<hex> ---
        if cmd.startswith("M") and ":" in cmd:
            head, hexs = cmd[1:].split(":", 1)
            try:
                addr_s, len_s = head.split(",", 1)
                va = int(addr_s, 16)
                size = int(len_s, 16)
                raw = bytes.fromhex(hexs)
            except ValueError:
                self.send("E01"); return True
            if len(raw) != size:
                self.send("E01"); return True
            ok = self.model.write(va, raw)
            self.send("OK" if ok else "E14")
            return True
        # --- yetisler ---
        if cmd.startswith("qSupported"):
            self.send("PacketSize=ffff;qXfer:libraries-svr4:read+;QStartNoAckMode+")
            return True
        if cmd == "QStartNoAckMode":
            self.no_ack = True
            self.send("OK")
            return True
        if cmd == "qOffsets":
            self.send("Text=%x;Data=%x;Bss=%x" % (MAIN_BASE, MAIN_BASE, MAIN_BASE))
            return True
        if cmd.startswith("qXfer:libraries-svr4:read::"):
            try:
                off_s, len_s = cmd[len("qXfer:libraries-svr4:read::"):].split(",", 1)
                off = int(off_s, 16)
                ln = int(len_s, 16)
            except ValueError:
                self.send("E01"); return True
            xml = ('<library-list-svr4 version="1.0">'
                   '<library name="%s"><segment address="0x%x"/></library>'
                   '</library-list-svr4>') % (LIB_XML_NAME, LIB_BASE)
            if off >= len(xml):
                self.send("l"); return True
            # sunucu istenden az donebilir (spec) - parcali m/l akisini TEST etmek
            # icin parca capini 48'e kisiriltiyoruz
            take = min(ln, 48)
            chunk = xml[off:off + take]
            more = (off + take) < len(xml)
            self.send(("m" if more else "l") + rle_encode(chunk.encode("utf-8")))
            return True
        if cmd == "?":
            self.send("T05thread:1;")
            return True
        if cmd == "D":
            self.send("OK")
            return False  # ayrisma: baglantiyi kapat
        if cmd == "k":
            return False
        # bilinmeyen komut: bos paket (desteklenmiyor)
        self.send("")
        return True

def write_layout(path):
    with open(path, "w") as f:
        f.write("main_base=%x\n" % MAIN_BASE)
        f.write("lib_base=%x\n" % LIB_BASE)
        f.write("lib_name=%s\n" % os.path.basename(LIB_XML_NAME))
        f.write("main_size=%x\n" % MAIN_SIZE)
        f.write("lib_size=%x\n" % LIB_SIZE)
        f.write("data_va=%x\n" % DATA_VA)
        f.write("u32_val=%x\n" % U32_VAL)
        f.write("u64_val=%x\n" % U64_VAL)
        f.write("str_val=%s\n" % STR_VAL.decode())
        f.write("str16_val=Selam\n")
        f.write("rle_va=%x\n" % RLE_VA)
        f.write("rle_byte=%x\n" % 0xAA)
        f.write("rle_len=%d\n" % 200)
        f.write("chunk_va=%x\n" % CHUNK_VA)
        f.write("chunk_size=%x\n" % CHUNK_SIZE)
        f.write("scratch_va=%x\n" % SCRATCH_VA)
        f.write("unmapped_va=%x\n" % UNMAPPED_VA)
        f.write("f32_raw=%08x\n" % struct.unpack("<I", struct.pack("<f", F32_VAL))[0])
        f.write("f64_raw=%016x\n" % struct.unpack("<Q", struct.pack("<d", F64_VAL))[0])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0, help="0 = otomatik bos port")
    ap.add_argument("--layout", default="/tmp/rsp_test.layout")
    ap.add_argument("--harness", default="", help="calistirilacak dogrulama programi (port arg ile)")
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(1)
    port = srv.getsockname()[1]

    write_layout(args.layout)
    print("[rsp_fixture] port=%d layout=%s" % (port, args.layout), flush=True)

    if not args.harness:
        # manuel mod: tek baglantiyi 60 sn servise goster
        srv.settimeout(60)
        try:
            conn, _ = srv.accept()
            RspServer(conn, build_memory()).run()
        except socket.timeout:
            pass
        return 0

    # harness'i port ile calistir; baglanti hazir
    code = 0
    try:
        proc = subprocess.Popen([args.harness, str(port)])
        conn, _ = srv.accept()
        server = RspServer(conn, build_memory())
        server.start()
        code = proc.wait(timeout=120)
        server.join(timeout=5)
        for c in server.log:
            print("[rsp_fixture] komut: %s" % (c if len(c) <= 72 else c[:72] + "..."), flush=True)
    finally:
        srv.close()
    return code

if __name__ == "__main__":
    sys.exit(main())
