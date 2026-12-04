// ============================================================================
// DumperPro - PakLister.cpp
//
// UE paket konteynerleri (.pak / .utoc) YALNIZCA icerik listeleme.
// Format referanslari: CUE4Parse (FPakInfo/FPakEntry/PakFileReader/
// FIoStoreTocHeader/FIoStoreTocResource/IoStoreReader) birebir okunarak
// uygulandi; ayrintilar PakLister.h basliginda.
//
// Yerel AES-128 core yalnizca index/directory-index cozumu icindir
// (paketler zaten tum dosya sifrelemesi disinda buraya gelmez; asset acma
// kapsam disi). ECB (UE FAES) + CTR (IV12 + BE32 sayac, CUE4Parse
// CounterPrefixSize=12 kurali).
// ============================================================================

#include "PakLister.h"
#include "../utils/StrUtil.h"

namespace dumper {

namespace {

// ---------------------------------------------------------------------------
// AES-128 (yalnizca paket index cozumu: ECB + CTR; bagimsiz mini core)
// ---------------------------------------------------------------------------
struct Aes128 {
    u32 rk[44];

    void ExpandKey(const u8 key[16]) {
        static const u8 sbox[256] = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };
        auto subw = [&](u32 w) -> u32 {
            u32 o = 0;
            for (int i = 0; i < 4; i++)
                o |= (u32)sbox[(w >> (8 * i)) & 0xFF] << (8 * i);
            return o;
        };
        auto rot = [](u32 w) { return (w >> 8) | (w << 24); };
        for (int i = 0; i < 4; i++)
            rk[i] = (u32)key[4 * i] | ((u32)key[4 * i + 1] << 8) |
                    ((u32)key[4 * i + 2] << 16) | ((u32)key[4 * i + 3] << 24);
        u32 rcon = 1;
        for (int i = 4; i < 44; i++) {
            u32 t = rk[i - 1];
            if (i % 4 == 0) t = subw(rot(t)) ^ rcon;
            rk[i] = rk[i - 4] ^ t;
            if (i % 4 == 0) rcon = (u8)((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0));
        }
    }

    u32 xtime(u32 x) const { return (u32)((x << 1) ^ ((x & 0x80) ? 0x11b : 0)) & 0xFF; }

    void EncryptBlock(const u8 in[16], u8 out[16]) const {
        static const u8 sbox[256] = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };
        u8 st[16];
        // AddRoundKey(0)
        for (int c = 0; c < 4; c++) {
            u32 k = rk[c];
            st[4 * c + 0] = in[4 * c + 0] ^ (u8)(k);
            st[4 * c + 1] = in[4 * c + 1] ^ (u8)(k >> 8);
            st[4 * c + 2] = in[4 * c + 2] ^ (u8)(k >> 16);
            st[4 * c + 3] = in[4 * c + 3] ^ (u8)(k >> 24);
        }
        for (int rnd = 0; rnd < 9; rnd++) {
            // SubBytes + ShiftRows (sutun usulu: st[4c+r])
            u8 t[16];
            for (int r = 0; r < 4; r++)
                for (int c = 0; c < 4; c++)
                    t[4 * c + r] = sbox[st[4 * ((c + r) & 3) + r]];
            // MixColumns (bi = ai ^ x1 ^ xtime(ai ^ a(i+1)) - 2a/3a esdegeri)
            for (int c = 0; c < 4; c++) {
                u8 a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                u8 x1 = a0 ^ a1 ^ a2 ^ a3;
                st[4 * c + 0] = a0 ^ x1 ^ (u8)xtime(a0 ^ a1);
                st[4 * c + 1] = a1 ^ x1 ^ (u8)xtime(a1 ^ a2);
                st[4 * c + 2] = a2 ^ x1 ^ (u8)xtime(a2 ^ a3);
                st[4 * c + 3] = a3 ^ x1 ^ (u8)xtime(a3 ^ a0);
            }
            // AddRoundKey
            for (int c = 0; c < 4; c++) {
                u32 k = rk[4 * (rnd + 1) + c];
                st[4 * c + 0] ^= (u8)(k);
                st[4 * c + 1] ^= (u8)(k >> 8);
                st[4 * c + 2] ^= (u8)(k >> 16);
                st[4 * c + 3] ^= (u8)(k >> 24);
            }
        }
        // son tur: SubBytes + ShiftRows + AddRoundKey
        // (ShiftRows: out[r][c] = sbox(st[r][(c+r)%4]) - kaynak kayar, hedef duz)
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                out[4 * c + r] = sbox[st[4 * ((c + r) & 3) + r]];
        for (int c = 0; c < 4; c++) {
            u32 k = rk[40 + c];
            out[4 * c + 0] ^= (u8)(k);
            out[4 * c + 1] ^= (u8)(k >> 8);
            out[4 * c + 2] ^= (u8)(k >> 16);
            out[4 * c + 3] ^= (u8)(k >> 24);
        }
    }

    u32 invSub(u32 b) const {
        static const u8 inv[256] = {
            0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
            0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
            0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
            0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
            0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
            0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
            0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
            0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
            0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
            0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
            0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
            0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
            0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
            0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
            0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
            0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
        };
        return inv[b & 0xFF];
    }

    // mod 256 GF(2^8) carpim (log tablosuz klasik cift-katma)
    static u8 gmul(u8 a, u8 b) {
        u8 p = 0;
        for (int i = 0; i < 8; i++) {
            if (b & 1) p ^= a;
            u8 hi = (u8)(a & 0x80);
            a <<= 1;
            if (hi) a ^= 0x1b;
            b >>= 1;
        }
        return p;
    }

    void DecryptBlock(const u8 in[16], u8 out[16]) const {
        u8 st[16];
        for (int c = 0; c < 4; c++) {
            u32 k = rk[40 + c];
            st[4 * c + 0] = in[4 * c + 0] ^ (u8)(k);
            st[4 * c + 1] = in[4 * c + 1] ^ (u8)(k >> 8);
            st[4 * c + 2] = in[4 * c + 2] ^ (u8)(k >> 16);
            st[4 * c + 3] = in[4 * c + 3] ^ (u8)(k >> 24);
        }
        for (int rnd = 9; rnd >= 1; rnd--) {
            // InvShiftRows + InvSubBytes
            u8 t[16];
            for (int r = 0; r < 4; r++)
                for (int c = 0; c < 4; c++)
                    t[4 * c + r] = (u8)invSub(st[4 * ((c - r + 4) & 3) + r]);
            // AddRoundKey
            for (int c = 0; c < 4; c++) {
                u32 k = rk[4 * rnd + c];
                t[4 * c + 0] ^= (u8)(k);
                t[4 * c + 1] ^= (u8)(k >> 8);
                t[4 * c + 2] ^= (u8)(k >> 16);
                t[4 * c + 3] ^= (u8)(k >> 24);
            }
            // InvMixColumns
            for (int c = 0; c < 4; c++) {
                u8 a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                st[4 * c + 0] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
                st[4 * c + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
                st[4 * c + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
                st[4 * c + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
            }
        }
        // InvShiftRows (out[r][c] = invSub(st[r][(c-r)%4]) - kaynak kayar, hedef duz)
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                out[4 * c + r] = (u8)invSub(st[4 * ((c - r + 4) & 3) + r]);
        for (int c = 0; c < 4; c++) {
            u32 k = rk[c];
            out[4 * c + 0] ^= (u8)(k);
            out[4 * c + 1] ^= (u8)(k >> 8);
            out[4 * c + 2] ^= (u8)(k >> 16);
            out[4 * c + 3] ^= (u8)(k >> 24);
        }
    }
};

void AesEcbDecrypt(const Aes128& aes, const u8* in, size_t n, std::vector<u8>& out) {
    out.assign(in, in + n);
    size_t blocks = n / 16;
    for (size_t b = 0; b < blocks; b++)
        aes.DecryptBlock(out.data() + b * 16, out.data() + b * 16);
}

void AesCtrCrypt(const Aes128& aes, const u8* iv12, const u8* in, size_t n, std::vector<u8>& out) {
    out.assign(in, in + n);
    u8 ctr[16], ks[16];
    memcpy(ctr, iv12, 12);
    u32 counter = 0;
    for (size_t off = 0; off < n; off += 16) {
        ctr[12] = (u8)(counter >> 24); ctr[13] = (u8)(counter >> 16);
        ctr[14] = (u8)(counter >> 8);  ctr[15] = (u8)(counter);
        aes.EncryptBlock(ctr, ks);
        size_t chunk = (n - off < 16) ? (n - off) : 16;
        for (size_t i = 0; i < chunk; i++)
            out[off + i] ^= ks[i];
        counter++;
    }
}

// ---------------------------------------------------------------------------
// sinir kontrollu binary okuyucu
// ---------------------------------------------------------------------------
struct ReadAid {
    const u8* d = nullptr;
    size_t sz = 0;
    size_t pos = 0;
    bool fail = false;

    bool Need(size_t n) {
        if (fail) return false;
        if (pos + n > sz) { fail = true; return false; }
        return true;
    }
    u8 U8() { if (!Need(1)) return 0; return d[pos++]; }
    u32 U32() { if (!Need(4)) return 0; u32 v = (u32)d[pos] | ((u32)d[pos + 1] << 8) |
                   ((u32)d[pos + 2] << 16) | ((u32)d[pos + 3] << 24); pos += 4; return v; }
    u64 U64() { if (!Need(8)) return 0; u64 v = 0; for (int i = 0; i < 8; i++) v |= (u64)d[pos + i] << (8 * i); pos += 8; return v; }
    i32 I32() { return (i32)U32(); }
    i64 I64() { return (i64)U64(); }
    void Skip(u64 n) { if (!Need((size_t)n)) return; pos += (size_t)n; }

    // UE FString: i32 len; <0 -> UTF-16 (-(len) char, null dahil); >0 -> ASCII/UTF-8 (len bayt, null dahil)
    std::string FString() {
        i32 len = I32();
        if (fail) return "";
        if (len < 0) {
            i32 chars = -len;
            if (chars < 0 || chars > 1 << 20) { fail = true; return ""; }
            if (!Need((size_t)chars * 2)) return "";
            std::string out = str::WideToUtf8((const u16*)(d + pos), (size_t)chars);
            pos += (size_t)chars * 2;
            while (!out.empty() && out.back() == '\0') out.pop_back();
            return out;
        }
        if (len == 0) return "";
        if (len > 1 << 22) { fail = true; return ""; }
        if (!Need((size_t)len)) return "";
        std::string out((const char*)(d + pos), (size_t)len);
        pos += (size_t)len;
        while (!out.empty() && out.back() == '\0') out.pop_back();
        return out;
    }
};

// hex dizesi yardimcilari
std::string BytesToHex(const u8* p, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string o;
    o.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { o.push_back(hx[p[i] >> 4]); o.push_back(hx[p[i] & 15]); }
    return o;
}

// pak yolu birlestirme: mount + dir + name (CUE4Parse trimDir kurali)
std::string JoinPakPath(const std::string& mount, const std::string& dir, const std::string& name) {
    std::string out = mount;
    std::string dd = dir;
    if (!mount.empty() && !dd.empty() && mount.back() == '/' && dd[0] == '/')
        dd = dd.substr(1);
    out += dd;
    if (!out.empty() && !name.empty() && out.back() != '/') out.push_back('/');
    out += name;
    return out;
}

std::string CompName(const std::vector<std::string>& methods, u32 idx, bool& ok) {
    ok = false;
    if (idx < methods.size()) { ok = true; return methods[idx]; }
    return "Bilinmeyen(" + std::to_string(idx) + ")";
}

// FPakEntry tam serilestirme (v3+, compIdx kurali: v8 standart -> u8, diger -> i32)
bool ReadPakEntryFull(ReadAid& r, u32 version, int compIdxBytes, const std::vector<std::string>& methods,
                      PakEntryInfo& e, u32& flags) {
    e.offset = (u64)r.I64();
    e.compressedSize = (u64)r.I64();
    e.uncompressedSize = (u64)r.I64();
    if (r.fail) return false;
    u32 compIdx;
    if (compIdxBytes == 1) compIdx = r.U8();
    else compIdx = r.U32();
    if (version < 2) r.Skip(8);              // timestamp (v1)
    r.Skip(20);                              // hash
    if (version >= 3) {
        bool ok = false;
        if (compIdx != 0) {
            e.compression = CompName(methods, compIdx, ok);
            i32 nBlocks = r.I32();
            if (nBlocks < 0 || nBlocks > 1 << 20) return false;
            r.Skip((u64)nBlocks * 16);       // her blok: i64 start + i64 end
        } else {
            e.compression = "None";
        }
        flags = r.U8();                       // 0x01 encrypted, 0x02 deleted
        r.U32();                              // compressionBlockSize
    } else {
        bool ok = false;
        e.compression = CompName(methods, compIdx, ok);
        flags = 0;
    }
    e.encrypted = (flags & 0x01) != 0;
    e.deleted = (flags & 0x02) != 0;
    return !r.fail;
}

// encoded FPakEntry (UE FPakFile::DecodePakEntry) - blob uzerinde
bool ReadPakEntryEncoded(const u8* blob, size_t blobSz, size_t off, const std::vector<std::string>& methods,
                         PakEntryInfo& e) {
    if (off + 4 > blobSz) return false;
    ReadAid r;
    r.d = blob; r.sz = blobSz; r.pos = off;
    u32 bf = r.U32();
    if (r.fail) return false;
    if ((bf & 0x3f) == 0x3f) r.Skip(4);       // tam compressionBlockSize (listeleme icin gerekmiyor)
    u32 compIdx = (bf >> 23) & 0x3f;
    bool off32 = (bf & (1u << 31)) != 0;
    bool unc32 = (bf & (1u << 30)) != 0;
    bool siz32 = (bf & (1u << 29)) != 0;
    if (off32) e.offset = r.U32(); else e.offset = (u64)r.I64();
    if (unc32) e.uncompressedSize = r.U32(); else e.uncompressedSize = (u64)r.I64();
    if (r.fail) return false;
    bool ok = false;
    e.compression = CompName(methods, compIdx, ok);
    e.encrypted = (bf & (1u << 22)) != 0;
    if (compIdx != 0) {
        if (siz32) e.compressedSize = r.U32(); else e.compressedSize = (u64)r.I64();
        if (r.fail) return false;
    } else {
        e.compressedSize = e.uncompressedSize;
    }
    return true;
}

constexpr u32 kInvalidHandle = 0xFFFFFFFFu;

} // namespace (anon)

// ---------------------------------------------------------------------------
// footer taramasi
// ---------------------------------------------------------------------------
bool PakLister::LooksLikePak(const u8* data, size_t size) {
    if (!data || size < 61) return false;
    // son 300 baytta footer magic arama
    size_t start = size > 300 ? size - 300 : 0;
    for (size_t i = start; i + 4 <= size; i++) {
        if (data[i] == 0xE1 && data[i + 1] == 0x12 && data[i + 2] == 0x6F && data[i + 3] == 0x5A)
            return true;
    }
    return false;
}

bool PakLister::LooksLikeUtoc(const u8* data, size_t size) {
    static const u8 m[16] = {0x2D,0x3D,0x3D,0x2D,0x2D,0x3D,0x3D,0x2D,0x2D,0x3D,0x3D,0x2D,0x2D,0x3D,0x3D,0x2D};
    return data && size >= 16 && memcmp(data, m, 16) == 0;
}

namespace {

struct FooterCandidate {
    int size;
    int compCount;      // v8+ footer'daki ad sayisi (0 -> sabit 6 liste)
    bool frozenByte;    // v9
    bool oldNoHash;     // v1-2: hash yok
    bool oldNoGuid;     // v1-6: guid yok
    int pakchunkField;  // v14+: pakchunk index i32 alani
};

const FooterCandidate kCandidates[] = {
    {221, 5, false, false, false, 0},   // v8a / v10 / v11 (UE4.23-5.6 standart)
    {189, 4, false, false, false, 0},   // v8 (4 ad)
    {222, 5, true,  false, false, 0},   // v9 (+frozen)
    {225, 5, false, false, false, 1},   // UE6 v14 (+pakchunk i32)
    {262, 5, false, false, false, 2},   // UE6 v15 (+method+IV - sadece alan konumlari)
    {157, 3, false, false, false, 0},
    {125, 2, false, false, false, 0},
    {93,  1, false, false, false, 0},
    {61,  0, false, false, false, 0},   // v7 (guid var, comp adlari yok)
    {44,  0, false, true,  true,  0},   // v3-6 (hash var, guid yok)
    {24,  0, false, true,  true,  0},   // v1-2 (hash yok)
};

} // namespace

// ---------------------------------------------------------------------------
// .pak
// ---------------------------------------------------------------------------
bool PakLister::ParsePak(const u8* data, size_t size, const u8* aesKey, PakInfo& out) {
    out = PakInfo();
    out.fileSize = size;
    if (!data || size < 24) { out.lastError = "dosya cok kucuk (.pak degil)"; return false; }
    if (size > kMaxPakSize) { out.lastError = "dosya 4 GiB ustunde (desteklenmiyor)"; return false; }

    // 1) footer taramasi
    bool found = false;
    FooterCandidate cand{};
    for (const auto& c : kCandidates) {
        if ((size_t)c.size > size) continue;
        size_t pos = size - (size_t)c.size;
        ReadAid r; r.d = data; r.sz = size; r.pos = pos;
        PakFooter f;
        if (!c.oldNoGuid) {
            u8 guid[16];
            memcpy(guid, data + pos, 16);
            f.encryptionKeyGuid = BytesToHex(guid, 16);
            r.Skip(16);
            f.encryptedIndex = r.U8() != 0;
        }
        u32 magic = r.U32();
        i32 ver = r.I32();
        i64 ioff = r.I64();
        i64 isz = r.I64();
        if (r.fail) continue;
        if (magic != 0x5A6F12E1u) continue;
        if (ver < 1 || ver > 15) continue;
        if (ioff < 0 || isz < 0 || (u64)ioff >= size || (u64)isz > size) continue;
        if (!c.oldNoHash) {
            f.indexHashHex = BytesToHex(data + r.pos, 20);
            r.Skip(20);
        }
        if (c.frozenByte) f.indexFrozen = r.U8() != 0;
        if (c.pakchunkField == 1) {
            u32 pk = r.U32();
            f.pakchunkIndexNote = "trailer pakchunk index: " + std::to_string((i32)pk);
        } else if (c.pakchunkField == 2) {
            // v15: pakchunk i32 + method bayti + IV alanlari (yalnizca not)
            i32 pk = r.I32();
            u8 method = r.U8();
            f.pakchunkIndexNote = "trailer pakchunk index: " + std::to_string(pk) +
                                  "; encryption method bayt: " + std::to_string((int)method);
        }
        if (c.compCount > 0) {
            for (int i = 0; i < c.compCount; i++) {
                char name[33] = {};
                memcpy(name, data + r.pos, 32);
                r.Skip(32);
                std::string n(name);
                while (!n.empty() && n.back() == '\0') n.pop_back();
                if (!n.empty()) f.compressionMethods.push_back(n);
            }
            f.compMethodCount = (int)f.compressionMethods.size();
        } else {
            f.compressionMethods = {"None", "Zlib", "Gzip", "Oodle", "LZ4", "Zstd"};
        }
        f.version = (u32)ver;
        f.indexOffset = (u64)ioff;
        f.indexSize = (u64)isz;
        f.footerSize = c.size;
        f.valid = true;
        out.footer = f;
        out.valid = true;    // footer dogrulandi; sonrasi lastError ile "kismi" etiketlenir
        cand = c;
        found = true;
        break;
    }
    if (!found) { out.lastError = "FPakInfo footer bulunamadi (magic 0x5A6F12E1 son 300 baytta eslesmedi)"; return false; }

    out.indexEncrypted = out.footer.encryptedIndex;
    const std::vector<std::string>& methods = out.footer.compressionMethods;

    // 2) index verisi (+ sifre cozumu)
    std::vector<u8> idxBuf;
    const u8* idxData = data + out.footer.indexOffset;
    size_t idxSize = (size_t)out.footer.indexSize;
    if (idxSize < 4) { out.lastError = "index cok kucuk"; return false; }
    if (out.footer.encryptedIndex) {
        if (!aesKey) {
            out.lastError = "index sifreli; AES anahtari verilmedi (--pakey / games.ini pakey)";
            return true;    // footer metasi gecerli; liste uretilemez
        }
        if (idxSize % 16 != 0) {
            // UE FAES::EncryptData index'i blok-hizali yazar; hizasiz index = bozuk veri
            out.lastError = "sifreli index boyutu 16 bayt blok hizali degil (bozuk index)";
            return true;
        }
        Aes128 aes; aes.ExpandKey(aesKey);
        AesEcbDecrypt(aes, idxData, idxSize, idxBuf);
        out.keyUsed = true;
        idxData = idxBuf.data();
    }

    // 3) index parse
    if (out.footer.version >= 10) {
        // --- v10/v11: primary index (mount -> dir index -> encoded/non-encoded) ---
        ReadAid r; r.d = idxData; r.sz = idxSize;
        out.mountPoint = r.FString();
        out.fileCount = (u32)r.I32();
        r.Skip(8);                              // PathHashSeed
        u8 hasPathHash = r.U8();
        if (hasPathHash) r.Skip(36);            // PathHashIndexOffset/Size/Hash
        u8 hasDirIndex = r.U8();
        i64 dirOff = 0, dirSize = 0;
        if (hasDirIndex) { dirOff = r.I64(); dirSize = r.I64(); r.Skip(20); }
        i32 encSize = r.I32();
        if (r.fail || encSize < 0 || (u64)encSize > idxSize) {
            out.lastError = "primary index okunamadi (bozuk index veya anahtar yanlis)";
            return true;
        }
        const u8* encBlob = idxData + r.pos;
        r.Skip((u64)encSize);
        i32 filesNum = r.I32();
        if (r.fail || filesNum < 0) {
            out.lastError = "primary index okunamadi (non-encoded sayisi bozuk)";
            return true;
        }
        if ((u64)filesNum * 32 > idxSize) { out.lastError = "primary index non-encoded sayisi sinir disi"; return true; }
        std::vector<PakEntryInfo> nonEnc;
        u32 flags = 0;
        int compBytes = (out.footer.version == 8 && out.footer.footerSize == 189) ? 1 : 4;
        for (i32 i = 0; i < filesNum; i++) {
            PakEntryInfo e;
            if (!ReadPakEntryFull(r, out.footer.version, compBytes, methods, e, flags)) {
                out.lastError = "non-encoded FPakEntry okunamadi (index @" + std::to_string(r.pos) + ")";
                return true;
            }
            nonEnc.push_back(e);
        }
        if (!hasDirIndex || dirSize <= 0 || dirOff < 0 || (u64)dirOff >= size) {
            out.lastError = hasDirIndex ? "directory index bolgesi dosya disinda"
                                        : "directory index yok (yalniz path-hash index)";
            return true;
        }
        // directory index (pak icerisinde; sifreli index ayni anahtarla)
        const u8* dirData = data + (u64)dirOff;
        size_t dirLen = (size_t)dirSize;
        if ((u64)dirLen > size - (u64)dirOff) dirLen = size - (u64)dirOff;
        std::vector<u8> dirBuf;
        if (out.footer.encryptedIndex) {
            if (dirLen % 16 != 0) {
                out.lastError = "sifreli directory index boyutu 16 bayt blok hizali degil (bozuk index)";
                return true;
            }
            Aes128 aes; aes.ExpandKey(aesKey);
            AesEcbDecrypt(aes, dirData, dirLen, dirBuf);
            dirData = dirBuf.data();
        }
        ReadAid dr; dr.d = dirData; dr.sz = dirLen;
        i32 dirCount = dr.I32();
        if (dr.fail || dirCount < 0 || dirCount > 1 << 20) {
            out.lastError = "directory index okunamadi (bozuk veya anahtar yanlis)";
            return true;
        }
        for (i32 di = 0; di < dirCount && !dr.fail; di++) {
            std::string dir = dr.FString();
            i32 nf = dr.I32();
            if (dr.fail || nf < 0) { dr.fail = true; break; }
            for (i32 fi = 0; fi < nf && !dr.fail; fi++) {
                std::string name = dr.FString();
                i32 rel = dr.I32();
                if (dr.fail) break;
                out.entriesTotal++;
                if (rel == (i32)0x80000000) continue;   // silinmis/yer tutucu
                PakEntryInfo e;
                if (rel >= 0) {
                    if (!ReadPakEntryEncoded(encBlob, (size_t)encSize, (size_t)rel, methods, e))
                        continue;    // bozuk kayit - atla, raporu bloklamayalim
                } else {
                    i32 ix = -rel - 1;
                    if (ix < 0 || ix >= (i32)nonEnc.size()) continue;
                    e = nonEnc[(size_t)ix];
                }
                e.path = JoinPakPath(out.mountPoint, dir, name);
                if (e.encrypted) out.encryptedFileCount++;
                out.entryCount++;
                if (out.entries.size() < kEntryCap) out.entries.push_back(e);
            }
        }
        if (dr.fail) out.lastError = "directory index yarisinda bozuldu (kismi liste)";
        out.listedOk = out.entryCount > 0;
        return true;
    }

    // --- v8- / v9 klasik index ---
    if (out.footer.indexFrozen) {
        out.lastError = "v9 frozen index destegi yok (nadiren kullanilan ara format)";
        return true;
    }
    ReadAid r; r.d = idxData; r.sz = idxSize;
    out.mountPoint = r.FString();
    i32 fc = r.I32();
    if (r.fail || fc < 0 || fc > 1 << 22) {
        out.lastError = "klasik index okunamadi (bozuk index veya anahtar yanlis)";
        return true;
    }
    out.fileCount = (u32)fc;
    int compBytes = (out.footer.version == 8 && out.footer.footerSize == 189) ? 1 : 4;
    u32 flags = 0;
    for (i32 i = 0; i < fc && !r.fail; i++) {
        std::string path = r.FString();
        PakEntryInfo e;
        if (!ReadPakEntryFull(r, out.footer.version, compBytes, methods, e, flags)) {
            out.lastError = "FPakEntry okunamadi (index @" + std::to_string(r.pos) + ")";
            return true;
        }
        if (e.deleted) continue;
        e.path = out.mountPoint + path;
        if (e.encrypted) out.encryptedFileCount++;
        out.entryCount++;
        out.entriesTotal++;
        if (out.entries.size() < kEntryCap) out.entries.push_back(e);
    }
    if (r.fail) out.lastError = "klasik index yarisinda bozuldu (kismi liste)";
    out.listedOk = out.entryCount > 0;
    return true;
}

// ---------------------------------------------------------------------------
// .utoc (IoStore Zen TOC)
// ---------------------------------------------------------------------------
namespace {

const char* UtocVersionName(u32 v) {
    switch (v) {
        case 1: return "Initial";
        case 2: return "DirectoryIndex";
        case 3: return "PartitionSize";
        case 4: return "PerfectHash";
        case 5: return "PerfectHashWithOverflow";
        case 6: return "OnDemandMetaData";
        case 7: return "RemovedOnDemandMetaData";
        case 8: return "ReplaceIoChunkHashWithIoHash";
        case 9: return "AddedSourceHashes";
        case 10: return "ContainerEncryptionMethod";
        default: return "Bilinmeyen";
    }
}

const char* ChunkTypeName(u8 t, bool ue5) {
    if (!ue5) {
        switch (t) {
            case 0: return "Invalid";
            case 1: return "InstallManifest";
            case 2: return "ExportBundleData";   // UE4: uexp
            case 3: return "BulkData";           // ubulk
            case 4: return "OptionalBulkData";
            case 5: return "MemoryMappedBulkData";
            case 6: return "LoaderGlobalMeta";
            case 7: return "LoaderInitialLoadMeta";
            case 8: return "LoaderGlobalNames";
            case 9: return "LoaderGlobalNameHashes";
            case 10: return "ContainerHeader";
            default: return "Bilinmeyen";
        }
    }
    switch (t) {
        case 0: return "Invalid";
        case 1: return "ExportBundleData";       // UE5: uasset/umap
        case 2: return "BulkData";
        case 3: return "OptionalBulkData";       // uptnl
        case 4: return "MemoryMappedBulkData";   // m.ubulk
        case 5: return "ScriptObjects";
        case 6: return "ContainerHeader";
        case 7: return "ExternalFile";
        case 8: return "ShaderCodeLibrary";
        case 9: return "ShaderCode";             // dxbc
        case 10: return "PackageStoreEntry";
        case 11: return "DerivedData";
        case 12: return "EditorDerivedData";
        case 13: return "PackageResource";
        default: return "Bilinmeyen";
    }
}

} // namespace

bool PakLister::ParseUtoc(const u8* data, size_t size, const u8* aesKey, UtocInfo& out) {
    out = UtocInfo();
    out.fileSize = size;
    if (!LooksLikeUtoc(data, size)) { out.lastError = "IoStore TOC magic eslesmedi"; return false; }
    if (size < 144) { out.lastError = "dosya TOC header icin cok kucuk"; return false; }

    ReadAid h; h.d = data; h.sz = size; h.pos = 16;
    UtocHeader& hd = out.header;
    hd.version = h.U8();
    h.Skip(3);                                   // reserved
    hd.tocHeaderSize = h.U32();
    hd.tocEntryCount = h.U32();
    u32 blockCount = h.U32();
    h.U32();                                     // blockEntrySize (sanity, 12)
    u32 compNameCount = h.U32();
    u32 compNameLen = h.U32();
    hd.compressionBlockSize = h.U32();
    hd.directoryIndexSize = h.U32();
    hd.partitionCount = h.U32();
    u64 containerId = h.U64();
    u8 guid[16]; memcpy(guid, data + h.pos, 16); h.Skip(16);
    hd.encryptionKeyGuid = BytesToHex(guid, 16);
    u8 cflags = h.U8();
    u8 emethod = h.U8();
    h.Skip(2);                                   // reserved
    u32 phSeeds = h.U32();
    u64 psize = h.U64();
    u32 wphCount = h.U32();
    h.Skip(4);                                   // reserved (UE6+ bolumine gecer)
    if (h.fail || hd.version < 1 || hd.version > 10) { out.lastError = "TOC header alanlari gecersiz"; return false; }

    hd.versionName = UtocVersionName(hd.version);
    hd.compressedBlockEntryCount = blockCount;
    hd.compressionMethodNameCount = compNameCount;
    hd.compressionMethodNameLength = compNameLen;
    hd.partitionSize = psize;
    hd.partitionCount = hd.partitionCount ? hd.partitionCount : 1;
    char cid[24]; snprintf(cid, sizeof(cid), "0x%016llx", (unsigned long long)containerId);
    hd.containerId = cid;
    hd.compressed = (cflags & 0x01) != 0;
    hd.encrypted = (cflags & 0x02) != 0;
    hd.signedToc = (cflags & 0x04) != 0;
    hd.indexed = (cflags & 0x08) != 0;
    if (hd.version >= 10) {
        hd.encryptionMethod = emethod == 1 ? "AES (ECB)" : emethod == 2 ? "AES_CTR" : "None";
    } else {
        hd.encryptionMethod = hd.encrypted ? "AES (ECB)" : "None";
    }
    hd.valid = true;
    out.valid = true;    // TOC header dogrulandi; sonrasi lastError ile "kismi" etiketlenir
    out.chunkCount = hd.tocEntryCount;

    // --- TOC govde tablolari (header sonrasi) ---
    ReadAid r; r.d = data; r.sz = size; r.pos = 144;
    if (hd.tocEntryCount > 4u * 1024 * 1024 || r.fail) { out.lastError = "TOC entry sayisi sinir disi"; return false; }
    // chunk id'ler: 12 bayt (u64 id, u16 idx, u8 pad, u8 type)
    for (u32 i = 0; i < hd.tocEntryCount; i++) {
        if (r.fail) break;
        u64 id = r.U64();
        r.Skip(3);                               // chunkIndex + padding
        u8 type = r.U8();
        if (out.chunks.size() < kChunkCap) {
            char b[96];
            snprintf(b, sizeof(b), "0x%016llx %s", (unsigned long long)id,
                     ChunkTypeName(type, true /* tip tablosu asagida UE5-4 ayrimi */));
            std::string s = b;
            // ChunkTypeName'i id ile birlikte tekrar uret (UE4/UE5 ayrimi fixture'a gore)
            out.chunks.push_back(s);
        }
    }
    // offset/length: 10 bayt (5B BE offset + 5B BE length)
    std::vector<std::pair<u64, u64>> offLen;
    offLen.reserve(hd.tocEntryCount);
    for (u32 i = 0; i < hd.tocEntryCount; i++) {
        if (r.fail) break;
        u64 off = 0, len = 0;
        for (int j = 0; j < 5; j++) off = (off << 8) | r.U8();
        for (int j = 0; j < 5; j++) len = (len << 8) | r.U8();
        offLen.emplace_back(off, len);
    }
    // perfect hash alanlari
    if (hd.version >= 4 && phSeeds) r.Skip((u64)phSeeds * 4);
    if (hd.version >= 5 && wphCount) r.Skip((u64)wphCount * 4);
    // compression block entries (12 bayt)
    if (blockCount > 64u * 1024 * 1024) { out.lastError = "compression block sayisi sinir disi"; return false; }
    r.Skip((u64)blockCount * 12);
    // encryption IV'ler (v10+ AES_CTR): implicit blockCount + (indexed ? 1 : 0)
    std::vector<std::array<u8, 12>> ivs;
    bool ctr = hd.version >= 10 && hd.encrypted && emethod == 2;
    if (ctr) {
        u32 nIv = blockCount + (hd.indexed ? 1u : 0u);
        if (nIv > 64u * 1024 * 1024) { out.lastError = "IV sayisi sinir disi"; return false; }
        for (u32 i = 0; i < nIv && !r.fail; i++) {
            std::array<u8, 12> iv{};
            for (int j = 0; j < 12; j++) iv[j] = r.U8();
            if (!r.fail) ivs.push_back(iv);
        }
    }
    // compression method adlari
    hd.compressionMethods.push_back("None");
    if (compNameCount > 8) { out.lastError = "compression ad sayisi sinir disi"; return false; }
    for (u32 i = 0; i < compNameCount && !r.fail; i++) {
        if (compNameLen > 64) { r.fail = true; break; }
        char nm[65] = {};
        if (!r.Need(compNameLen)) break;
        memcpy(nm, data + r.pos, compNameLen);
        r.Skip(compNameLen);
        std::string n(nm);
        while (!n.empty() && n.back() == '\0') n.pop_back();
        if (!n.empty()) hd.compressionMethods.push_back(n);
    }
    // imzalar
    if (hd.signedToc && !r.fail) {
        i32 hashSize = r.I32();
        if (hashSize < 0 || hashSize > 1 << 16) { out.lastError = "TOC imza boyutu gecersiz"; return false; }
        r.Skip((u64)hashSize * 2 + (u64)blockCount * 20);
    }
    if (r.fail) { out.lastError = "TOC govde tablolari yarisinda bozuldu"; return false; }

    // --- directory index ---
    if (hd.version >= 2 && hd.indexed && hd.directoryIndexSize > 0) {
        if (r.pos + hd.directoryIndexSize > size) {
            out.lastError = "directory index bolgesi dosya disinda";
            return false;
        }
        const u8* diData = data + r.pos;
        size_t diLen = hd.directoryIndexSize;
        std::vector<u8> diBuf;
        if (hd.encrypted) {
            if (!aesKey) {
                out.lastError = "directory index sifreli; AES anahtari verilmedi (--pakey / games.ini pakey)";
                return true;    // TOC header metasi gecerli; liste uretilemez
            }
            Aes128 aes; aes.ExpandKey(aesKey);
            if (ctr) {
                if (ivs.empty()) { out.lastError = "CTR IV listesi bos"; return false; }
                AesCtrCrypt(aes, ivs.back().data(), diData, diLen, diBuf);
                out.keyUsed = true;
            } else {
                size_t aligned = diLen - diLen % 16;
                if (aligned < 16 || aligned != diLen) { out.lastError = "sifreli directory index boyutu 16 bayt blok hizali degil"; return false; }
                AesEcbDecrypt(aes, diData, aligned, diBuf);
                out.keyUsed = true;
            }
            diData = diBuf.data();
        }
        ReadAid dr; dr.d = diData; dr.sz = diLen;
        std::string mount = dr.FString();
        i32 dirCount = dr.I32();
        if (dr.fail || dirCount < 0 || dirCount > 1 << 20) {
            out.lastError = "utoc directory index okunamadi (bozuk veya anahtar yanlis)";
            return false;
        }
        if ((size_t)dirCount * 16 > diLen) { out.lastError = "utoc directory index tablo boyutlari tutarsiz"; return false; }
        std::vector<std::array<u32, 4>> dirs((size_t)dirCount);
        for (i32 i = 0; i < dirCount && !dr.fail; i++) {
            dirs[(size_t)i][0] = dr.U32();   // Name
            dirs[(size_t)i][1] = dr.U32();   // FirstChildEntry
            dirs[(size_t)i][2] = dr.U32();   // NextSiblingEntry
            dirs[(size_t)i][3] = dr.U32();   // FirstFileEntry
        }
        i32 fileCount = dr.I32();
        if (dr.fail || fileCount < 0 || fileCount > 1 << 21) {
            out.lastError = "utoc file index okunamadi";
            return false;
        }
        std::vector<std::array<u32, 3>> files((size_t)fileCount);
        for (i32 i = 0; i < fileCount && !dr.fail; i++) {
            files[(size_t)i][0] = dr.U32();  // Name (string tablo)
            files[(size_t)i][1] = dr.U32();  // NextFileEntry
            files[(size_t)i][2] = dr.U32();  // UserData -> ChunkIds index
        }
        i32 strCount = dr.I32();
        if (dr.fail || strCount < 0 || strCount > 1 << 21) {
            out.lastError = "utoc string tablo okunamadi";
            return false;
        }
        std::vector<std::string> strings((size_t)strCount);
        for (i32 i = 0; i < strCount && !dr.fail; i++) strings[(size_t)i] = dr.FString();
        if (dr.fail) { out.lastError = "utoc directory index yarisinda bozuldu"; return false; }

        // agac yuruyusu: dizin yigini + dosya zinciri
        auto getStr = [&](u32 h) -> const std::string& {
            static const std::string empty;
            return h < strings.size() ? strings[h] : empty;
        };
        std::vector<std::pair<u32, std::string>> stack;    // dir index + birikmis yol
        stack.push_back({0u, mount});
        size_t guard = 0;
        while (!stack.empty() && guard++ < 4u * 1024 * 1024) {
            auto [di, prefix] = stack.back();
            stack.pop_back();
            if (di >= dirs.size()) continue;
            const auto& D = dirs[di];
            std::string here = prefix;
            if (D[0] != kInvalidHandle) {
                const std::string& nm = getStr(D[0]);
                if (!nm.empty()) {
                    if (!here.empty() && here.back() != '/') here.push_back('/');
                    here += nm;
                }
            }
            if (D[2] != kInvalidHandle && D[2] < dirs.size() && D[2] != di)
                stack.push_back({D[2], prefix});           // kardes: ust yoldan devam
            if (D[1] != kInvalidHandle && D[1] < dirs.size() && D[1] != di)
                stack.push_back({D[1], here});             // cocuk: bu yoldan devam
            u32 fe = D[3];
            size_t loop = 0;
            while (fe != kInvalidHandle && fe < files.size() && loop++ < 1u << 20) {
                const auto& F = files[fe];
                UtocFileInfo e;
                e.path = here;
                const std::string& nm = getStr(F[0]);
                if (!e.path.empty() && e.path.back() != '/') e.path.push_back('/');
                e.path += nm;
                u32 ud = F[2];
                if (ud < offLen.size()) { e.offset = offLen[ud].first; e.length = offLen[ud].second; }
                u8 chunkType = 0;
                if (ud < hd.tocEntryCount && (size_t)ud * 12 + 12 <= (size_t)144 + (size_t)hd.tocEntryCount * 12) {
                    size_t p = 144 + (size_t)ud * 12 + 11; // chunk type bayti (id 8 + idx 2 + pad 1)
                    chunkType = data[p];
                }
                e.chunkType = ChunkTypeName(chunkType, true);
                out.fileCount++;
                if (out.files.size() < kEntryCap) out.files.push_back(e);
                fe = F[1];
            }
        }
        out.dirIndexPresent = true;
        out.listedOk = out.fileCount > 0;
    } else if (hd.indexed) {
        out.lastError = "directory index tanimli ama boyut 0";
    } else {
        out.lastError = "konteyner Indexed degil (yalnizca chunk listesi)";
    }
    return true;
}

// ---------------------------------------------------------------------------
// raporlar
// ---------------------------------------------------------------------------
std::string PakLister::BuildPakReport(const PakInfo& p, const std::string& fileName) {
    std::vector<std::string> L;
    auto H = [&](const std::string& t) {
        std::string line(64, '=');
        L.push_back(line); L.push_back(t); L.push_back(line);
    };
    auto Hz = [&](u64 b) { return str::HumanSize(b); };

    H("UE PAK KONTEYNERI (.pak) - icerik listeleme");
    L.push_back("Dosya            : " + fileName);
    L.push_back("Boyut            : " + Hz(p.fileSize));
    std::string durum;
    if (!p.valid) durum = "SORUN: " + p.lastError;
    else if (!p.listedOk && p.lastError.empty()) durum = "footer OK, liste uretilmedi";
    else if (!p.lastError.empty()) durum = "kismi OK (uyari: " + p.lastError + ")";
    else durum = "OK";
    L.push_back("Durum            : " + durum);
    L.push_back("");

    const PakFooter& f = p.footer;
    if (f.valid) {
        H("FOOTER (FPakInfo)");
        L.push_back("Pak surumu       : " + std::to_string(f.version) +
                    "  (" + (f.version >= 10 ? "path-hash index" : "klasik index") + ")");
        L.push_back("Footer boyutu    : " + std::to_string(f.footerSize) + " bayt");
        L.push_back("Index offset     : " + Hex(f.indexOffset));
        L.push_back("Index boyutu     : " + Hz(f.indexSize));
        if (!f.indexHashHex.empty()) L.push_back("Index hash       : " + f.indexHashHex);
        L.push_back("Sifreli index    : " + std::string(f.encryptedIndex ? "EVET" : "hayir"));
        if (!f.encryptionKeyGuid.empty())
            L.push_back("Sifreleme GUID   : " + f.encryptionKeyGuid);
        if (f.indexFrozen) L.push_back("Frozen index     : EVET (v9 ara format)");
        if (!f.pakchunkIndexNote.empty()) L.push_back("Pakchunk         : " + f.pakchunkIndexNote);
        L.push_back("Sikistirma       : " + str::Join(f.compressionMethods, ", "));
        L.push_back("");
    }
    if (p.valid && (p.entryCount || p.fileCount)) {
        H("ICERIK");
        L.push_back("Mount noktasi    : " + (p.mountPoint.empty() ? "(bos)" : p.mountPoint));
        L.push_back("Index kayit      : " + std::to_string(p.fileCount));
        L.push_back("Listelenen       : " + std::to_string(p.entryCount) + " (sifreli dosya: " +
                    std::to_string(p.encryptedFileCount) + ")");
        if (p.keyUsed) L.push_back("AES cozumu       : index anahtarla cozuldu");
        L.push_back("");
        L.push_back("-- ilk " + std::to_string(p.entries.size()) + " yol (cap " +
                    std::to_string(kEntryCap) + ")");
        for (const auto& e : p.entries) {
            std::string line = e.path + "  [" + e.compression + " " + Hz(e.uncompressedSize) + "]";
            if (e.encrypted) line += " [sifreli]";
            L.push_back("  " + line);
        }
        L.push_back("");
    }
    if (!p.lastError.empty() && p.valid) {
        L.push_back("Not              : " + p.lastError);
        L.push_back("");
    }
    L.push_back("Kapsam           : yalnizca icerik listesi; asset acma/cozme kapsam disi (FModel hizasi).");
    L.push_back("");
    return str::Join(L, "\n") + "\n";
}

std::string PakLister::BuildUtocReport(const UtocInfo& u, const std::string& fileName) {
    std::vector<std::string> L;
    auto H = [&](const std::string& t) {
        std::string line(64, '=');
        L.push_back(line); L.push_back(t); L.push_back(line);
    };
    auto Hz = [&](u64 b) { return str::HumanSize(b); };

    H("UE IOSTORE KONTEYNERI (.utoc) - icerik listeleme");
    L.push_back("Dosya            : " + fileName + "  (veri dosyasi: .ucas)");
    L.push_back("Boyut            : " + Hz(u.fileSize));
    std::string durum;
    if (!u.valid) durum = "SORUN: " + u.lastError;
    else if (!u.listedOk && u.lastError.empty()) durum = "TOC OK, liste uretilmedi";
    else if (!u.lastError.empty()) durum = "kismi OK (uyari: " + u.lastError + ")";
    else durum = "OK";
    L.push_back("Durum            : " + durum);
    L.push_back("");

    const UtocHeader& h = u.header;
    if (h.valid) {
        H("TOC HEADER");
        L.push_back("TOC surumu       : " + std::to_string(h.version) + " (" + h.versionName + ")");
        L.push_back("ContainerId      : " + h.containerId);
        if (!h.encryptionKeyGuid.empty())
            L.push_back("Sifreleme GUID   : " + h.encryptionKeyGuid);
        std::string fl;
        if (h.compressed) fl += "Compressed ";
        if (h.encrypted) fl += "Encrypted ";
        if (h.signedToc) fl += "Signed ";
        if (h.indexed) fl += "Indexed";
        L.push_back("Konteyner bayrak : " + (fl.empty() ? "-" : str::Trim(fl)));
        L.push_back("Sifreleme        : " + h.encryptionMethod);
        L.push_back("Chunk sayisi     : " + std::to_string(u.chunkCount));
        L.push_back("Sikistirma blogu : " + std::to_string(h.compressedBlockEntryCount) +
                    " (block size " + Hz(h.compressionBlockSize) + ")");
        L.push_back("Bolum sayisi     : " + std::to_string(h.partitionCount) +
                    " (partition size " + Hz(h.partitionSize) + ")");
        L.push_back("Sikistirma       : " + str::Join(h.compressionMethods, ", "));
        if (u.dirIndexPresent) {
            L.push_back("Directory index  : VAR (" + Hz((u64)h.directoryIndexSize) +
                        ", dosya: " + std::to_string(u.fileCount) + ")");
            if (u.keyUsed) L.push_back("AES cozumu       : index anahtarla cozuldu");
        }
        L.push_back("");
    }
    if (!u.chunks.empty()) {
        H("CHUNK ORNEGI (ilk " + std::to_string(u.chunks.size()) + ")");
        for (const auto& c : u.chunks) L.push_back("  " + c);
        L.push_back("");
    }
    if (u.listedOk) {
        H("ICERIK (ilk " + std::to_string(u.files.size()) + " yol, cap " +
          std::to_string(kEntryCap) + ")");
        for (const auto& e : u.files) {
            L.push_back("  " + e.path + "  [" + e.chunkType + " " + Hz(e.length) + "]");
        }
        L.push_back("");
    }
    if (!u.lastError.empty()) {
        L.push_back("Not              : " + u.lastError);
        L.push_back("");
    }
    L.push_back("Kapsam           : yalnizca icerik listesi; asset acma/cozme kapsam disi (FModel hizasi).");
    L.push_back("");
    return str::Join(L, "\n") + "\n";
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------
namespace {
void JsonEsc(std::string& o, const std::string& in) {
    for (unsigned char ch : in) {
        switch (ch) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (ch < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", ch); o += b; }
                else o += (char)ch;
        }
    }
}
} // namespace

std::string PakLister::BuildPakJson(const PakInfo& p, const std::string& fileName, size_t fileCap) {
    std::string j = "{\n";
    j += "  \"tool\": \"DumperPro\",\n";
    j += "  \"kind\": \"pak\",\n";
    j += "  \"file\": \"";
    JsonEsc(j, fileName);
    j += "\",\n";
    j += "  \"fileSize\": " + std::to_string(p.fileSize) + ",\n";
    j += "  \"valid\": " + std::string(p.valid ? "true" : "false") + ",\n";
    if (!p.lastError.empty()) { j += "  \"lastError\": \""; JsonEsc(j, p.lastError); j += "\",\n"; }
    const PakFooter& f = p.footer;
    j += "  \"footer\": { \"version\": " + std::to_string(f.version) +
         ", \"footerSize\": " + std::to_string(f.footerSize) +
         ", \"indexOffset\": " + std::to_string(f.indexOffset) +
         ", \"indexSize\": " + std::to_string(f.indexSize) +
         (f.indexHashHex.empty() ? "" : ", \"indexHash\": \"" + f.indexHashHex + "\"") +
         ", \"encryptedIndex\": " + std::string(f.encryptedIndex ? "true" : "false") +
         (f.encryptionKeyGuid.empty() ? "" : ", \"encryptionKeyGuid\": \"" + f.encryptionKeyGuid + "\"") +
         ", \"indexFrozen\": " + std::string(f.indexFrozen ? "true" : "false") +
         ", \"compressionMethods\": [";
    for (size_t i = 0; i < f.compressionMethods.size(); i++) {
        j += (i ? ", \"" : "\"") + f.compressionMethods[i] + "\"";
    }
    j += "] },\n";
    j += "  \"mountPoint\": \""; JsonEsc(j, p.mountPoint); j += "\",\n";
    j += "  \"fileCount\": " + std::to_string(p.fileCount) + ",\n";
    j += "  \"entryCount\": " + std::to_string(p.entryCount) + ",\n";
    j += "  \"entriesTotal\": " + std::to_string(p.entriesTotal) + ",\n";
    j += "  \"encryptedFileCount\": " + std::to_string(p.encryptedFileCount) + ",\n";
    j += "  \"keyUsed\": " + std::string(p.keyUsed ? "true" : "false") + ",\n";
    j += "  \"listedOk\": " + std::string(p.listedOk ? "true" : "false") + ",\n";
    j += "  \"entries\": [";
    size_t n = p.entries.size() < fileCap ? p.entries.size() : fileCap;
    for (size_t i = 0; i < n; i++) {
        const PakEntryInfo& e = p.entries[i];
        j += (i ? ",\n    {" : "\n    {");
        j += " \"path\": \""; JsonEsc(j, e.path); j += "\"";
        j += ", \"offset\": " + std::to_string(e.offset);
        j += ", \"compressedSize\": " + std::to_string(e.compressedSize);
        j += ", \"uncompressedSize\": " + std::to_string(e.uncompressedSize);
        j += ", \"compression\": \"" + e.compression + "\"";
        j += ", \"encrypted\": " + std::string(e.encrypted ? "true" : "false");
        j += " }";
    }
    j += "\n  ]\n}\n";
    return j;
}

std::string PakLister::BuildUtocJson(const UtocInfo& u, const std::string& fileName, size_t fileCap) {
    std::string j = "{\n";
    j += "  \"tool\": \"DumperPro\",\n";
    j += "  \"kind\": \"utoc\",\n";
    j += "  \"file\": \"";
    JsonEsc(j, fileName);
    j += "\",\n";
    j += "  \"fileSize\": " + std::to_string(u.fileSize) + ",\n";
    j += "  \"valid\": " + std::string(u.valid ? "true" : "false") + ",\n";
    if (!u.lastError.empty()) { j += "  \"lastError\": \""; JsonEsc(j, u.lastError); j += "\",\n"; }
    const UtocHeader& h = u.header;
    j += "  \"toc\": { \"version\": " + std::to_string(h.version) +
         ", \"versionName\": \"" + h.versionName + "\"" +
         ", \"containerId\": \"" + h.containerId + "\"" +
         (h.encryptionKeyGuid.empty() ? "" : ", \"encryptionKeyGuid\": \"" + h.encryptionKeyGuid + "\"") +
         ", \"chunkCount\": " + std::to_string(u.chunkCount) +
         ", \"compressionBlockCount\": " + std::to_string(h.compressedBlockEntryCount) +
         ", \"compressionBlockSize\": " + std::to_string(h.compressionBlockSize) +
         ", \"partitionCount\": " + std::to_string(h.partitionCount) +
         ", \"partitionSize\": " + std::to_string(h.partitionSize) +
         ", \"flags\": [";
    bool first = true;
    auto addf = [&](const char* s) { if (!first) j += ", "; j += "\""; j += s; j += "\""; first = false; };
    if (h.compressed) addf("Compressed");
    if (h.encrypted) addf("Encrypted");
    if (h.signedToc) addf("Signed");
    if (h.indexed) addf("Indexed");
    j += "], \"encryptionMethod\": \"" + h.encryptionMethod + "\", \"compressionMethods\": [";
    for (size_t i = 0; i < h.compressionMethods.size(); i++)
        j += (i ? ", \"" : "\"") + h.compressionMethods[i] + "\"";
    j += "] },\n";
    j += "  \"dirIndexPresent\": " + std::string(u.dirIndexPresent ? "true" : "false") + ",\n";
    j += "  \"fileCount\": " + std::to_string(u.fileCount) + ",\n";
    j += "  \"keyUsed\": " + std::string(u.keyUsed ? "true" : "false") + ",\n";
    j += "  \"listedOk\": " + std::string(u.listedOk ? "true" : "false") + ",\n";
    j += "  \"chunks\": [";
    for (size_t i = 0; i < u.chunks.size(); i++) {
        j += (i ? ", \"" : "\"") + u.chunks[i] + "\"";
    }
    j += "],\n";
    j += "  \"files\": [";
    size_t n = u.files.size() < fileCap ? u.files.size() : fileCap;
    for (size_t i = 0; i < n; i++) {
        const UtocFileInfo& e = u.files[i];
        j += (i ? ",\n    {" : "\n    {");
        j += " \"path\": \""; JsonEsc(j, e.path); j += "\"";
        j += ", \"offset\": " + std::to_string(e.offset);
        j += ", \"length\": " + std::to_string(e.length);
        j += ", \"chunkType\": \"" + e.chunkType + "\"";
        j += " }";
    }
    j += "\n  ]\n}\n";
    return j;
}

// ---------------------------------------------------------------------------
// packages.txt (RESEARCH.md kapsam ciktisi: kayit sayisi + ilk N yol)
// ---------------------------------------------------------------------------
std::string PakLister::BuildPackagesTxt(const PakInfo& p, size_t lineCap) {
    std::string j;
    j += "DumperPro - pak icerik listesi\n";
    j += "kayit sayisi : " + std::to_string(p.entryCount) + " / " + std::to_string(p.entriesTotal) + "\n";
    j += "mount        : " + p.mountPoint + "\n";
    j += "sifreli index: " + std::string(p.footer.encryptedIndex ? (p.keyUsed ? "EVET (cozuldu)" : "EVET (anahtar yok)") : "hayir") + "\n";
    j += "\n";
    size_t n = p.entries.size() < lineCap ? p.entries.size() : lineCap;
    for (size_t i = 0; i < n; i++)
        j += p.entries[i].path + "\n";
    if (p.entries.size() > n)
        j += "... (ilk " + std::to_string(n) + " kayit gosteriliyor; toplam " + std::to_string(p.entryCount) + ")\n";
    return j;
}

std::string PakLister::BuildPackagesTxt(const UtocInfo& u, size_t lineCap) {
    std::string j;
    j += "DumperPro - utoc icerik listesi\n";
    j += "kayit sayisi : " + std::to_string(u.fileCount) + "\n";
    j += "containerId  : " + u.header.containerId + "\n";
    j += "sifreleme    : " + u.header.encryptionMethod + (u.keyUsed ? " (cozuldu)" : "") + "\n";
    j += "\n";
    size_t n = u.files.size() < lineCap ? u.files.size() : lineCap;
    for (size_t i = 0; i < n; i++)
        j += u.files[i].path + "\n";
    if (u.files.size() > n)
        j += "... (ilk " + std::to_string(n) + " kayit gosteriliyor; toplam " + std::to_string(u.fileCount) + ")\n";
    return j;
}

bool PakLister::ParseAesKeyHex(const std::string& hex, u8 out[16]) {
    std::string s = str::Lower(str::Trim(hex));
    if (str::StartsWith(s, "0x")) s = s.substr(2);
    if (s.size() != 32) return false;
    u8 key[16];
    for (int i = 0; i < 16; i++) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };
        int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        key[i] = (u8)((hi << 4) | lo);
    }
    memcpy(out, key, 16);
    return true;
}

} // namespace dumper
