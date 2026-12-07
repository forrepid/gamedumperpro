// ============================================================================
// DumperPro - AsmTool.cpp
//
// --asm modu uygulamasi: Zydis decoder sarmalayici (vendor/zydis, VENDOR.md).
// Zydis C API'si birkac statik fonksiyondan ibaret; statik yerel islevlerle
// kutuphane durumunu tutup linear sweep yapariz. Cozumlenemeyen bayt "db 0xXX"
// satirina donusur ve sweep 1 bayt ilerler (HexTool davranisi ile ayni fikir,
// ama gercek decoder ile).
// ============================================================================

#include "asm/AsmTool.h"
#include "utils/Logger.h"

#include <Zydis/Zydis.h>

#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <iomanip>   // std::setw/std::left (listing kolonlari)

namespace dumper {
namespace asmtool {

namespace {

// ---- JSON dize kacisi (BinFold::JsonEsc ile ayni bicim) ----------------------
std::string JsonEsc(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if ((u8)c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); o += b; }
                else o += c;
        }
    }
    return o;
}

std::string HexAddr(u64 v) {
    char b[24];
    snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
    return b;
}

std::string HexBytes(const u8* p, size_t len, size_t maxBytes) {
    if (len > maxBytes) len = maxBytes;
    std::string o;
    o.reserve(len * 3);
    char b[4];
    for (size_t i = 0; i < len; i++) {
        if (i) o += ' ';
        snprintf(b, sizeof(b), "%02X", p[i]);
        o += b;
    }
    return o;
}

} // namespace

// ---------------------------------------------------------------------------
// LoadRange: dosyadan [offset, offset+len) oku (cap 1 MiB). len=0 -> kalan.
// ---------------------------------------------------------------------------
bool AsmTool::LoadRange(const fs::path& file, u64 offset, u64 len,
                        std::vector<u8>& out, u64& realOffset, std::string& err) {
    err.clear();
    realOffset = offset;
    std::error_code ec;
    const u64 fsz = fs::file_size(file, ec);
    if (ec) { err = "cannot stat: " + file.string(); return false; }
    if (offset > fsz) {
        err = "offset " + HexAddr(offset) + " beyond file size " + HexAddr(fsz);
        return false;
    }
    const u64 avail = fsz - offset;
    u64 take = len ? std::min(len, avail) : avail;
    if (take > kMaxBytes) {
        take = kMaxBytes;
        Log::Warn("giris 1 MiB ile kesildi (%s bayt ayristirilacak)", HexAddr(take).c_str());
    }
    if (!take) { err = "empty range (file ends at " + HexAddr(offset) + ")"; return false; }

    std::ifstream in(file, std::ios::binary);
    if (!in.good()) { err = "cannot open: " + file.string(); return false; }
    in.seekg((std::streamoff)offset);
    out.resize((size_t)take);
    if (!in.read((char*)out.data(), (std::streamsize)take)) {
        err = "short read: " + file.string();
        return false;
    }
    realOffset = offset;
    return true;
}

// ---------------------------------------------------------------------------
// Disassemble: x86-64 long mode + Intel syntax linear sweep.
// ---------------------------------------------------------------------------
AsmListing AsmTool::Disassemble(const u8* data, size_t size, u64 baseAddr) {
    AsmListing l;
    l.baseAddr = baseAddr;
    l.rangeLen = size;

    if (!data || !size) { l.lastError = "empty input"; return l; }

    // x86-64: long mode (64-bit), 64-bit stack width. Decoder/formatter tek
    // kurulum; her cagri yeniden init etmeye gerek yok (Zydis doc'lari).
    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                       ZYDIS_STACK_WIDTH_64))) {
        l.lastError = "ZydisDecoderInit failed";
        return l;
    }
    ZydisFormatter formatter;
    if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL))) {
        l.lastError = "ZydisFormatterInit failed";
        return l;
    }
    // adres + immediate hex (0x oneki); kestirme dolgu yok -> "call 0x105",
    // "vmovups xmm0, [0x25]" biciminde kisa hedefler
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_ADDR_BASE,
                              ZYDIS_NUMERIC_BASE_HEX);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_IMM_BASE,
                              ZYDIS_NUMERIC_BASE_HEX);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE,
                              ZYDIS_PADDING_DISABLED);

    size_t off = 0;
    while (off < size) {
        if (l.instrs.size() >= kMaxInstrs) { l.truncated = true; break; }

        AsmInstr row;
        row.offset = off;
        row.addr = baseAddr + off;

        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        const ZyanStatus st = ZydisDecoderDecodeFull(&decoder, data + off, size - off,
                                                     &insn, ops);
        if (ZYAN_SUCCESS(st)) {
            char text[256];
            // runtime_address = listing RVA'si: [rip+disp] hedefleri mutlak yazar
            if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                    &formatter, &insn, ops, insn.operand_count_visible,
                    text, sizeof(text), (ZyanU64)row.addr, ZYAN_NULL))) {
                row.length = insn.length;
                row.text = text;
            } else {
                row.bad = true; // bicimleme disi durum: db fallback
            }
        } else {
            row.bad = true;
        }

        if (row.bad) {
            row.length = 1;
            row.text = "db 0x" + HexBytes(data + off, 1, 1);
            row.bytes = HexBytes(data + off, 1, kMaxHexBytes);
            l.badCount++;
        } else {
            l.decoded++;
        }
        row.bytes = HexBytes(data + off, row.length, kMaxHexBytes);
        l.instrs.push_back(std::move(row));
        off += row.length ? row.length : 1;
    }
    l.ok = true;
    return l;
}

// ---------------------------------------------------------------------------
// BuildReport: "0xRVA  <hex (12 bayta kadar)>  <mnemonik> <operandlar>"
// ---------------------------------------------------------------------------
std::string AsmTool::BuildReport(const AsmListing& l, const std::string& label) {
    // hex kolonu genisligi: 12 bayt = 12*3-1 karakter
    char hdr[96];
    snprintf(hdr, sizeof(hdr), "%-12s  %-35s  %s", "ADDR", "BYTES", "INSTRUCTION");

    std::ostringstream o;
    o << "Disassembly (x86-64 long mode, Intel syntax): " << label << "\n";
    o << "  base=" << HexAddr(l.baseAddr) << " | range=" << HexAddr(l.rangeLen)
      << " bytes | cap=" << kMaxInstrs << " instr/run\n";
    o << hdr << "\n";
    o << std::string(60, '-') << "\n";
    for (const AsmInstr& r : l.instrs) {
        char addr[24];
        snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)r.addr);
        o << std::left << std::setw(12) << addr << "  " << r.bytes;
        // 1 bayt da olsa kolonu sabit tut (12 bayt -> 35 karakter)
        const size_t w = 35;
        for (size_t pad = r.bytes.size(); pad < w; pad++) o << ' ';
        o << "  " << r.text << "\n";
    }
    o << std::string(60, '-') << "\n";
    o << "Total: " << (l.decoded + l.badCount) << " lines, " << l.decoded
      << " instructions decoded";
    if (l.badCount) o << ", " << l.badCount << " undecodable byte(s) (db fallback)";
    if (l.truncated) o << " [truncated at " << kMaxInstrs << " instructions]";
    o << "\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// BuildJson: minimal liste (offset, bayt hex, metin) - ResultExport tarzi.
// ---------------------------------------------------------------------------
std::string AsmTool::BuildJson(const AsmListing& l, const std::string& label,
                               u64 fileOffset, u64 reqLen) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"file\": \"" << JsonEsc(label) << "\",\n";
    o << "  \"mode\": \"x86-64\",\n";
    o << "  \"syntax\": \"intel\",\n";
    o << "  \"offset\": " << fileOffset << ",\n";
    o << "  \"requested_length\": " << reqLen << ",\n";
    o << "  \"disassembled_length\": " << l.rangeLen << ",\n";
    o << "  \"base\": \"" << HexAddr(l.baseAddr) << "\",\n";
    o << "  \"decoded\": " << l.decoded << ",\n";
    o << "  \"bad_bytes\": " << l.badCount << ",\n";
    o << "  \"truncated\": " << (l.truncated ? "true" : "false") << ",\n";
    o << "  \"instruction_cap\": " << kMaxInstrs << ",\n";
    o << "  \"instructions\": [\n";
    for (size_t i = 0; i < l.instrs.size(); i++) {
        const AsmInstr& r = l.instrs[i];
        o << "    {\"addr\": \"" << HexAddr(r.addr)
          << "\", \"offset\": " << r.offset
          << ", \"length\": " << r.length
          << ", \"bytes\": \"" << JsonEsc(r.bytes)
          << "\", \"text\": \"" << JsonEsc(r.text)
          << "\", \"bad\": " << (r.bad ? "true" : "false") << "}"
          << (i + 1 < l.instrs.size() ? "," : "") << "\n";
    }
    o << "  ]\n";
    o << "}\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// ParseNum: "0x1FA0" / "1FA0" / "4096" (negatif ve bos kabul edilmez)
// ---------------------------------------------------------------------------
bool AsmTool::ParseNum(const std::string& s, u64& out) {
    if (s.empty() || s[0] == '-') return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
    if (errno || !end || *end != '\0') return false;
    out = (u64)v;
    return true;
}

} // namespace asmtool
} // namespace dumper
