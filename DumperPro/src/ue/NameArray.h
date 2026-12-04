// DumperPro - GNames / FNamePool parsing (UE4.23+ pool + legacy TNameEntryArray)
#pragma once
#include "../framework.h"
#include "ue/Offsets.h"

namespace dumper {

class IMemoryReader;
struct UEVersion;

class NameArray {
public:
    bool TryInit(IMemoryReader& r, UEOffsets& off, const UEVersion& v, std::string* err = nullptr);
    bool IsReady() const { return ready_; }

    i32 Num() const { return (i32)names_.size(); }
    std::string Get(i32 idx) const;                       // "" when invalid
    u64 GNamesVA() const { return gNamesVA_; }
    const std::vector<std::string>& All() const { return names_; }

    std::string ModeInfo() const;                          // "FNamePool bs=0x20000 align=4" etc.

    // Kapali (sifreli) FName havuzlari (RESEARCH.md bolum 3):
    // - EncPoolRecovered: XOR-32 anahtar kurtarildi (veri baytlari dword-hizali
    //   XOR, header korunur; "None" anchor ile 4 bayt bilinen duz metinden tam
    //   kurtarma + printable-oracle dogrulama) ve havuz anahtarla okundu.
    // - EncPoolDetected: havuz sifreli gorunuyor ama anahtar kurtarilamadi;
    //   isim cikisi 0 (sessiz bozuk isim uretme YOK).
    bool EncPoolDetected() const { return encPool_; }
    bool EncPoolRecovered() const { return encRecovered_; }
    u32 EncPoolKey() const { return xorKey_; }
    std::string EncPoolInfo() const;

    // static validation used by SigFinder on candidate addresses
    static bool ValidateCandidate(IMemoryReader& r, UEOffsets& off, const UEVersion& v,
                                  u64 gNamesVA, std::string* why = nullptr);

private:
    IMemoryReader* r_ = nullptr;
    UEOffsets* off_ = nullptr;
    UEVersion ver_;

    u64 gNamesVA_ = 0;
    bool poolMode_ = true;
    u32 blockSize_ = 0x10000;
    u32 entryAlign_ = 2;
    bool ready_ = false;
    bool encPool_ = false;      // sifreli havuz tespit edildi (kurtarilamadi)
    bool encRecovered_ = false; // XOR-32 anahtar kurtarildi
    u32 xorKey_ = 0;            // kurtarilan XOR-32 anahtari (0 = yok)
    std::vector<std::string> names_;

    bool ReadAsPool(std::string* err);
    bool ReadAsLegacy(std::string* err);
    void ReadPoolBlock(u64 blockPtr, u32 usedSize, u32 entryAlign, u32& outEntries, u32& outBad);
    bool TryRecoverXor32(u32& outKey, std::string* why);
    bool LooksEncryptedPool(std::string* why);
};

} // namespace dumper
