// DumperPro - Web entegrasyon ciktilari (motor -> web platformu koprusu, 0.5.0)
//
// functions.json : tum UE UFunction listesi (class/package/name/rva/va/params/flags)
// result.json    : kisal manifest (arac surumu, hedef, UE surumu, sayimlar, dosya listesi)
//
// Semalar web tarafindaki src/lib/dumperpro/parse.ts ile birebir eslesir:
//   {"format":"dumperpro-functions","version":1,...}
//   {"format":"dumperpro-result","version":1,...}
#pragma once
#include "../framework.h"
#include "ue/UEObject.h"

namespace dumper {

constexpr const char* kDumperProVersion = "0.6.8";

// Tek UFunction kaydi (UEContext'siz durabilen duz veri; unit-test edilebilir)
struct FuncJsonParam {
    std::string name;
    std::string type;        // "FloatProperty", "StructProperty", ...
    std::string target;      // referans adi (struct/class/enum; auxName), yoksa bos
    i32 offset = -1;         // Offset_Internal
    i32 size = 0;            // elementSize
    u64 flags = 0;           // EPropertyFlags
};

struct FuncJsonRec {
    std::string cls;         // sahibi UClass adi
    std::string pkg;         // en ust Outer (package) adi
    std::string name;        // fonksiyon adi
    u64 clsAddr = 0;         // A-7 (0.7.0): sahibi UClass VA (BP bytecode taramasi)
    u64 native = 0;          // UFunction::Func (native isaretci; BP-only -> 0)
    u64 ufunc = 0;           // UFunction nesnesi VA
    u32 paramsSize = 0;
    u64 flags = 0;           // EFunctionFlags
    bool rvaOk = false;      // native modul icindeyse true
    u64 rva = 0;
    std::vector<FuncJsonParam> params;
    bool hasRet = false;
    FuncJsonParam ret;
    // A-7 (0.7.0): isim cozulebilen cagilar ("Cls:Ad"). Kaynak: native govde
    // E8 rel32 taramasi (ad eslemesi diger UFunction'larin adresleri; kayit
    // duzeyi KESIN). BP bytecode EX_* taramasi kayit duzeyine YAZILMAZ (fonksiyon
    // bolge bilgisi surume bagli oldugundan kayit basina atif dogru olmaz);
    // onun yerine sinif duzeyi BpCallsRec listesi ayri yazar.
    std::vector<std::string> callees;
};

// A-7 (0.7.0): BP bytecode EX_* taramasi (sinif duzeyi) sonucu. Girdi:
// UClass::Script TArray<u8> (yalnizca games.ini class.scriptoff acikken).
// Yontem: kaydirma taramasi (sliding scan) - EX_CallMath(0x0E)/EX_CallFunction
// (0x1C)/EX_FinalFunction(0x1B) sonrasi 8 bayt UFunction* adayi (UObject
// sinif adi "Function" ile dogrulanir); EX_VirtualFunction(0x32) sonrasi
// 8 bayt FName adayi (GNames indeksi ile dogrulanir). Tam opcode-tabanli
// cozucu DEGILDIR: dogrulanmayan adaylar atlanir, yalnizca isim cozulen
// cagilar listelenir (sessiz tahmin yok).
struct BpCallsRec {
    std::string cls;                    // UClass adi
    u64 clsAddr = 0;                    // UClass VA
    std::vector<std::string> calls;     // "Sahip:Ad" / "Ad" (dedupe, kepen 32)
};

// GObjects uzerinden tum UClass'leri gez, her birinin fonksiyonlarini topla.
// Paket adi SDKGenerator::BuildPackages ile ayni kural: en ust Outer adi.
// Ayrica: kayit basina clsAddr + native govde E8 rel32 callees taramasi (A-7).
bool CollectFunctionsJson(UEContext& ctx, std::vector<FuncJsonRec>& out);

// A-7 (0.7.0): BP bytecode EX_* taramasi (sinif duzeyi). Yalnizca
// UEOffsets::clsScriptOff != 0 (games.ini class.scriptoff) iken calisir;
// aksi halde sessiz bos doner (0 => devre disi, sessiz yanlis ofset taramasi
// engellenir).
bool CollectBpCalls(UEContext& ctx, std::vector<BpCallsRec>& out);

// functions.json yazar. bpCalls: BP bytecode sinif-duzeyi cagri kumesi
// (CollectBpCalls; bos/null ise "bpCalls": [] yazilir). true = dosya yazildi.
bool WriteFunctionsJson(const fs::path& file,
                        const std::vector<FuncJsonRec>& funcs,
                        const std::string& game,
                        const std::string& ueVer,
                        const std::string& moduleName,
                        u64 moduleBase,
                        const std::vector<BpCallsRec>* bpCalls = nullptr);

// result.json manifest yazar. true = dosya yazildi.
struct ResultManifest {
    std::string mode;        // device | file | process | kernel
    std::string target;      // cihaz stringi / dosya yolu / proses adi
    std::string game;
    std::string ueVer;
    std::string moduleName;
    u64 moduleBase = 0;
    u64 moduleSize = 0;
    std::string status;      // full | names-only
    size_t namesCount = 0;
    size_t objectsCount = 0;
    size_t functionsCount = 0;
    std::vector<std::string> artifacts;
};
bool WriteResultManifest(const fs::path& file, const ResultManifest& m);

} // namespace dumper
