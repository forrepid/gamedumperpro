// ============================================================================
// DumperPro - AsmWriter.h
//
// ECMA-335 MINIMAL ASSEMBLY YAZICISI (Il2CppDumper DummyDll paritesi).
//
// Il2CppDumper bu isi dnlib (managed C#) ile yapar; DumperPro saf C++ oldugu
// icin Cecile baglanamaz - bu modul PE32 + CLI + metadata'yi el yazar
// (RESEARCH.md bolum 1'deki 3 asamali planin uygulanmasi).
//
// Cikti: image basina GERCEK, yuklenebilir .NET assembly (managed DLL):
//   .text  : CLI header (IMAGE_COR20_HEADER 0x48) + IL ret-stub'lari +
//            metadata root (BSJB) + #~ / #Strings / #US / #GUID / #Blob
//   Tablolar (v1 alt kumesi):
//     Module(0x00) TypeRef(0x01) TypeDef(0x02) Field(0x04) MethodDef(0x06)
//     Param(0x08) MemberRef(0x0A) Constant(0x0B) CustomAttribute(0x0C)
//     AssemblyRef(0x23)
//   Attribute'lar (Il2CppDumper DummyDll semasiyla ayni adlar/alanlar):
//     [Address(RVA,Offset,VA)] [Token(Token)] [FieldOffset(Offset)]
//     - her image'in kendi DLL'ine Il2CppDummyDll namespace'i altinda yazilir
//   Enum sabitleri: Constant tablosu - metadata fieldDefaultValues + binary
//     Il2CppType elemType (I1..U8/R4/R8); metadata-yalniz modda yazilmaz
//     (sessiz tahmin yok).
//
// BILINCLI KISALTMALAR (RESEARCH plani v1 kapsami; v2'ye birakildi):
//   - GENERICINST(0x15)/VAR(0x13)/MVAR(0x1E)/ARRAY(0x14)/FNPTR(0x1B) tipler
//     imzada System.Object'e doner (kaynak stub davranisiyla tutarli)
//   - interface implements (InterfaceImpl) yazilmaz
//   - property/event tablolari yazilmaz; metod govdele ret-stub (adresler
//     [Address] attribute'unda)
//
// DOGRULAMA: tests/asmwriter_verify.py (bagimsiz Python okuyucu: PE + BSJB +
// #~ satir akisi + coded-index tutarlilik + tablo icerik eslesmesi) +
// tests/il2cpp_fixture.py sentez metadata + libil2cpp.so uzerinden e2e.
// Windows'ta dnSpy/ILSpy acilisi ve csc derlemesi kullanici dogrulamasidir.
//
// NOTLAR:
//   1) Cikti statik analiz destegidir: il2cpp runtime'ini calistirmaz,
//      hedef prosese dokunmaz.
//   2) Tum okuma/yazma sinir kontrolludur; kismi metadata'da tablo atlanir,
//      dosya yine yazilir (gecerli PE muhafaza edilir).
//   3) Kullanim siniri: yalnizca sahibi olunan/lisansli yazilimin analizi
//      (README DISCLAIMER); cok oyunculu hile kapsam disidir.
// ============================================================================

#pragma once
#include "../framework.h"
#include "il2cpp/Il2Cpp.h"
#include "il2cpp/Il2CppBinary.h"

namespace dumper {

class Il2CppAsmWriter {
public:
    // DummyDll klasorune image basina gercek managed DLL yazar (tipi olmayan
    // image'ler atlanir - kaynak stub ureticisiyle ayni kural).
    // binData/binSize: Il2CppType tablosu cozumu icin (Match sonrasi).
    // Donus: yazilan DLL sayisi.
    static u32 WriteDlls(const Il2Metadata& meta, const Il2BinaryResult& bin,
                         const u8* binData, size_t binSize,
                         const fs::path& dummyDir);

    // tek image icin DLL uretimi (test/bakis icin).
    // typeTable: Il2CppBinaryMatch::ResolveTypeTable sonucu.
    // Basari: outBytes dolu PE; basarisizlikta false + outLastError.
    static bool BuildDll(const Il2Metadata& meta, const Il2BinaryResult& bin,
                         const std::vector<Il2ResolvedType>& typeTable,
                         u32 imageIndex, std::vector<u8>& outBytes,
                         std::string& outImageName, std::string& outLastError);
};

} // namespace dumper
