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
//   Tablolar (v2):
//     Module(0x00) TypeRef(0x01) TypeDef(0x02) Field(0x04) MethodDef(0x06)
//     Param(0x08) InterfaceImpl(0x09) MemberRef(0x0A) Constant(0x0B)
//     CustomAttribute(0x0C) EventMap(0x12) Event(0x13) PropertyMap(0x14)
//     Property(0x15) MethodSemantics(0x16) AssemblyRef(0x23) GenericParam(0x2A)
//   Attribute'lar (Il2CppDumper DummyDll semasiyla ayni adlar/alanlar):
//     [Address(RVA,Offset,VA)] [Token(Token)] [FieldOffset(Offset)]
//     - her image'in kendi DLL'ine Il2CppDummyDll namespace'i altinda yazilir
//   Enum sabitleri: Constant tablosu - metadata fieldDefaultValues + binary
//     Il2CppType elemType (I1..U8/R4/R8); metadata-yalniz modda yazilmaz
//     (sessiz tahmin yok).
//
// BILINCLI KISALTMALAR (v2 sonrasi kalan tek kisalitma):
//   - FNPTR(0x1B) imzalari System.Object'e doner (il2cpp fnptr data semasi
//     belgelenmemis - sessiz yanlis imza yerine belgeli fallback)
//   - Property sig param tipleri yazilmaz (il2cpp property def param tasimaz;
//     getter donus tipi yazilir)
//   - metod govdele ret-stub (adresler [Address] attribute'unda)
// v2 ILE GELENLER:
//   - GENERICINST(0x15) gercek imza: acik tip TypeDefOrRef + GENRICINST + args
//   - VAR(0x13)/MVAR(0x1E) ordinal imzalar (genericParameters[num])
//   - ARRAY(0x14) imzasi: rank + sizes + loBounds (negatif loBound boyut bilgisini dusurur)
//   - InterfaceImpl tablosu (tip interface'leri)
//   - GenericParam tablosu (tip + metod seviyesi; Owner'a gore sirali)
//   - Property/PropertyMap/Event/EventMap/MethodSemantics tablolari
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
