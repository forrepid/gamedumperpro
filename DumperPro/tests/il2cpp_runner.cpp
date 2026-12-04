// ============================================================================
// DumperPro test - il2cpp e2e runner (g++ ile bagimsiz derleme).
//
// il2cpp_fixture.py ciktlarini (global-metadata.dat + libil2cpp.so) tuketir;
// CLI akisinin il2cpp yolunu birebir calistirir:
//   Parse -> Match -> ResolveTypeTable -> AsmWriter::WriteDlls
//
// Kullanim: il2cpp_runner <fixture_dir> <out_dir>
// Cikti: <out_dir>/DummyDll/*.dll; exit 0/1.
// Derleme (DumperPro/ dizininden):
//   g++ -std=c++20 -O1 -Isrc -o <out>/il2cpp_runner tests/il2cpp_runner.cpp \
//       src/il2cpp/Il2Cpp.cpp src/il2cpp/Il2CppBinary.cpp \
//       src/il2cpp/AsmWriter.cpp src/il2cpp/Il2CppDummyDll.cpp \
//       src/file/UniFormat.cpp src/file/MachO.cpp src/file/PakLister.cpp \
//       src/core/PEFile.cpp src/utils/Logger.cpp
// ============================================================================
#include "il2cpp/Il2Cpp.h"
#include "il2cpp/Il2CppBinary.h"
#include "il2cpp/AsmWriter.h"
#include "utils/Logger.h"

#include <fstream>
#include <iostream>
#include <vector>

namespace {

bool ReadFile(const dumper::fs::path& p, std::vector<dumper::u8>& out) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const std::streamsize sz = f.tellg();
    if (sz <= 0) return false;
    f.seekg(0);
    out.resize((size_t)sz);
    f.read((char*)out.data(), sz);
    return (size_t)f.gcount() == (size_t)sz;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "kullanim: il2cpp_runner <fixture_dir> <out_dir>\n";
        return 2;
    }
    namespace fs = std::filesystem;
    const fs::path fxDir = argv[1];
    const fs::path outDir = argv[2];

    std::vector<dumper::u8> meta, bin;
    if (!ReadFile(fxDir / "global-metadata.dat", meta)) {
        std::cerr << "global-metadata.dat okunamadi\n";
        return 1;
    }
    if (!ReadFile(fxDir / "libil2cpp.so", bin)) {
        std::cerr << "libil2cpp.so okunamadi\n";
        return 1;
    }

    dumper::Il2Metadata md;
    if (!dumper::Il2CppMetadataParser::Parse(meta.data(), meta.size(), md)) {
        std::cerr << "metadata parse FAIL: " << md.lastError << "\n";
        return 1;
    }
    dumper::Il2BinaryResult br;
    if (!dumper::Il2CppBinaryMatch::Match(bin.data(), bin.size(), md, br)) {
        std::cerr << "binary match FAIL: " << br.lastError << "\n";
        return 1;
    }
    std::vector<dumper::Il2ResolvedType> types;
    if (!dumper::Il2CppBinaryMatch::ResolveTypeTable(md, br, bin.data(), bin.size(), types)) {
        std::cerr << "ResolveTypeTable FAIL\n";
        return 1;
    }
    const dumper::u32 n = dumper::Il2CppAsmWriter::WriteDlls(md, br, bin.data(), bin.size(),
                                                             outDir / "DummyDll");
    if (n == 0) {
        std::cerr << "WriteDlls FAIL (0 DLL)\n";
        return 1;
    }
    std::cout << "OK: " << n << " DLL yazildi -> " << (outDir / "DummyDll").string() << "\n";
    std::cout << "v2: tip=" << md.types.size() << " metod=" << md.methods.size()
              << " iface=" << md.interfaceTypes.size()
              << " prop=" << md.properties.size()
              << " event=" << md.events.size()
              << " gc=" << md.genericContainers.size()
              << " gp=" << md.genericParameters.size() << "\n";
    return 0;
}
