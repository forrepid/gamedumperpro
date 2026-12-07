# Vendored: Zydis (x86/x86-64 disassembler)

- Source repo : https://github.com/zyantific/zydis
- Version     : v4.1.1 (tag `v4.1.1`)
- Zydis commit: a2278f1d254e492f6a6b39f6cb5d1f5d515659dc
- Zycore commit: 0b2432ced0884fd152b471d97ecf0258ff4d859f (bundled via
  `dependencies/zycore` git submodule, repo https://github.com/zyantific/zycore-c)
- License     : MIT (see `LICENSE` here and `dependencies/zycore/LICENSE` for
  the bundled Zycore copy). Copyright (c) 2014-2026 Zyan Disassembler Engine
  contributors / Joel Hoener / Florian Bernd. Zydis is used unmodified.

## What was kept

- `include/`             - Zydis public headers (`<Zydis/Zydis.h>`)
- `src/`                 - Zydis C sources + `src/Generated/*.inc` data tables
- `dependencies/zycore/include/` - Zycore public headers (`<Zycore/Zycore.h>`)
- `dependencies/zycore/src/`     - Zycore C sources
- `LICENSE`, `dependencies/zycore/LICENSE` - MIT license texts

## What was removed (from the upstream checkout)

- `.git*`, `.github`, CI configs
- `assets/`, `docs/`, `examples/`, `tests/`, `tools/`
- `msvc/` (Visual Studio solution), `cmake/`, `CMakeLists.txt`,
  `meson.build*` (DumperPro builds the C sources directly)
- Zycore repo extras: `subprojects/`, `resources/`, doxygen files, examples

## Build notes

- Compiled as C11 static sources (no CMake needed): every `src/*.c` and
  `dependencies/zycore/src/**/*.c` translation unit; include paths
  `vendor/zydis/include` and `vendor/zydis/dependencies/zycore/include`.
- Define `ZYDIS_STATIC_BUILD` + `ZYCORE_STATIC_COMPILE` so the headers do not
  emit dllimport/dllexport attributes (required on MSVC; harmless on GCC/Clang).
- Consumed by `src/asm/AsmTool.cpp` (CLI `--asm` mode). Nothing in the TS tree
  (`src/lib/...`) links against this vendor copy.
