cmake_minimum_required(VERSION 3.16)
project(DumperPro LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE DUMPERPRO_SOURCES CONFIGURE_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp
)

# ---- vendored Zydis (vendor/zydis - D-2 faz 2, --asm modu; VENDOR.md) ----
# C11 statik kutuphane: Zydis + Zycore kaynaklari dogrudan derlenir (CMake
# paketi vendor agacindan cikarildi; sadece include/ + src/ kaldi).
set(ZYDIS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/vendor/zydis)
set(ZYDIS_ZYCORE_DIR ${ZYDIS_DIR}/dependencies/zycore)
if (EXISTS ${ZYDIS_DIR}/src/Zydis.c AND EXISTS ${ZYDIS_ZYCORE_DIR}/src/Zycore.c)
    file(GLOB ZYDIS_VENDOR_SOURCES
        ${ZYDIS_DIR}/src/*.c
        ${ZYDIS_ZYCORE_DIR}/src/*.c
        ${ZYDIS_ZYCORE_DIR}/src/API/*.c
    )
    add_library(zydis_vendor STATIC ${ZYDIS_VENDOR_SOURCES})
    target_include_directories(zydis_vendor PUBLIC
        ${ZYDIS_DIR}/src                       # <Generated/*.inc> icleri icin
        ${ZYDIS_DIR}/include                   # <Zydis/Zydis.h>
        ${ZYDIS_ZYCORE_DIR}/include            # <Zycore/Zycore.h>
    )
    target_compile_definitions(zydis_vendor PUBLIC ZYDIS_STATIC_BUILD ZYCORE_STATIC_COMPILE)
    set_target_properties(zydis_vendor PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON
    )
    # pthread_recursive POSIX bildirimleri icin (Linux/glibc, zycore API/Synchronization.c)
    if (NOT MSVC)
        target_compile_definitions(zydis_vendor PRIVATE _GNU_SOURCE)
    endif()
endif()

add_executable(DumperPro ${DUMPERPRO_SOURCES})
target_include_directories(DumperPro PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
if (TARGET zydis_vendor)
    target_link_libraries(DumperPro PRIVATE zydis_vendor)
endif()

if (MSVC)
    target_compile_options(DumperPro PRIVATE /W3 /permissive- /Zi /O2 /EHsc)
    target_compile_definitions(DumperPro PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    # static runtime so the tool runs without redistributables
    set_property(TARGET DumperPro PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
    target_compile_options(DumperPro PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
    if (WIN32)
        target_link_options(DumperPro PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
endif()

# Windows-only tool (process reader uses WinAPI). Build natively with MSVC or MinGW-w64.
if (NOT WIN32)
    message(WARNING "DumperPro targets Windows; building on this host will exclude the Win32 reader backends.")
endif()
