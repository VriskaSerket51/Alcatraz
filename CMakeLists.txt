cmake_minimum_required(VERSION 3.24)
project(Alcatraz LANGUAGES C CXX)
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Alcatraz requires a Windows x64 toolchain")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(ASMJIT_STATIC ON CACHE BOOL "" FORCE)
set(ASMJIT_TEST OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
add_subdirectory(Alcatraz/extern/asmjit EXCLUDE_FROM_ALL)
add_subdirectory(Alcatraz/extern/zydis EXCLUDE_FROM_ALL)
add_library(alcatraz_core STATIC
    Alcatraz/pe/pe.cpp Alcatraz/pdbparser/pdbparser.cpp
    Alcatraz/obfuscator/obfuscator.cpp
    Alcatraz/obfuscator/misc/cfflattener.cpp
    Alcatraz/obfuscator/misc/custom_entry.cpp Alcatraz/obfuscator/misc/iat.cpp
    Alcatraz/obfuscator/misc/unwind.cpp
    Alcatraz/obfuscator/misc/relocations.cpp
    Alcatraz/obfuscator/misc/import_names.cpp
    Alcatraz/obfuscator/passes/add.cpp Alcatraz/obfuscator/passes/antidisassembly.cpp
    Alcatraz/obfuscator/passes/lea.cpp Alcatraz/obfuscator/passes/mov.cpp)
target_include_directories(alcatraz_core PUBLIC Alcatraz)
target_compile_definitions(alcatraz_core PUBLIC NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_link_libraries(alcatraz_core PUBLIC asmjit Zydis dbghelp imagehlp)
add_executable(Alcatraz-con Alcatraz/main.cpp)
target_link_libraries(Alcatraz-con PRIVATE alcatraz_core)
add_executable(Alcatraz-gui
    Alcatraz-gui/main.cpp Alcatraz-gui/gui/gui.cpp Alcatraz-gui/interface/interface.cpp
    Alcatraz-gui/gui/imgui/imgui.cpp Alcatraz-gui/gui/imgui/imgui_draw.cpp
    Alcatraz-gui/gui/imgui/imgui_tables.cpp Alcatraz-gui/gui/imgui/imgui_widgets.cpp
    Alcatraz-gui/gui/imgui/imgui_impl_dx11.cpp Alcatraz-gui/gui/imgui/imgui_impl_win32.cpp)
target_link_libraries(Alcatraz-gui PRIVATE alcatraz_core d3d11 dxgi d3dcompiler comdlg32)
include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
