# Alcatraz
Alcatraz is a x64 binary obfuscator that is able to obfuscate various different pe files including: 
- .exe
- .dll
- .sys

# Overview
- [Alcatraz](#alcatraz)
- [Requirements](#requirements)
- [Usage](#usage)
- [Features](#features)
    + [Obfuscation of immediate moves](#obfuscation-of-immediate-moves)
    + [Control flow flattening](#control-flow-flattening)
    + [ADD mutation](#add-mutation)
    + [Entry-point obfuscation](#entry-point-obfuscation)
    + [Lea obfuscation](#lea-obfuscation)
    + [Anti disassembly](#anti-disassembly)
    + [Import obfuscation](#import-obfuscation)
	+ [Final result](#final-result)
# Requirements
Windows x64, Visual Studio 2022 or newer with the Desktop development with C++
workload, and CMake 3.24 or newer. The CMake build uses the pinned AsmJit, Zydis,
and Zycore submodules; a separate vcpkg installation is not required.

Run in an x64 Native Tools Command Prompt:

```bat
git submodule update --init --recursive
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

This builds `build/Alcatraz-con.exe` and `build/Alcatraz-gui.exe` using the
installed compiler, without requiring the legacy solution's fixed `v143` toolset.
Tests execute generated 32/64-bit ADD mutations, check result/source-register/status-flag
equivalence, repeat compilation in one process, exercise GUI selection helpers,
and run rewritten EXE entry points through both the engine and the CLI. They also
execute IAT call/tail-jump thunks, MOV/junk/control-flow combinations, RIP-relative
LEA, out-of-range short branches (including JRCXZ and LOOP variants), and use
Windows RtlVirtualUnwind to verify generated stack and nonvolatile-register metadata.
The suite also covers malformed PE ranges/tables, PDB GUID/age mismatches,
absolute-address execution after rebasing, delay-loaded named/ordinal imports,
encoded import startup, output checksums, and failed output replacement.

# Usage
The input must have a matching PDB available at its embedded path or beside the
binary. The console accepts `Alcatraz-con.exe <binary-path>` and writes
`<name>.obf<extension>` beside the input. It returns zero on success and nonzero
on failure. Custom entry-point generation is enabled only for user-mode EXEs;
DLLs and native-subsystem images retain their original entry points.

Optional import-name encoding is available for user-mode EXEs:

```bat
build\Alcatraz-con.exe program.exe --encode-import-names
```

The GUI exposes the same setting as `Encode import names (EXE)` and enables the
custom entry point when selected. The option rejects DLLs, native-subsystem
images, EXEs with TLS callbacks, and combinations with delay imports. Default
IAT call indirection supports delay imports without changing lazy-loading behavior.
CodeView GUID/age is checked when available; a wrong PDB is rejected before rewriting.

![imgbefore](images/gui.PNG)
1.) Load a binary by clicking `file` in the top left corner.  
2.) Add functions by expanding the `Functions` tree. (You can search by putting in the name in the searchbar at the top)  
3.) Hit `compile` (note: obfuscating lots of functions might take some seconds)  
# Features
In the following showcase all features (besides the one being showcased) are disabled.
### Obfuscation of immediate moves
If an immediate value is moved into a register, we obfuscate it by applying multiple bitwise operations. Let's take a look at the popular function `_security_init_cookie`.  
Before:
![imgbefore](images/const_before.PNG)
After:
![imgafter](images/const_after.PNG)
### Control flow flattening
By removing the tidy program structure the compiler generated and putting our code into new generated blocks, we increase the complexity of the program. Lets take this simple function `main` as example (optimization for this program is disabled):  
![imgmain](images/flatten_function.PNG)  
If we throw this into IDA 7.6 the decompiler will optimize it:  
![imgmainnoobf](images/flatten_func_noobf.PNG)  
Now let's flatten its control flow and let IDA analyze it again:  
![imgmainobf](images/flatten_func_obf.PNG)  
As you can see, the complexity increased by a lot even though I only show a small portion of the generated code. If you want to know what the cfg looks like:
![imgmaincfg](images/flatten_func_cfg.PNG)  
### ADD mutation
If a register (eg. RAX) is added to another register (eg. RCX) we will mutate the instruction. This means that the syntax changes but not the semantic.
The instruction `ADD RCX, RAX` can be mutated to the following. The final ADD
recomputes the original status flags using saved operands, while POP restores
the source register without changing those flags:
```asm
push rax
push rcx
not rax
sub rcx, rax
sub rcx, 1
pop rax
add rax, qword ptr [rsp]
pop rax
```
If you want to learn more about mutation take a look at [perses](https://github.com/mike1k/perses).
### Entry point obfuscation
For user-mode EXEs, a generated position-independent entry stub decodes the
original entry RVA and jumps to it while preserving registers, flags, and the
stack pointer. It reads the image base from the PEB, so manual mapping is unsupported.
![imgmaincfg](images/customentry.PNG)  
### Lea obfuscation
The lea obfuscation is quite simple yet effective. We move a different location into the register and decrypt it afterwards. This way, reverse engineers can't cross reference certain data / functions.  
Let's say we find the following instruction: `lea rcx, [0xDEAD]`  
We will mutate it to:
```asm
pushf
lea rcx, [1CE54]
sub rcx, EFA7
popf

rcx -> 0xDEAD
```
### Anti disassembly
If we find an instruction that starts with the byte 0xFF we will put a 0xEB infront of it.  
We do this because 0xEB 0xFF encodes to jmp rip + 1 which, in the end, jumps to our actual first 0xFF. This will throw off tools that decode instructions in a linear way.  
Before:  
![imgffbefore](images/ffbefore.PNG)  
After:  
![imgffafter](images/ffafter.PNG)  
  
  
Junk insertion uses complementary conditional branches to skip an unreachable
byte. Both paths preserve registers, stack, and status flags. Branch targets are
tracked by instruction ID and repaired after every layout change:
```asm
jz 3
jne 1
0xE8
```
IDA will try to decode the 0xE8 (call) but won't have any success:  
![imgjz](images/jzobf.PNG)  

### Import obfuscation
The `IAT call indirection` option redirects RIP-relative calls and tail jumps
through generated thunks. Each thunk reconstructs its IAT slot address with LEA
instructions and jumps through the slot. It preserves flags, arguments, return
values, and stack layout; R11 is used as a Windows x64 ABI volatile scratch register.
Thunks are shared for repeated references to the same slot and work with ASLR.
Both normal and RVA-based AMD64 delay-load IAT slots are recognized, including
named and ordinal imports. Delay-load descriptors, bound/unload tables, and the
original helper remain in place, so delay resolution and unload still use the
original slots. The call-indirection option alone keeps import names unchanged.

### Optional import-name encoding
For supported user-mode EXEs, `--encode-import-names` XOR-encodes each original
DLL/API string (including its terminator) with a per-string key. This is binary
obfuscation, not cryptographic confidentiality. The loader-visible import table
is replaced with four kernel32 bootstrap APIs: LoadLibraryA, GetProcAddress,
VirtualProtect, and ExitProcess; those bootstrap names remain visible.

At entry, generated code restores the original strings, loads each DLL, resolves
named/ordinal imports, and fills the original IAT slots. VirtualProtect is used
only while patching names/slots, then each original page protection is restored.
General-purpose registers, volatile XMM registers, flags, and stack layout are
saved/restored before the original entry point. Resolution failure exits with
ERROR_PROC_NOT_FOUND (127). Names are plaintext again at runtime, preserving
programs that reference those strings themselves.

Import resolution now happens at entry time, so this opt-in mode is intended for
EXEs without TLS callbacks or dependency-initialization callbacks into the main
image. It is not a general-purpose loader replacement. Delay imports retain
their native lazy-resolution path and are supported through call indirection.

### Exception and unwind compatibility
Generated code receives a sorted runtime-function table and unwind records for
its stack allocations and saved nonvolatile registers. Existing simple version-1
unwind functions retain their original prolog/epilog layout and receive IAT call
indirection only; their runtime-function ranges follow the relocated code.
Functions with language-specific exception handlers, chained unwind records, or
newer unwind versions keep their original code and metadata, with a diagnostic.
This avoids silently corrupting exception handling for unsupported layouts.

### PE validation, relocation, and saving
`pe/pe.cpp` checks header, section, directory, string, thunk, and relocation ranges
before reading them. Unsupported relocation types and unrecognized nonzero file
overlays are rejected. File-only debug records are preserved in the output section.
`misc/relocations.cpp` rebuilds the base-relocation pages after instruction movement,
supporting DIR64/HIGHLOW and retaining unchanged data relocations. Absolute fields
that require loader patching remain intact instead of being MOV-encoded.

Relative branches are expanded until the entire layout is stable, and every
patched displacement is checked for its signed width. Generated runtime-function
tables and import thunks are written after that layout is finalized.

Saving updates raw/debug offsets and the PE checksum, writes and flushes a temporary
file beside the destination, then replaces the destination. A failed replacement
preserves the previous file. Existing Authenticode certificates are removed;
modified signed executables/drivers require signing again. Driver tests inspect
PE rewriting and entry-point retention; no kernel driver is loaded by the suite.

Format reference: [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

### Final result
This is a snippet of our `main` function with everything except anti disassembly enabled (so IDA can create a function):  
![imgfinal](images/final.PNG)  
