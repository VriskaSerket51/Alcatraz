#include "obfuscator/obfuscator.h"
#include "../Alcatraz-gui/interface/function_selection.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <ImageHlp.h>

namespace fs = std::filesystem;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

std::vector<uint8_t> arithmetic_code(bool narrow, bool add_first) {
    CodeHolder code;
    code.init(Environment::host());
    x86::Assembler a(&code);
    if (add_first) {
        if (narrow) a.add(x86::ecx, x86::edx);
        else a.add(x86::rcx, x86::rdx);
        a.mov(x86::rax, x86::rcx);
    } else {
        a.mov(x86::rax, x86::rcx);
        if (narrow) a.add(x86::eax, x86::edx);
        else a.add(x86::rax, x86::rdx);
    }
    a.mov(x86::qword_ptr(x86::r8), x86::rax);
    a.mov(x86::qword_ptr(x86::r8, 8), x86::rdx);
    a.pushfq();
    a.pop(x86::rax);
    a.ret();
    const auto& bytes = code.sectionById(0)->buffer();
    return {bytes.data(), bytes.data() + bytes.size()};
}

void write_synthetic_pe(const fs::path& path, const std::vector<uint8_t>& code) {
    std::vector<uint8_t> file(0x1400);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.ImageBase = 0x140000000;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto text = IMAGE_FIRST_SECTION(nt);
    memcpy(text->Name, ".text", 5);
    text->VirtualAddress = 0x1000;
    text->Misc.VirtualSize = 0x1000;
    text->SizeOfRawData = 0x1000;
    text->PointerToRawData = 0x400;
    text->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE;
    memcpy(file.data() + 0x400, code.data(), code.size());
    // A second function jumps to the first, exercising cross-function ID lookup.
    file[0x500] = 0xE9;
    const int32_t displacement = -0x105;
    memcpy(file.data() + 0x501, &displacement, sizeof(displacement));
    std::ofstream output(path, std::ios::binary);
    output.write(reinterpret_cast<const char*>(file.data()), file.size());
    require(output.good(), "couldn't write synthetic PE");
}

struct executable_image {
    uint8_t* address;
    explicit executable_image(const std::vector<uint8_t>& image) {
        address = static_cast<uint8_t*>(VirtualAlloc(nullptr, image.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        require(address != nullptr, "VirtualAlloc failed");
        memcpy(address, image.data(), image.size());
        DWORD old_protection;
        require(VirtualProtect(address, image.size(), PAGE_EXECUTE_READ, &old_protection) != FALSE, "VirtualProtect failed");
        FlushInstructionCache(GetCurrentProcess(), address, image.size());
    }
    ~executable_image() { VirtualFree(address, 0, MEM_RELEASE); }
    executable_image(const executable_image&) = delete;
};

void arithmetic_regression(const fs::path& directory) {
    using arithmetic_fn = uint64_t(*)(uint64_t, uint64_t, uint64_t*);
    size_t comparisons = 0;
    for (const bool narrow : {false, true}) {
      for (const bool add_first : {false, true}) {
        const auto original = arithmetic_code(narrow, add_first);
        const auto input = directory / (narrow ? "add32.exe" : "add64.exe");
        write_synthetic_pe(input, original);
        pe64 reference(input.string());
        executable_image reference_image(*reference.get_buffer());
        const auto expected = reinterpret_cast<arithmetic_fn>(reference_image.address + 0x1000);
        // Multiple obfuscator instances in one process must have independent IDs.
        for (int round = 0; round < 3; ++round) {
            pe64 pe(input.string());
            require(pe.align(0x2000, 0x1000) == 0x2000, "aligned addresses must stay unchanged");
            require(pe.align(0x2001, 0x1000) == 0x3000, "unaligned address rounded incorrectly");
            auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
            require(section->VirtualAddress + section->Misc.VirtualSize <= pe.get_buffer()->size(),
                    "output image doesn't cover the new section");
            std::vector<pdbparser::sym_func> functions(2);
            for (auto& function : functions) {
                function.ctfflattening = false;
                function.movobf = false;
                function.leaobf = false;
                function.antidisassembly = false;
            }
            functions[0].name = "arithmetic";
            functions[0].size = static_cast<uint32_t>(original.size());
            functions[1].name = "caller";
            functions[1].offset = 0x100;
            functions[1].size = 5;
            obfuscator obf(&pe);
            obf.create_functions(functions);
            obf.create_functions(functions); // Rebuilding a context must clear its indices.
            obf.run(section, false);
            executable_image actual_image(*pe.get_buffer());
            const auto actual = reinterpret_cast<arithmetic_fn>(actual_image.address + 0x1100);
            const uint64_t edge_values[] = {0, 1, 15, 16, 0xFFFFFFFF, 0x7FFFFFFF,
                0x80000000, INT64_MAX, 1ULL << 63, UINT64_MAX};
            auto compare = [&](uint64_t first, uint64_t second) {
                uint64_t expected_output[2]{}, actual_output[2]{};
                const auto expected_flags = expected(first, second, expected_output);
                const auto actual_flags = actual(first, second, actual_output);
                require(expected_output[0] == actual_output[0], "ADD result mismatch");
                require(expected_output[1] == actual_output[1], "ADD source register changed");
                require(((expected_flags ^ actual_flags) & 0x8D5) == 0, "ADD status flags mismatch");
                ++comparisons;
            };
            for (const auto first : edge_values)
                for (const auto second : edge_values) compare(first, second);
            std::mt19937_64 random(12345);
            for (int i = 0; i < 1000; ++i) compare(random(), random());
        }
      }
    }
    std::cout << "ADD results, source registers, and status flags: " << comparisons << " native comparisons passed\n";
}

void selection_regression() {
    std::vector<pdbparser::sym_func> available(3), selected;
    available[0].id = 10;
    available[1].id = 20;
    available[2].id = 30;
    require(inter::add_function(available, selected, 10), "first selection failed");
    require(inter::add_function(available, selected, 30), "shifted selection failed");
    require(available.size() == 1 && available.front().id == 20, "wrong function removed");
    require(!inter::add_function(available, selected, 30), "duplicate selection accepted");
    require(!inter::add_function(available, selected, -1), "invalid selection accepted");
    require(inter::add_function(available, selected, 20), "final selection failed");
    require(inter::find_function(available, 20) == available.end(), "empty selection lookup failed");
    std::cout << "GUI function selection: passed\n";
}

pdbparser::sym_func isolated_function(uint32_t size) {
    pdbparser::sym_func function{};
    function.size = size;
    function.name = "feature regression";
    function.ctfflattening = function.movobf = function.leaobf =
        function.mutateobf = function.antidisassembly = false;
    return function;
}

void feature_regression(const fs::path& directory) {
    using branch_fn = int(*)(uint64_t, int);
    for (const uint8_t opcode : {0xEB, 0x75, 0xE3, 0xE2, 0xE1, 0xE0}) {
        std::vector<uint8_t> bytes(0x40, 0x90);
        const uint8_t start[]{0x83, 0xFA, 0, opcode, 0x2B, 0xB8, 3, 0, 0, 0, 0xC3};
        memcpy(bytes.data(), start, sizeof(start));
        const uint8_t target[]{0xB8, 7, 0, 0, 0, 0xC3};
        memcpy(bytes.data() + 0x30, target, sizeof(target));
        const auto input = directory / "short-branch.exe";
        write_synthetic_pe(input, bytes);
        pe64 pe(input.string());
        executable_image reference(*pe.get_buffer());
        const auto expected = reinterpret_cast<branch_fn>(reference.address + 0x1000);
        auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
        obfuscator obf(&pe);
        obf.create_functions({isolated_function(sizeof(start))});
        obf.run(section, false);
        executable_image rewritten(*pe.get_buffer());
        const auto actual = reinterpret_cast<branch_fn>(rewritten.address + 0x1000);
        for (uint64_t count : {0, 1, 2})
            for (int flag : {0, 1}) require(actual(count, flag) == expected(count, flag), "short branch semantics changed");
    }
    std::cout << "External short jumps, JRCXZ, LOOP/LOOPE/LOOPNE: passed\n";

    for (bool tail_call : {false, true}) {
        const std::vector<uint8_t> bytes = tail_call
            ? std::vector<uint8_t>{0xFF, 0x25, 0xFA, 2, 0, 0}
            : std::vector<uint8_t>{0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15, 0xF6, 2, 0, 0,
                                   0x48, 0x83, 0xC4, 0x28, 0xC3};
        const auto input = directory / "iat.exe";
        write_synthetic_pe(input, bytes);
        pe64 pe(input.string());
        pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = {0x1300, 8};
        const auto target = reinterpret_cast<uint64_t>(&GetCurrentProcessId);
        memcpy(pe.get_buffer()->data() + 0x1300, &target, sizeof(target));
        auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
        obfuscator obf(&pe);
        obf.create_functions({isolated_function(static_cast<uint32_t>(bytes.size()))});
        obf.run(section, false);
        const auto buffer = pe.get_buffer()->data();
        const auto moved = 0x1005 + *reinterpret_cast<int32_t*>(buffer + 0x1001);
        require(buffer[moved + (tail_call ? 0 : 4)] == (tail_call ? 0xE9 : 0xE8), "IAT site wasn't redirected");
        executable_image rewritten(*pe.get_buffer());
        const auto actual = reinterpret_cast<DWORD(*)()>(rewritten.address + 0x1000);
        require(actual() == GetCurrentProcessId(), "redirected IAT call failed");
    }
    std::cout << "IAT CALL and tail JMP through generated thunks: passed\n";

    for (int width : {8, 16, 32, 64}) {
        CodeHolder code;
        code.init(Environment::host());
        x86::Assembler emitter(&code);
        emitter.mov(x86::rax, uint64_t(0x123456789ABCDEF0));
        if (width == 8) emitter.mov(x86::al, 0x91);
        if (width == 16) emitter.mov(x86::ax, 0x7191);
        if (width == 32) emitter.mov(x86::eax, 0xFEDC7191);
        if (width == 64) emitter.mov(x86::rax, uint64_t(0xDEADBEEF76543210));
        for (int i = 0; i < 150; ++i) emitter.nop();
        emitter.ret();
        const auto& machine = code.sectionById(0)->buffer();
        const std::vector<uint8_t> bytes(machine.data(), machine.data() + machine.size());
        const auto input = directory / "mov-junk.exe";
        write_synthetic_pe(input, bytes);
        pe64 pe(input.string());
        executable_image reference(*pe.get_buffer());
        const auto expected = reinterpret_cast<uint64_t(*)()>(reference.address + 0x1000)();
        auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
        auto function = isolated_function(static_cast<uint32_t>(bytes.size()));
        function.movobf = function.antidisassembly = function.ctfflattening = true;
        obfuscator obf(&pe);
        obf.create_functions({function});
        obf.run(section, false);
        const auto begin = pe.get_buffer()->begin() + section->VirtualAddress + 0x1000;
        const auto end = pe.get_buffer()->begin() + section->VirtualAddress + obf.get_added_size();
        const uint8_t junk[]{0x74, 3, 0x75, 1, 0xE8};
        require(std::search(begin, end, std::begin(junk), std::end(junk)) != end, "junk insertion remained inactive");
        executable_image rewritten(*pe.get_buffer());
        require(reinterpret_cast<uint64_t(*)()>(rewritten.address + 0x1000)() == expected,
                "MOV/junk/control-flow composition changed the result");
    }
    std::cout << "8/16/32/64-bit MOV + active junk + control-flow composition: passed\n";

    const auto input = directory / "lea.exe";
    write_synthetic_pe(input, {0x48, 0x8D, 0x05, 0xF9, 2, 0, 0, 0xC3});
    pe64 pe(input.string());
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    auto function = isolated_function(8);
    function.leaobf = true;
    obfuscator obf(&pe);
    obf.create_functions({function});
    obf.run(section, false);
    executable_image rewritten(*pe.get_buffer());
    require(reinterpret_cast<uint64_t(*)()>(rewritten.address + 0x1000)() ==
            reinterpret_cast<uint64_t>(rewritten.address + 0x1300), "LEA target changed");
    std::cout << "RIP-relative LEA: passed\n";
}

void unwind_regression(const fs::path& directory) {
    const auto input = directory / "unwind.exe";
    write_synthetic_pe(input, {0x48, 0x89, 0xC8, 0x4C, 0x01, 0xE0, 0xC3}); // ADD RAX, R12
    pe64 pe(input.string());
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    auto function = isolated_function(7);
    function.mutateobf = true;
    obfuscator obf(&pe);
    obf.create_functions({function});
    obf.run(section, false);
    executable_image image(*pe.get_buffer());
    const auto moved = 0x1005 + *reinterpret_cast<int32_t*>(image.address + 0x1001);
    uint32_t control = moved;
    ZydisDisassembledInstruction decoded{};
    for (;;) {
        require(ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                reinterpret_cast<uint64_t>(image.address + control), image.address + control, 15, &decoded)),
                "couldn't decode unwind test function");
        if (decoded.info.mnemonic == ZYDIS_MNEMONIC_NOT) break;
        control += decoded.info.length;
        require(control < moved + 100, "ADD mutation wasn't generated");
    }
    const auto directory_entry = pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto entries = reinterpret_cast<RUNTIME_FUNCTION*>(image.address + directory_entry.VirtualAddress);
    RUNTIME_FUNCTION* entry = nullptr;
    for (size_t i = 0; i < directory_entry.Size / sizeof(RUNTIME_FUNCTION); ++i)
        if (entries[i].BeginAddress <= control && control < entries[i].EndAddress) entry = entries + i;
    require(entry != nullptr, "generated code lacks unwind coverage");
    alignas(16) uint64_t stack[16]{};
    stack[8] = 0x12345678;
    stack[7] = 0xABCDEF0123456789;
    stack[6] = 25;
    CONTEXT context{};
    context.Rip = reinterpret_cast<uint64_t>(image.address + control);
    context.Rsp = reinterpret_cast<uint64_t>(&stack[6]);
    context.R12 = 0;
    void* handler_data = nullptr;
    DWORD64 frame = 0;
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, reinterpret_cast<uint64_t>(image.address), context.Rip,
                     entry, &context, &handler_data, &frame, nullptr);
    require(context.Rip == stack[8] && context.Rsp == reinterpret_cast<uint64_t>(&stack[9]),
            "Windows couldn't unwind generated stack allocations");
    require(context.R12 == stack[7], "Windows couldn't restore saved nonvolatile register");
    std::cout << "Windows RtlVirtualUnwind restored RSP, RIP, and R12: passed\n";
}

void pdb_and_existing_unwind_regression(const fs::path& fixture, const fs::path& directory) {
    std::ifstream source(fixture, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(source)), {});
    const auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes.data() + dos->e_lfanew);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {};
    const auto input = directory / "fallback.exe";
    auto fallback = input;
    fallback.replace_extension(".pdb");
    fs::remove(fallback);
    std::ofstream modified(input, std::ios::binary);
    modified.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    modified.close();
    pe64 missing(input.string());
    bool rejected = false;
    try { pdbparser parser(&missing); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "missing PDB wasn't rejected");
    auto original_pdb = fixture;
    original_pdb.replace_extension(".pdb");
    fs::copy_file(original_pdb, fallback, fs::copy_options::overwrite_existing);
    std::vector<pdbparser::sym_func> functions;
    { pdbparser parser(&missing); functions = parser.parse_functions(); }
    require(!functions.empty(), "sibling PDB fallback failed after previous load error");
    auto section = missing.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    const auto old_entry = missing.get_nt()->OptionalHeader.AddressOfEntryPoint;
    obfuscator obf(&missing);
    obf.create_functions(functions);
    obf.run(section, false);
    const auto image = missing.get_buffer()->data();
    const auto moved = image[old_entry] == 0xE9 ?
        old_entry + 5 + *reinterpret_cast<int32_t*>(image + old_entry + 1) : old_entry;
    const auto exception = missing.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto entries = reinterpret_cast<RUNTIME_FUNCTION*>(image + exception.VirtualAddress);
    bool covered = false;
    for (size_t i = 0; i < exception.Size / sizeof(RUNTIME_FUNCTION); ++i)
        covered |= entries[i].BeginAddress <= moved && moved < entries[i].EndAddress;
    require(covered, "moved nonleaf function lost its original unwind information");
    std::cout << "Sibling PDB fallback, failed-load cleanup, and original unwind coverage: passed\n";
}

DWORD run_process(const fs::path& executable, const fs::path& argument = {}, bool encode_names = false) {
    auto command = L"\"" + executable.wstring() + L"\"";
    if (!argument.empty()) command += L" \"" + argument.wstring() + L"\"";
    if (encode_names) command += L" --encode-import-names";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION process{};
    require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &startup, &process) != FALSE, "couldn't launch test process");
    const auto wait_result = WaitForSingleObject(process.hProcess, 10000);
    if (wait_result != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 1);
    DWORD exit_code = 0;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    require(wait_result == WAIT_OBJECT_0, "test process timed out");
    return exit_code;
}

void import_name_regression(const fs::path& fixture, const fs::path& cli, const fs::path& directory) {
    pe64 pe(fixture.string());
    const auto original = pe.read_imports();
    require(std::any_of(original.begin(), original.end(), [](const auto& item) { return item.by_ordinal; }),
            "ordinal import fixture wasn't linked by ordinal");
    auto section = pe.create_section(".0Dev", 1000000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator obf(&pe);
    obf.create_functions({});
    obf.run(section, true, true);
    for (const auto& item : original) {
        require(memcmp(pe.checked_rva(item.dll_name_rva, item.dll.size()), item.dll.data(), item.dll.size()) != 0,
                "original DLL name wasn't encoded");
        if (!item.by_ordinal)
            require(memcmp(pe.checked_rva(item.symbol_name_rva, item.name.size()), item.name.data(), item.name.size()) != 0,
                    "original API name wasn't encoded");
    }
    const auto bootstrap = pe.read_imports();
    require(bootstrap.size() == 4 && std::all_of(bootstrap.begin(), bootstrap.end(), [](const auto& item) {
        return item.dll == "kernel32.dll";
    }), "loader-visible import table wasn't reduced to bootstrap APIs");
    const auto output = directory / "encoded-imports.exe";
    pe.save_to_disk(output.string(), section, obf.get_added_size());
    pe64 reloaded(output.string());
    require(reloaded.read_imports().size() == 4, "encoded import output couldn't be parsed again");
    { pdbparser pdb(&reloaded); require(!pdb.parse_functions().empty(), "serialized CodeView pointers are invalid"); }
    auto serialized = *reloaded.get_buffer_not_relocated();
    DWORD header_sum = 0, checksum = 0;
    require(CheckSumMappedFile(serialized.data(), static_cast<DWORD>(serialized.size()), &header_sum, &checksum) &&
            header_sum == checksum, "serialized PE checksum is invalid");
    require(run_process(output) == 73, "encoded name/ordinal imports failed at runtime");
    const auto cli_input = directory / "encoded-cli.exe";
    fs::copy_file(fixture, cli_input, fs::copy_options::overwrite_existing);
    require(run_process(cli, cli_input, true) == 0, "CLI import-name option failed");
    require(run_process(directory / "encoded-cli.obf.exe") == 73, "CLI encoded-import output failed");
    std::cout << "Encoded DLL/API names, named/ordinal resolution, and import-page protection restoration: passed\n";
}

void pe_validation_regression(const fs::path& directory) {
    const auto valid = directory / "valid-input.exe";
    write_synthetic_pe(valid, {0xB8, 73, 0, 0, 0, 0xC3});
    std::ifstream stream(valid, std::ios::binary);
    const std::vector<uint8_t> original((std::istreambuf_iterator<char>(stream)), {});
    auto reject = [&](std::vector<uint8_t> bytes) {
        const auto input = directory / "invalid-input.exe";
        std::ofstream output(input, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        output.close();
        bool failed = false;
        try { pe64 pe(input.string()); }
        catch (const std::exception&) { failed = true; }
        require(failed, "malformed PE input wasn't rejected");
    };
    reject({});
    reject(std::vector<uint8_t>(63));
    auto mutate = [&](auto change) {
        auto bytes = original;
        auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes.data() + dos->e_lfanew);
        change(*dos, *nt, IMAGE_FIRST_SECTION(nt));
        reject(std::move(bytes));
    };
    mutate([](auto& dos, auto&, auto) { dos.e_lfanew = -1; });
    mutate([](auto& dos, auto&, auto) { dos.e_lfanew = INT32_MAX; });
    mutate([](auto&, auto& nt, auto) { nt.Signature = 0; });
    mutate([](auto&, auto& nt, auto) { nt.OptionalHeader.FileAlignment = 0; });
    mutate([](auto&, auto& nt, auto) { nt.OptionalHeader.SectionAlignment = 3; });
    mutate([](auto&, auto& nt, auto) { nt.OptionalHeader.SizeOfImage = UINT32_MAX; });
    mutate([](auto&, auto& nt, auto) { nt.FileHeader.NumberOfSections = UINT16_MAX; });
    mutate([](auto&, auto&, auto sections) { sections[0].PointerToRawData = UINT32_MAX; });
    mutate([](auto&, auto&, auto sections) { sections[0].VirtualAddress = 0; });
    mutate([](auto&, auto& nt, auto) {
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {UINT32_MAX - 5, 40};
    });
    mutate([](auto&, auto& nt, auto) {
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x1200, 8};
    });
    mutate([](auto&, auto& nt, auto) {
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x1200, 19};
    });
    mutate([](auto&, auto& nt, auto) {
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT] = {0x1200, 31};
    });
    pe64 pe(valid.string());
    bool overflow = false;
    try { pe.align(UINT32_MAX - 1, 0x1000); }
    catch (const std::runtime_error&) { overflow = true; }
    require(overflow, "alignment overflow wasn't rejected");
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    const auto output = directory / "preserved-output.exe";
    { std::ofstream marker(output, std::ios::binary); marker << "previous good output"; }
    HANDLE lock = CreateFileW(output.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    require(lock != INVALID_HANDLE_VALUE, "couldn't lock output regression file");
    bool failed = false;
    try { pe.save_to_disk(output.string(), section, 0x1000); }
    catch (const std::runtime_error&) { failed = true; }
    CloseHandle(lock);
    require(failed, "locked output wasn't reported as a failed replacement");
    std::ifstream marker(output, std::ios::binary);
    require(std::string((std::istreambuf_iterator<char>(marker)), {}) == "previous good output",
            "failed output replacement destroyed previous data");
    for (const auto& file : fs::directory_iterator(directory))
        require(file.path().filename().wstring().find(L"preserved-output.exe.tmp.") == std::wstring::npos,
                "failed output replacement left a temporary file");
    std::cout << "Malformed PE ranges/tables, integer overflow, and atomic output replacement: passed\n";
}

void base_relocation_regression(const fs::path& directory) {
    std::vector<uint8_t> code{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xC3};
    const uint64_t pointer = 0x140001300;
    memcpy(code.data() + 2, &pointer, sizeof(pointer));
    const auto input = directory / "absolute-address.exe";
    write_synthetic_pe(input, code);
    pe64 pe(input.string());
    pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x1200, 12};
    const IMAGE_BASE_RELOCATION block{0x1000, 12};
    memcpy(pe.checked_rva(0x1200, 12), &block, sizeof(block));
    const uint16_t entries[]{0xA002, 0};
    memcpy(pe.checked_rva(0x1208, 4), entries, sizeof(entries));
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    auto function = isolated_function(static_cast<uint32_t>(code.size()));
    function.movobf = function.antidisassembly = function.ctfflattening = true;
    obfuscator obf(&pe);
    obf.create_functions({function});
    obf.run(section, false);
    const auto fixups = pe.read_relocations();
    require(fixups.size() == 1 && fixups.front().rva >= section->VirtualAddress && fixups.front().rva != 0x1002,
            "absolute relocation remained in the overwritten source function");
    auto mapped = static_cast<uint8_t*>(VirtualAlloc(nullptr, pe.get_buffer()->size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    require(mapped != nullptr, "couldn't map ASLR regression image");
    memcpy(mapped, pe.get_buffer()->data(), pe.get_buffer()->size());
    const auto delta = reinterpret_cast<uint64_t>(mapped) - pe.get_nt()->OptionalHeader.ImageBase;
    for (const auto& fixup : fixups) {
        uint64_t value;
        memcpy(&value, mapped + fixup.rva, sizeof(value));
        value += delta;
        memcpy(mapped + fixup.rva, &value, sizeof(value));
    }
    DWORD protection = 0;
    require(VirtualProtect(mapped, pe.get_buffer()->size(), PAGE_EXECUTE_READ, &protection) != FALSE,
            "couldn't protect ASLR regression image");
    FlushInstructionCache(GetCurrentProcess(), mapped, pe.get_buffer()->size());
    const auto actual = reinterpret_cast<uint64_t(*)()>(mapped + 0x1000)();
    const auto expected = reinterpret_cast<uint64_t>(mapped + 0x1300);
    VirtualFree(mapped, 0, MEM_RELEASE);
    require(actual == expected, "rebased absolute instruction produced the wrong address");
    std::cout << "Moved DIR64 relocation and execution at a different image base: passed\n";
}

void delay_import_regression(const fs::path& fixture, const fs::path& directory) {
    pe64 pe(fixture.string());
    const auto imports = pe.read_imports();
    require(std::any_of(imports.begin(), imports.end(), [](const auto& item) { return item.delayed && item.by_ordinal; }),
            "delay-load ordinal fixture is missing");
    std::vector<pdbparser::sym_func> functions;
    { pdbparser parser(&pe); functions = parser.parse_functions(); }
    std::erase_if(functions, [](const auto& function) { return function.name != "main"; });
    require(functions.size() == 1, "couldn't find delay-load main function");
    auto section = pe.create_section(".0Dev", 1000000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator obf(&pe);
    obf.create_functions(functions);
    obf.run(section, true);
    const auto text_rva = pe.get_section(".text")->VirtualAddress;
    const auto original_rva = text_rva + functions.front().offset;
    const auto image = pe.get_buffer()->data();
    require(image[original_rva] == 0xE9, "delay-load main wasn't relocated");
    const auto moved = original_rva + 5 + *reinterpret_cast<int32_t*>(image + original_rva + 1);
    size_t thunks = 0;
    for (uint32_t offset = 0; offset < functions.front().size;) {
        ZydisDisassembledInstruction instruction{};
        require(ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                    reinterpret_cast<uint64_t>(image + moved + offset), image + moved + offset,
                    functions.front().size - offset, &instruction)), "couldn't inspect delay-load output");
        if (instruction.info.mnemonic == ZYDIS_MNEMONIC_CALL && image[moved + offset] == 0xE8) {
            const auto target = moved + offset + instruction.info.length +
                                *reinterpret_cast<int32_t*>(image + moved + offset + 1);
            if (image[target] == 0x4C && image[target + 1] == 0x8D && image[target + 2] == 0x1D) ++thunks;
        }
        offset += instruction.info.length;
    }
    require(thunks >= 2, "delay-load call sites weren't actually redirected");
    const auto output = directory / "delay-imports.exe";
    pe.save_to_disk(output.string(), section, obf.get_added_size());
    require(run_process(output) == 73, "delay-loaded named/ordinal imports failed after rewriting");
    std::cout << "Real delay-loaded named/ordinal imports through generated thunks: passed\n";
}

void pdb_identity_regression(const fs::path& fixture, const fs::path& other, const fs::path& directory) {
    pe64 pe(fixture.string());
    auto bytes = *pe.get_buffer_not_relocated();
    const auto debug = pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    bool changed = false;
    for (size_t offset = 0; offset + sizeof(IMAGE_DEBUG_DIRECTORY) <= debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const auto entry = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(pe.checked_rva(debug.VirtualAddress + offset, sizeof(IMAGE_DEBUG_DIRECTORY)));
        if (entry->Type != IMAGE_DEBUG_TYPE_CODEVIEW) continue;
        bytes.at(entry->PointerToRawData + 24) = 0; // Keep GUID/age, force sibling fallback.
        changed = true;
        break;
    }
    require(changed, "fixture has no CodeView identity");
    const auto input = directory / "mismatched.exe";
    { std::ofstream file(input, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    auto wrong_pdb = other;
    wrong_pdb.replace_extension(".pdb");
    fs::copy_file(wrong_pdb, directory / "mismatched.pdb", fs::copy_options::overwrite_existing);
    pe64 bad(input.string());
    bool rejected = false;
    try { pdbparser pdb(&bad); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "PDB identity mismatch wasn't rejected");
    { pdbparser good(&pe); require(!good.parse_functions().empty(), "PDB cleanup after mismatch failed"); }
    std::cout << "PDB GUID/age mismatch rejection and subsequent valid load: passed\n";
}

void debug_overlay_regression(const fs::path& fixture, const fs::path& directory) {
    pe64 original(fixture.string());
    auto bytes = *original.get_buffer_not_relocated();
    const auto debug = original.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    bool moved = false;
    for (size_t offset = 0; offset < debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const auto source = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(original.checked_rva(debug.VirtualAddress + offset, sizeof(IMAGE_DEBUG_DIRECTORY)));
        if (source->Type != IMAGE_DEBUG_TYPE_CODEVIEW) continue;
        auto entry = *source;
        const std::vector<uint8_t> record(bytes.begin() + entry.PointerToRawData,
                                          bytes.begin() + entry.PointerToRawData + entry.SizeOfData);
        uint32_t file_offset = 0;
        const auto sections = IMAGE_FIRST_SECTION(original.get_nt());
        for (size_t i = 0; i < original.get_nt()->FileHeader.NumberOfSections; ++i) {
            const auto rva = debug.VirtualAddress + offset;
            if (rva >= sections[i].VirtualAddress && rva + sizeof(entry) <=
                uint64_t(sections[i].VirtualAddress) + sections[i].SizeOfRawData)
                file_offset = sections[i].PointerToRawData + static_cast<uint32_t>(rva - sections[i].VirtualAddress);
        }
        require(file_offset != 0, "couldn't locate serialized debug directory");
        entry.PointerToRawData = static_cast<DWORD>(bytes.size());
        entry.AddressOfRawData = 0;
        bytes.insert(bytes.end(), record.begin(), record.end());
        memcpy(bytes.data() + file_offset, &entry, sizeof(entry));
        moved = true;
        break;
    }
    require(moved, "fixture has no CodeView record to move");
    const auto input = directory / "file-only-debug.exe";
    { std::ofstream file(input, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    pe64 pe(input.string());
    { pdbparser pdb(&pe); require(!pdb.parse_functions().empty(), "file-only CodeView data wasn't readable"); }
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator obf(&pe);
    obf.create_functions({});
    obf.run(section, true);
    const auto output = directory / "file-only-debug.obf.exe";
    pe.save_to_disk(output.string(), section, obf.get_added_size());
    pe64 reloaded(output.string());
    { pdbparser pdb(&reloaded); require(!pdb.parse_functions().empty(), "file-only debug record wasn't preserved"); }
    require(run_process(output) == 73, "file-only debug output didn't execute");
    bytes.push_back(0x41);
    const auto bad = directory / "unknown-overlay.exe";
    { std::ofstream file(bad, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    bool rejected = false;
    try { pe64 unsupported(bad.string()); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "unrecognized file overlay was silently discarded");
    std::cout << "File-only CodeView preservation and unknown-overlay rejection: passed\n";
}

void supported_encoding_regression(const fs::path& fixture, const fs::path& delay_fixture) {
    pe64 pe(fixture.string());
    const auto names = pe.read_imports();
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    IMAGE_TLS_DIRECTORY64 tls{};
    tls.AddressOfCallBacks = pe.get_nt()->OptionalHeader.ImageBase + section->VirtualAddress + 0x200;
    memcpy(pe.checked_rva(section->VirtualAddress + 0x100, sizeof(tls)), &tls, sizeof(tls));
    const uint64_t callback = pe.get_nt()->OptionalHeader.ImageBase + pe.get_nt()->OptionalHeader.AddressOfEntryPoint;
    memcpy(pe.checked_rva(section->VirtualAddress + 0x200, 8), &callback, 8);
    pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = {section->VirtualAddress + 0x100, sizeof(tls)};
    obfuscator obf(&pe);
    obf.create_functions({});
    bool rejected = false;
    try { obf.run(section, true, true); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "TLS callbacks weren't rejected before import-name encoding");
    for (const auto& item : names)
        require(pe.read_string(item.dll_name_rva) == item.dll, "rejected encoding modified import strings");
    pe64 delayed(delay_fixture.string());
    section = delayed.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator delay_obf(&delayed);
    delay_obf.create_functions({});
    rejected = false;
    try { delay_obf.run(section, true, true); }
    catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "delay-import/name-encoding incompatibility wasn't rejected");
    std::cout << "Unsupported TLS/delay name-encoding combinations rejected without string changes: passed\n";
}

void original_unwind_relocation_regression(const fs::path& directory) {
    const auto input = directory / "original-unwind.exe";
    write_synthetic_pe(input, {0x48, 0x83, 0xEC, 0x28, 0xB8, 73, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3});
    pe64 pe(input.string());
    const uint8_t info[]{1, 4, 1, 0, 4, 0x42, 0, 0}; // Original ALLOC_SMALL 40-byte prologue.
    memcpy(pe.checked_rva(0x1200, sizeof(info)), info, sizeof(info));
    const RUNTIME_FUNCTION original{0x1000, 0x100E, 0x1200};
    memcpy(pe.checked_rva(0x1210, sizeof(original)), &original, sizeof(original));
    pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {0x1210, sizeof(original)};
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator obf(&pe);
    obf.create_functions({isolated_function(14)});
    obf.run(section, false);
    executable_image image(*pe.get_buffer());
    require(reinterpret_cast<int(*)()>(image.address + 0x1000)() == 73, "moved nonleaf function didn't execute");
    const auto moved = 0x1005 + *reinterpret_cast<int32_t*>(image.address + 0x1001);
    const auto directory_entry = pe.get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    auto entries = reinterpret_cast<RUNTIME_FUNCTION*>(image.address + directory_entry.VirtualAddress);
    RUNTIME_FUNCTION* entry = nullptr;
    for (size_t i = 0; i < directory_entry.Size / sizeof(RUNTIME_FUNCTION); ++i)
        if (entries[i].BeginAddress == moved) entry = entries + i;
    require(entry && entry->UnwindData == 0x1200, "original unwind record wasn't attached to the moved range");
    uint64_t stack[16]{};
    stack[8] = 0x87654321;
    CONTEXT context{};
    context.Rsp = reinterpret_cast<uint64_t>(&stack[3]);
    context.Rip = reinterpret_cast<uint64_t>(image.address + moved + 4);
    void* handler = nullptr;
    DWORD64 frame = 0;
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, reinterpret_cast<uint64_t>(image.address), context.Rip,
                     entry, &context, &handler, &frame, nullptr);
    require(context.Rip == stack[8] && context.Rsp == reinterpret_cast<uint64_t>(&stack[9]),
            "Windows couldn't unwind the relocated original prologue");
    std::cout << "Original nonleaf unwind record moved and interpreted by Windows: passed\n";
}

void entry_regression(const fs::path& fixture, const fs::path& cli, const fs::path& directory) {
    const auto input = directory / "entry.EXE";
    fs::copy_file(fixture, input, fs::copy_options::overwrite_existing);
    pe64 pe(input.string());
    auto section = pe.create_section(".0Dev", 100000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE);
    obfuscator obf(&pe);
    obf.create_functions({});
    obf.run(section, true);
    const auto output = directory / "entry.obf.exe";
    pe.save_to_disk(output.string(), section, obf.get_added_size());
    require(run_process(output) == 73, "rewritten entry didn't reach original entry");
    std::cout << "Rewritten EXE entry executed successfully\n";
    require(run_process(cli, input) == 0, "CLI obfuscation failed");
    require(run_process(directory / "entry.obf.EXE") == 73, "CLI output didn't reach original entry");
    require(run_process(cli, directory / "missing.exe") == 1, "CLI errors must return failure");
    std::cout << "PDB -> CLI -> rewritten EXE: passed\n";
    // Header dispatch only: native images are inspected, never loaded as drivers.
    for (const bool dll : {true, false}) {
        std::ifstream source(fixture, std::ios::binary);
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(source)), {});
        auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes.data() + dos->e_lfanew);
        const auto original_entry = nt->OptionalHeader.AddressOfEntryPoint;
        if (dll) nt->FileHeader.Characteristics |= IMAGE_FILE_DLL;
        else nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_NATIVE;
        const auto input_image = directory / (dll ? "retained.dll" : "retained.sys");
        std::ofstream modified(input_image, std::ios::binary);
        modified.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        modified.close();
        require(run_process(cli, input_image) == 0, "CLI rejected a DLL/native image");
        const auto output_image = directory / (dll ? "retained.obf.dll" : "retained.obf.sys");
        pe64 rewritten(output_image.string());
        require(rewritten.get_nt()->OptionalHeader.AddressOfEntryPoint == original_entry,
                "DLL/native image entry point was replaced");
    }
    std::cout << "DLL/native-subsystem entry-point retention: passed\n";
}

int main(int argc, char** argv) {
    try {
        require(argc == 4, "expected entry fixture, CLI, and delay fixture paths");
        const auto directory = fs::current_path() / "regression-output";
        fs::create_directories(directory);
        fs::copy_file(fs::absolute(argv[1]).parent_path() / "import_fixture.dll", directory / "import_fixture.dll",
                      fs::copy_options::overwrite_existing);
        selection_regression();
        arithmetic_regression(directory);
        feature_regression(directory);
        unwind_regression(directory);
        pdb_and_existing_unwind_regression(fs::absolute(argv[1]), directory);
        entry_regression(fs::absolute(argv[1]), fs::absolute(argv[2]), directory);
        import_name_regression(fs::absolute(argv[1]), fs::absolute(argv[2]), directory);
        pe_validation_regression(directory);
        base_relocation_regression(directory);
        delay_import_regression(fs::absolute(argv[3]), directory);
        pdb_identity_regression(fs::absolute(argv[1]), fs::absolute(argv[3]), directory);
        debug_overlay_regression(fs::absolute(argv[1]), directory);
        supported_encoding_regression(fs::absolute(argv[1]), fs::absolute(argv[3]));
        original_unwind_relocation_regression(directory);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
