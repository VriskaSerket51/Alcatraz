#include "../obfuscator.h"
#include <array>

std::vector<uint8_t> obfuscator::build_import_bootstrap(PIMAGE_SECTION_HEADER section) {
    if (imports.empty()) return {};
    const auto nt = pe->get_nt();
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size)
        throw std::runtime_error("import-name encoding cannot be combined with delay imports; use IAT indirection instead");
    const auto tls_directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_directory.Size) {
        const auto tls = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(
            pe->checked_rva(tls_directory.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64)));
        if (tls->AddressOfCallBacks) {
            if (tls->AddressOfCallBacks < nt->OptionalHeader.ImageBase)
                throw std::runtime_error("invalid TLS callback table");
            const auto callbacks = pe->checked_rva(tls->AddressOfCallBacks - nt->OptionalHeader.ImageBase, 8);
            if (*reinterpret_cast<const uint64_t*>(callbacks))
                throw std::runtime_error("import-name encoding requires an EXE without TLS callbacks");
        }
    }
    struct encoded_string { uint32_t rva, length; uint8_t key; };
    std::map<uint32_t, encoded_string> strings;
    auto plan_string = [&](uint32_t rva, const std::string& value) {
        if (strings.contains(rva)) return;
        const auto length = static_cast<uint32_t>(value.size() + 1);
        pe->checked_rva(rva, length);
        bool contained = false;
        const auto sections = IMAGE_FIRST_SECTION(nt);
        for (size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i)
            contained |= rva >= sections[i].VirtualAddress && uint64_t(rva) + length <=
                         uint64_t(sections[i].VirtualAddress) + std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (!contained) throw std::runtime_error("import string crosses section boundaries");
        for (const auto& [_, previous] : strings)
            if (rva < uint64_t(previous.rva) + previous.length && uint64_t(rva) + length > previous.rva)
                throw std::runtime_error("overlapping import strings cannot be encoded");
        strings.emplace(rva, encoded_string{rva, length, static_cast<uint8_t>(1 + rand() % 255)});
    };
    for (const auto& item : imports) {
        plan_string(item.dll_name_rva, item.dll);
        if (!item.by_ordinal) plan_string(item.symbol_name_rva, item.name);
    }
    auto append = [&](const void* data, size_t size, uint32_t alignment = 1) -> uint32_t {
        total_size_used = pe->align(total_size_used, alignment);
        if (total_size_used > section->Misc.VirtualSize || size > section->Misc.VirtualSize - total_size_used)
            throw std::runtime_error("bootstrap imports exceed output section capacity");
        const auto rva = section->VirtualAddress + total_size_used;
        memcpy(pe->checked_rva(rva, size), data, size);
        total_size_used += static_cast<uint32_t>(size);
        return rva;
    };
    const char kernel[] = "kernel32.dll";
    const auto kernel_name = append(kernel, sizeof(kernel));
    constexpr std::array<const char*, 4> api_names{"LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"};
    std::array<uint64_t, 5> names{};
    for (size_t index = 0; index < api_names.size(); ++index) {
        std::vector<uint8_t> name(2 + strlen(api_names[index]) + 1, 0);
        memcpy(name.data() + 2, api_names[index], name.size() - 2);
        names[index] = append(name.data(), name.size(), 2);
    }
    const auto lookup = append(names.data(), sizeof(names), 8);
    const auto iat = append(names.data(), sizeof(names), 8);
    IMAGE_IMPORT_DESCRIPTOR descriptors[2]{};
    descriptors[0].OriginalFirstThunk = lookup;
    descriptors[0].FirstThunk = iat;
    descriptors[0].Name = kernel_name;
    const auto descriptor_rva = append(descriptors, sizeof(descriptors), 4);

    CodeHolder generated;
    generated.init(rt.environment());
    x86::Assembler a(&generated);
    const auto failure = a.newLabel();
    const auto success = a.newLabel();
    const std::array<x86::Gp, 15> saved{x86::rax, x86::rcx, x86::rdx, x86::rbx, x86::rbp,
        x86::rsi, x86::rdi, x86::r8, x86::r9, x86::r10, x86::r11, x86::r12, x86::r13, x86::r14, x86::r15};
    a.pushfq();
    for (const auto& reg : saved) a.push(reg);
    // 32-byte shadow space, six volatile XMM registers, and a protection DWORD.
    a.sub(x86::rsp, 136);
    for (uint32_t i = 0; i < 6; ++i) a.movdqu(x86::ptr(x86::rsp, 32 + i * 16), x86::xmm(i));
    auto peb = x86::qword_ptr_abs(0x60);
    peb.setSegment(x86::gs);
    a.mov(x86::rbx, peb);
    a.mov(x86::rbx, x86::qword_ptr(x86::rbx, 0x10));
    auto protect = [&](uint32_t rva, uint32_t size, bool restore) {
        a.lea(x86::rcx, x86::ptr(x86::rbx, rva));
        a.mov(x86::edx, size);
        if (restore) a.mov(x86::r8d, x86::dword_ptr(x86::rsp, 128));
        else a.mov(x86::r8d, PAGE_READWRITE);
        a.lea(x86::r9, x86::ptr(x86::rsp, 128));
        a.call(x86::qword_ptr(x86::rbx, iat + 16));
        a.test(x86::eax, x86::eax);
        a.jz(failure);
    };
    auto decode = [&](uint32_t rva) {
        const auto& encoded = strings.at(rva);
        protect(rva, encoded.length, false);
        a.lea(x86::r10, x86::ptr(x86::rbx, rva));
        a.mov(x86::ecx, encoded.length);
        const auto loop = a.newLabel();
        a.bind(loop);
        a.xor_(x86::byte_ptr(x86::r10), encoded.key);
        a.inc(x86::r10);
        a.dec(x86::ecx);
        a.jnz(loop);
        protect(rva, encoded.length, true);
    };
    // Decode each shared string exactly once. Original bytes are restored at
    // runtime, preserving programs that also reference their import-name strings.
    for (const auto& [rva, _] : strings) decode(rva);
    uint32_t current_dll = UINT32_MAX;
    for (const auto& item : imports) {
        if (item.dll_name_rva != current_dll) {
            a.lea(x86::rcx, x86::ptr(x86::rbx, item.dll_name_rva));
            a.call(x86::qword_ptr(x86::rbx, iat));
            a.test(x86::rax, x86::rax);
            a.jz(failure);
            a.mov(x86::r12, x86::rax);
            current_dll = item.dll_name_rva;
        }
        a.mov(x86::rcx, x86::r12);
        if (item.by_ordinal) a.mov(x86::edx, item.ordinal);
        else a.lea(x86::rdx, x86::ptr(x86::rbx, item.symbol_name_rva));
        a.call(x86::qword_ptr(x86::rbx, iat + 8));
        a.test(x86::rax, x86::rax);
        a.jz(failure);
        a.mov(x86::r13, x86::rax);
        protect(item.slot_rva, 8, false);
        a.mov(x86::qword_ptr(x86::rbx, item.slot_rva), x86::r13);
        protect(item.slot_rva, 8, true);
    }
    a.jmp(success);
    a.bind(failure);
    a.mov(x86::ecx, ERROR_PROC_NOT_FOUND);
    a.call(x86::qword_ptr(x86::rbx, iat + 24));
    a.ud2();
    a.bind(success);
    for (uint32_t i = 0; i < 6; ++i) a.movdqu(x86::xmm(i), x86::ptr(x86::rsp, 32 + i * 16));
    a.add(x86::rsp, 136);
    for (auto reg = saved.rbegin(); reg != saved.rend(); ++reg) a.pop(*reg);
    a.popfq();
    if (a.finalize()) throw std::runtime_error("couldn't finalize import bootstrap");
    const auto& bytes = generated.sectionById(0)->buffer();
    std::vector<uint8_t> result(bytes.data(), bytes.data() + bytes.size());
    for (const auto& [rva, encoded] : strings) {
        auto data = pe->checked_rva(rva, encoded.length);
        for (size_t i = 0; i < encoded.length; ++i) data[i] ^= encoded.key;
    }
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {descriptor_rva, sizeof(descriptors)};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = {iat, sizeof(names)};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT] = {};
    return result;
}
