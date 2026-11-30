#include "../obfuscator.h"

void obfuscator::add_custom_entry(PIMAGE_SECTION_HEADER new_section, bool encode_import_names) {
    const auto nt = pe->get_nt();
    if ((nt->FileHeader.Characteristics & IMAGE_FILE_DLL) ||
        nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE)
        throw std::runtime_error("custom entry is supported only for user-mode executables");
    const auto bootstrap = encode_import_names ? build_import_bootstrap(new_section) : std::vector<uint8_t>{};

    // Generate a position-independent tail jump; preserve incoming registers and flags.
    CodeHolder stub;
    stub.init(rt.environment());
    x86::Assembler emitter(&stub);
    emitter.pushfq();
    emitter.push(x86::rax);
    emitter.push(x86::rcx);
    auto peb = x86::qword_ptr_abs(0x60);
    peb.setSegment(x86::gs);
    emitter.mov(x86::rax, peb);
    emitter.mov(x86::rax, x86::qword_ptr(x86::rax, 0x10));
    emitter.mov(x86::ecx, x86::dword_ptr(x86::rax, new_section->VirtualAddress));
    emitter.xor_(x86::ecx, nt->OptionalHeader.SizeOfStackCommit);
    emitter.ror(x86::ecx, nt->FileHeader.TimeDateStamp & 31);
    emitter.add(x86::rax, x86::rcx);
    emitter.xchg(x86::qword_ptr(x86::rsp, 8), x86::rax);
    emitter.pop(x86::rcx);
    emitter.push(x86::qword_ptr(x86::rsp, 8));
    emitter.popfq();
    emitter.lea(x86::rsp, x86::ptr(x86::rsp, 16));
    emitter.jmp(x86::qword_ptr(x86::rsp, -16));

    const auto& bytes = stub.sectionById(0)->buffer();
    const auto entry_rva = new_section->VirtualAddress + total_size_used;
    const auto combined_size = bootstrap.size() + bytes.size();
    if (bytes.size() == 0 || total_size_used > new_section->Misc.VirtualSize ||
        combined_size > new_section->Misc.VirtualSize - total_size_used)
        throw std::runtime_error("custom entry exceeds the output section");
    memcpy(pe->get_buffer()->data() + entry_rva, bootstrap.data(), bootstrap.size());
    memcpy(pe->get_buffer()->data() + entry_rva + bootstrap.size(), bytes.data(), bytes.size());
    total_size_used += static_cast<uint32_t>(combined_size);
    nt->OptionalHeader.AddressOfEntryPoint = entry_rva;
    entry_instructions = instructions_from_jit(pe->get_buffer()->data() + entry_rva,
                                               static_cast<uint32_t>(combined_size));
    uint64_t offset = 0;
    for (auto& instruction : entry_instructions) {
        instruction.relocated_address = reinterpret_cast<uint64_t>(pe->get_buffer()->data()) + entry_rva + offset;
        offset += instruction.zyinstr.info.length;
    }
    std::map<uint64_t, int> targets;
    for (const auto& instruction : entry_instructions) targets[instruction.relocated_address] = instruction.inst_id;
    for (auto& instruction : entry_instructions) {
        if (!instruction.isjmpcall || !instruction.has_relative) continue;
        uint64_t target = 0;
        if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction.zyinstr.info, &instruction.zyinstr.operands[0],
                                                  instruction.relocated_address, &target)) || !targets.contains(target))
            throw std::runtime_error("invalid bootstrap branch target");
        instruction.relative.target_inst_id = targets.at(target);
    }
}
