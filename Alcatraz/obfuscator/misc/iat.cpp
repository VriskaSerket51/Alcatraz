#include "../obfuscator.h"

bool obfuscator::obfuscate_iat_call(std::vector<function_t>::iterator& func,
                                   std::vector<instruction_t>::iterator& instruction) {
    const auto& decoded = instruction->zyinstr;
    const auto& operand = decoded.operands[0];
    if ((decoded.info.mnemonic != ZYDIS_MNEMONIC_CALL &&
         decoded.info.mnemonic != ZYDIS_MNEMONIC_JMP) ||
        operand.type != ZYDIS_OPERAND_TYPE_MEMORY || operand.mem.base != ZYDIS_REGISTER_RIP)
        return false;
    uint64_t slot = 0;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&decoded.info, &operand,
                                              instruction->runtime_address, &slot)))
        throw std::runtime_error("couldn't resolve import slot");
    const auto directory = pe->get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    const auto base = reinterpret_cast<uint64_t>(pe->get_buffer()->data());
    const auto rva = slot - base;
    const bool declared_slot = std::any_of(imports.begin(), imports.end(),
        [&](const auto& item) { return item.slot_rva == rva; });
    if (!declared_slot && (!directory.VirtualAddress || rva < directory.VirtualAddress ||
        rva + sizeof(uint64_t) > uint64_t(directory.VirtualAddress) + directory.Size ||
        rva % sizeof(uint64_t) != 0))
        return false;

    auto target = iat_targets.find(slot);
    if (target == iat_targets.end()) {
        const int id = static_cast<int>(functions.size() + iat_thunks.size());
        function_t thunk(id, "import thunk", UINT32_MAX, 0);
        // Windows x64 calls allow R11 as a volatile scratch register. LEA and JMP
        // preserve flags, all argument registers (including AL), and the stack.
        const int32_t salt = 1 + rand() % 4096;
        instruction_t address{};
        address.load(id, {0x4C, 0x8D, 0x1D, 0, 0, 0, 0});
        address.location_of_data = slot + salt;
        CodeHolder generated;
        generated.init(rt.environment());
        x86::Assembler emitter(&generated);
        emitter.lea(x86::r11, x86::ptr(x86::r11, -salt));
        emitter.jmp(x86::qword_ptr(x86::r11));
        const auto& bytes = generated.sectionById(0)->buffer();
        auto tail = instructions_from_jit(bytes.data(), static_cast<uint32_t>(bytes.size()));
        thunk.instructions.push_back(address);
        for (auto& item : tail) {
            item.func_id = id;
            thunk.instructions.push_back(item);
        }
        target = iat_targets.emplace(slot, std::make_pair(id, address.inst_id)).first;
        iat_thunks.push_back(std::move(thunk));
    }

    instruction_t branch{};
    branch.load(func->func_id, {
        decoded.info.mnemonic == ZYDIS_MNEMONIC_CALL ? uint8_t(0xE8) : uint8_t(0xE9), 0, 0, 0, 0});
    branch.inst_id = instruction->inst_id;
    branch.runtime_address = instruction->runtime_address;
    branch.is_first_instruction = instruction->is_first_instruction;
    branch.relative.target_func_id = target->second.first;
    branch.relative.target_inst_id = target->second.second;
    // Keep the original six-byte call/jump footprint, including unwind offsets.
    instruction_t nop{};
    nop.load(func->func_id, {0x90});
    *instruction = branch;
    const auto index = instruction - func->instructions.begin();
    func->instructions.insert(instruction + 1, nop);
    instruction = func->instructions.begin() + index;
    return true;
}
