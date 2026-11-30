#include "../obfuscator.h"

bool obfuscator::obfuscate_ff(std::vector<function_t>::iterator& function,
                             std::vector<instruction_t>::iterator& instruction) {
    // The one-byte prefix combines with the following FF to form EB FF.
    instruction_t prefix{};
    prefix.load(function->func_id, {0x90});
    prefix.raw_bytes = {0xEB};
    instruction = function->instructions.insert(instruction, prefix) + 1;
    return true;
}

bool obfuscator::add_junk(std::vector<function_t>::iterator& function,
                         std::vector<instruction_t>::iterator& instruction) {
    const auto index = instruction - function->instructions.begin();
    const auto original_id = instruction->inst_id;
    const auto first = instruction->is_first_instruction;
    const auto address = instruction->runtime_address;
    const int next_id = instruction_id++;
    instruction->inst_id = next_id;
    instruction->is_first_instruction = false;

    instruction_t jz{}, jnz{}, garbage{};
    jz.load(function->func_id, {0x74, 3});
    jnz.load(function->func_id, {0x75, 1});
    garbage.load(function->func_id, {0x90});
    garbage.raw_bytes = {0xE8}; // Unreachable byte, intentionally not an instruction.
    jz.inst_id = original_id;
    jz.is_first_instruction = first;
    jz.runtime_address = address;
    for (auto* jump : {&jz, &jnz}) {
        jump->relative.target_func_id = function->func_id;
        jump->relative.target_inst_id = next_id;
    }
    function->instructions.insert(instruction, {jz, jnz, garbage});
    instruction = function->instructions.begin() + index + 3;
    return true;
}