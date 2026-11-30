#include "../obfuscator.h"

bool obfuscator::obfuscate_add(std::vector<function_t>::iterator& function,
                              std::vector<instruction_t>::iterator& instruction) {
    const auto& operands = instruction->zyinstr.operands;
    if (operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER || operands[0].size < 32)
        return false;
    const auto first_it = lookupmap.find(operands[0].reg.value);
    const auto second_it = lookupmap.find(operands[1].reg.value);
    if (first_it == lookupmap.end() || second_it == lookupmap.end())
        return false;
    const auto first = first_it->second;
    const auto second = second_it->second;
    if (first == second || first.size() != second.size() ||
        first.r64() == x86::rsp || second.r64() == x86::rsp)
        return false;

    // PUSH/POP r32 do not exist in x64; preserve all bits of the source register.
    assm.push(second.r64());
    assm.push(first.r64());
    assm.not_(second);
    assm.sub(first, second);
    assm.sub(first, 1);
    // Recompute ADD flags from the original operands without changing the result.
    assm.pop(second.r64());
    assm.add(second, x86::ptr(x86::rsp, 0, first.size()));
    assm.pop(second.r64());

    void* generated = nullptr;
    if (rt.add(&generated, &code))
        throw std::runtime_error("couldn't generate ADD mutation");
    auto replacements = instructions_from_jit(static_cast<uint8_t*>(generated),
                                              static_cast<uint32_t>(code.codeSize()));
    rt.release(generated);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (replacements.empty())
        throw std::runtime_error("empty ADD mutation");
    replacements.front().inst_id = instruction->inst_id;
    replacements.front().is_first_instruction = instruction->is_first_instruction;
    replacements.front().runtime_address = instruction->runtime_address;
    for (auto& replacement : replacements)
        replacement.func_id = function->func_id;
    const auto index = instruction - function->instructions.begin();
    function->instructions.erase(instruction);
    instruction = function->instructions.insert(function->instructions.begin() + index,
                                                 replacements.begin(), replacements.end());
    instruction += replacements.size() - 1;
    return true;
}