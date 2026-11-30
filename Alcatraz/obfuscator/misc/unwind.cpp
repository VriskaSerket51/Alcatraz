#include "../obfuscator.h"
#include <deque>
#include <optional>

namespace {
struct frame_state {
    int depth = 0;
    std::map<int, int> saved;
    bool operator==(const frame_state&) const = default;
};

bool nonvolatile(int id) {
    return id == 3 || id == 5 || id == 6 || id == 7 || id >= 12;
}

std::vector<uint8_t> unwind_info(const frame_state& state) {
    if (state.depth < 0 || state.depth % 8)
        throw std::runtime_error("unsupported generated stack alignment");
    std::vector<uint8_t> codes;
    auto word = [&](uint32_t value) {
        codes.push_back(static_cast<uint8_t>(value));
        codes.push_back(static_cast<uint8_t>(value >> 8));
    };
    for (const auto& [reg, position] : state.saved) {
        const uint32_t offset = state.depth - position;
        codes.push_back(0);
        if (offset / 8 <= UINT16_MAX) {
            codes.push_back(static_cast<uint8_t>((reg << 4) | 4)); // SAVE_NONVOL
            word(offset / 8);
        } else {
            codes.push_back(static_cast<uint8_t>((reg << 4) | 5));
            word(offset);
            word(offset >> 16);
        }
    }
    if (state.depth) {
        codes.push_back(0);
        if (state.depth <= 128) {
            codes.push_back(static_cast<uint8_t>(((state.depth / 8 - 1) << 4) | 2));
        } else if (state.depth / 8 <= UINT16_MAX) {
            codes.push_back(1);
            word(state.depth / 8);
        } else {
            codes.push_back(0x11);
            word(state.depth);
            word(state.depth >> 16);
        }
    }
    std::vector<uint8_t> info{1, 0, static_cast<uint8_t>(codes.size() / 2), 0};
    info.insert(info.end(), codes.begin(), codes.end());
    while (info.size() % 4) info.push_back(0);
    return info;
}
}

void obfuscator::emit_unwind(PIMAGE_SECTION_HEADER section) {
    const auto base = reinterpret_cast<uint64_t>(pe->get_buffer()->data());
    auto append = [&](const void* data, size_t size) -> uint32_t {
        total_size_used = pe->align(total_size_used, 4);
        if (total_size_used > section->Misc.VirtualSize ||
            size > section->Misc.VirtualSize - total_size_used)
            throw std::runtime_error("unwind metadata exceeds output section capacity");
        const auto rva = section->VirtualAddress + total_size_used;
        memcpy(pe->get_buffer()->data() + rva, data, size);
        total_size_used += static_cast<uint32_t>(size);
        return rva;
    };
    std::map<std::vector<uint8_t>, uint32_t> info_cache;
    auto info_rva = [&](const frame_state& state) -> uint32_t {
        auto bytes = unwind_info(state);
        const auto found = info_cache.find(bytes);
        if (found != info_cache.end()) return found->second;
        const auto rva = append(bytes.data(), bytes.size());
        info_cache.emplace(std::move(bytes), rva);
        return rva;
    };

    auto entries = original_runtime_functions;
    for (const auto& function : functions) {
        if (function.has_jumptables || !function.preserve_unwind) continue;
        const auto original = function.original_unwind;
        std::erase_if(entries, [&](const auto& entry) {
            return entry.BeginAddress == original.BeginAddress && entry.EndAddress == original.EndAddress;
        });
        const auto begin = static_cast<uint32_t>(function.instructions.front().relocated_address - base);
        const auto& last = function.instructions.back();
        entries.push_back({begin, static_cast<uint32_t>(last.relocated_address - base + last.zyinstr.info.length),
                           original.UnwindData});
    }

    auto add_generated = [&](const std::vector<instruction_t>& instructions) {
        if (instructions.empty()) return;
        std::map<int, size_t> indices;
        for (size_t i = 0; i < instructions.size(); ++i) indices[instructions[i].inst_id] = i;
        std::vector<std::optional<frame_state>> states(instructions.size());
        std::deque<size_t> work;
        states[0] = frame_state{};
        work.push_back(0);
        auto visit = [&](size_t index, const frame_state& state) {
            if (index >= instructions.size()) return;
            if (states[index]) {
                if (*states[index] != state)
                    throw std::runtime_error("inconsistent stack state at instruction " +
                        std::to_string(instructions[index].inst_id) + " (" +
                        std::to_string(states[index]->depth) + " vs " + std::to_string(state.depth) + ")");
            } else {
                states[index] = state;
                work.push_back(index);
            }
        };
        while (!work.empty()) {
            const auto index = work.front();
            work.pop_front();
            const auto& instruction = instructions[index];
            const auto& decoded = instruction.zyinstr;
            auto next = *states[index];
            const auto mnemonic = decoded.info.mnemonic;
            const bool push = mnemonic == ZYDIS_MNEMONIC_PUSH || mnemonic == ZYDIS_MNEMONIC_PUSHF ||
                              mnemonic == ZYDIS_MNEMONIC_PUSHFD || mnemonic == ZYDIS_MNEMONIC_PUSHFQ;
            const bool pop = mnemonic == ZYDIS_MNEMONIC_POP || mnemonic == ZYDIS_MNEMONIC_POPF ||
                             mnemonic == ZYDIS_MNEMONIC_POPFD || mnemonic == ZYDIS_MNEMONIC_POPFQ;
            if (push) {
                next.depth += decoded.info.operand_width / 8;
                const auto reg = lookupmap.find(decoded.operands[0].reg.value);
                if (decoded.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && reg != lookupmap.end() &&
                    nonvolatile(reg->second.id()) && !next.saved.contains(reg->second.id()))
                    next.saved[reg->second.id()] = next.depth;
            } else if (pop) {
                std::erase_if(next.saved, [&](const auto& saved) { return saved.second == next.depth; });
                next.depth -= decoded.info.operand_width / 8;
            } else if (decoded.info.operand_count_visible &&
                       decoded.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       decoded.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
                if ((mnemonic == ZYDIS_MNEMONIC_ADD || mnemonic == ZYDIS_MNEMONIC_SUB) &&
                    decoded.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const int amount = static_cast<int>(decoded.operands[1].imm.value.s);
                    next.depth += mnemonic == ZYDIS_MNEMONIC_SUB ? amount : -amount;
                } else if (mnemonic == ZYDIS_MNEMONIC_LEA &&
                           decoded.operands[1].mem.base == ZYDIS_REGISTER_RSP &&
                           decoded.operands[1].mem.index == ZYDIS_REGISTER_NONE) {
                    next.depth -= static_cast<int>(decoded.operands[1].mem.disp.value);
                } else {
                    throw std::runtime_error("unsupported generated stack-pointer write");
                }
                std::erase_if(next.saved, [&](const auto& saved) { return saved.second > next.depth; });
            }
            if (next.depth < 0)
                throw std::runtime_error("generated code pops beyond its entry stack");
            if (mnemonic == ZYDIS_MNEMONIC_RET || mnemonic == ZYDIS_MNEMONIC_UD2) continue;
            if (mnemonic != ZYDIS_MNEMONIC_CALL && instruction.isjmpcall) {
                const auto target = indices.find(instruction.relative.target_inst_id);
                if (target != indices.end()) visit(target->second, next);
            }
            if (mnemonic != ZYDIS_MNEMONIC_JMP) visit(index + 1, next);
        }
        for (size_t index = 0; index < instructions.size(); ++index) {
            if (!states[index]) continue;
            const auto& instruction = instructions[index];
            const auto begin = static_cast<uint32_t>(instruction.relocated_address - base);
            const auto end = begin + instruction.zyinstr.info.length;
            const auto unwind = info_rva(*states[index]);
            if (!entries.empty() && entries.back().EndAddress == begin && entries.back().UnwindData == unwind)
                entries.back().EndAddress = end;
            else entries.push_back({begin, end, unwind});
        }
    };
    for (const auto& function : functions)
        if (!function.has_jumptables && !function.preserve_unwind) add_generated(function.instructions);
    add_generated(entry_instructions);
    std::sort(entries.begin(), entries.end(), [](const auto& first, const auto& second) {
        return first.BeginAddress < second.BeginAddress;
    });
    auto& directory = pe->get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (entries.empty()) {
        directory = {};
        return;
    }
    directory.Size = static_cast<uint32_t>(entries.size() * sizeof(RUNTIME_FUNCTION));
    directory.VirtualAddress = append(entries.data(), directory.Size);
}
