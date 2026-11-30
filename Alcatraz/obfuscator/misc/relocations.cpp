#include "../obfuscator.h"

void obfuscator::emit_base_relocations(PIMAGE_SECTION_HEADER section) {
    const auto base = reinterpret_cast<uint64_t>(pe->get_buffer()->data());
    std::map<uint32_t, uint32_t> moved;
    for (const auto& function : functions) {
        if (function.has_jumptables) continue;
        for (const auto& instruction : function.instructions) {
            for (const auto& fixup : instruction.absolute_relocations) {
                const auto source = instruction.runtime_address - base + fixup.offset;
                const auto destination = instruction.relocated_address - base + fixup.offset;
                moved.emplace(static_cast<uint32_t>(source), static_cast<uint32_t>(destination));
            }
        }
    }
    std::map<uint32_t, std::vector<uint16_t>> pages;
    for (const auto& fixup : original_relocations) {
        const auto destination = moved.find(fixup.rva);
        const auto rva = destination == moved.end() ? fixup.rva : destination->second;
        pages[rva & ~0xFFFu].push_back(static_cast<uint16_t>((fixup.type << 12) | (rva & 0xFFF)));
    }
    std::vector<uint8_t> table;
    for (auto& [page, entries] : pages) {
        std::sort(entries.begin(), entries.end());
        if (entries.size() % 2) entries.push_back(0);
        const IMAGE_BASE_RELOCATION header{page, static_cast<DWORD>(8 + entries.size() * 2)};
        const auto offset = table.size();
        table.resize(offset + header.SizeOfBlock);
        memcpy(table.data() + offset, &header, sizeof(header));
        memcpy(table.data() + offset + sizeof(header), entries.data(), entries.size() * 2);
    }
    auto& directory = pe->get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (table.empty()) { directory = {}; return; }
    total_size_used = pe->align(total_size_used, 4);
    if (total_size_used > section->Misc.VirtualSize || table.size() > section->Misc.VirtualSize - total_size_used)
        throw std::runtime_error("base relocation table exceeds output section capacity");
    directory.VirtualAddress = section->VirtualAddress + total_size_used;
    directory.Size = static_cast<uint32_t>(table.size());
    memcpy(pe->checked_rva(directory.VirtualAddress, table.size()), table.data(), table.size());
    total_size_used += static_cast<uint32_t>(table.size());
    pe->get_nt()->FileHeader.Characteristics &= ~IMAGE_FILE_RELOCS_STRIPPED;
}
