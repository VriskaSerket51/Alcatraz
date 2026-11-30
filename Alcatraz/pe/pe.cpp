#include "pe.h"
#include <ImageHlp.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <unordered_set>

#pragma comment(lib, "imagehlp.lib")
namespace {
void range(uint64_t offset, uint64_t size, uint64_t limit, const char* message) {
    if (offset > limit || size > limit - offset) throw std::runtime_error(message);
}
bool power_of_two(uint32_t value) { return value && !(value & (value - 1)); }
}

pe64::pe64(std::string binary_path) : path(std::move(binary_path)) {
    std::ifstream input(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    if (!input) throw std::runtime_error("couldn't open input binary");
    const auto length = input.tellg();
    if (length < sizeof(IMAGE_DOS_HEADER) || length > INT32_MAX)
        throw std::runtime_error("input size is outside supported PE limits");
    std::vector<uint8_t> file(static_cast<size_t>(length));
    input.seekg(0);
    if (!input.read(reinterpret_cast<char*>(file.data()), file.size()))
        throw std::runtime_error("couldn't read input binary");
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0)
        throw std::runtime_error("invalid DOS header");
    range(dos->e_lfanew, sizeof(IMAGE_NT_HEADERS64), file.size(), "truncated NT headers");
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        throw std::runtime_error("expected a Windows AMD64 PE32+ image");
    if (!nt->FileHeader.NumberOfSections || nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
        throw std::runtime_error("invalid optional header or section count");
    const auto& optional = nt->OptionalHeader;
    if (!power_of_two(optional.SectionAlignment) || !power_of_two(optional.FileAlignment) ||
        optional.SectionAlignment < optional.FileAlignment || !optional.SizeOfImage ||
        optional.SizeOfImage > INT32_MAX || !optional.SizeOfHeaders ||
        optional.SizeOfHeaders > optional.SizeOfImage)
        throw std::runtime_error("invalid PE alignment or image size");
    range(0, optional.SizeOfHeaders, file.size(), "truncated PE headers");
    const uint64_t table_offset = uint64_t(dos->e_lfanew) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                  nt->FileHeader.SizeOfOptionalHeader;
    range(table_offset, uint64_t(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER),
          optional.SizeOfHeaders, "section table exceeds PE headers");
    const auto sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(file.data() + table_offset);
    std::vector<std::pair<uint64_t, uint64_t>> mapped;
    uint64_t raw_end = optional.SizeOfHeaders;
    for (size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& section = sections[i];
        const uint64_t size = std::max(section.Misc.VirtualSize, section.SizeOfRawData);
        range(section.VirtualAddress, size, optional.SizeOfImage, "section exceeds image");
        if (size && (section.VirtualAddress < optional.SizeOfHeaders ||
                     section.VirtualAddress % optional.SectionAlignment))
            throw std::runtime_error("section overlaps headers or violates alignment");
        if (section.SizeOfRawData)
            range(section.PointerToRawData, section.SizeOfRawData, file.size(), "truncated section data");
        if (section.SizeOfRawData) raw_end = std::max(raw_end, uint64_t(section.PointerToRawData) + section.SizeOfRawData);
        for (const auto& previous : mapped)
            if (size && section.VirtualAddress < previous.second &&
                uint64_t(section.VirtualAddress) + size > previous.first)
                throw std::runtime_error("overlapping virtual sections");
        if (size) mapped.emplace_back(section.VirtualAddress, uint64_t(section.VirtualAddress) + size);
    }
    buffer.assign(optional.SizeOfImage, 0);
    memcpy(buffer.data(), file.data(), optional.SizeOfHeaders);
    for (size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        if (sections[i].SizeOfRawData)
            memcpy(buffer.data() + sections[i].VirtualAddress, file.data() + sections[i].PointerToRawData,
                   sections[i].SizeOfRawData);
    auto loaded = get_nt();
    for (size_t i = optional.NumberOfRvaAndSizes; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i)
        loaded->OptionalHeader.DataDirectory[i] = {};
    for (size_t i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) {
        const auto directory = loaded->OptionalHeader.DataDirectory[i];
        if (!directory.Size) continue;
        if (!directory.VirtualAddress) throw std::runtime_error("directory has a size but no address");
        range(directory.VirtualAddress, directory.Size,
              i == IMAGE_DIRECTORY_ENTRY_SECURITY ? file.size() : buffer.size(), "directory exceeds its container");
    }
    if (optional.AddressOfEntryPoint) checked_rva(optional.AddressOfEntryPoint, 1);
    std::vector<std::pair<uint64_t, uint64_t>> known_tail;
    const auto certificate = loaded->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (certificate.Size) known_tail.emplace_back(certificate.VirtualAddress, uint64_t(certificate.VirtualAddress) + certificate.Size);
    const auto debug = loaded->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (debug.Size % sizeof(IMAGE_DEBUG_DIRECTORY)) throw std::runtime_error("partial debug directory entry");
    for (size_t offset = 0; offset < debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const auto entry = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(checked_rva(debug.VirtualAddress + offset, sizeof(IMAGE_DEBUG_DIRECTORY)));
        if (!entry->SizeOfData) continue;
        range(entry->PointerToRawData, entry->SizeOfData, file.size(), "truncated debug data");
        if (entry->AddressOfRawData) checked_rva(entry->AddressOfRawData, entry->SizeOfData);
        known_tail.emplace_back(entry->PointerToRawData, uint64_t(entry->PointerToRawData) + entry->SizeOfData);
    }
    std::sort(known_tail.begin(), known_tail.end());
    auto check_padding = [&](uint64_t begin, uint64_t end) {
        if (end > begin && std::any_of(file.begin() + begin, file.begin() + end, [](uint8_t byte) { return byte != 0; }))
            throw std::runtime_error("unrecognized file overlay cannot be preserved safely");
    };
    auto cursor = raw_end;
    for (const auto& region : known_tail) {
        if (region.first > cursor) check_padding(cursor, region.first);
        cursor = std::max(cursor, region.second);
    }
    check_padding(cursor, file.size());
    buffer_not_relocated = std::move(file);
    read_relocations();
    read_imports();
}

uint8_t* pe64::checked_rva(uint64_t rva, size_t size) {
    range(rva, size, buffer.size(), "RVA exceeds the image");
    return buffer.data() + rva;
}
std::string pe64::read_string(uint32_t rva) {
    const auto begin = reinterpret_cast<const char*>(checked_rva(rva, 1));
    const auto end = static_cast<const char*>(memchr(begin, 0, buffer.size() - rva));
    if (!end || end == begin) throw std::runtime_error("invalid or unterminated PE string");
    return {begin, end};
}
std::vector<uint8_t>* pe64::get_buffer() { return &buffer; }
std::vector<uint8_t>* pe64::get_buffer_not_relocated() { return &buffer_not_relocated; }
PIMAGE_NT_HEADERS pe64::get_nt() {
    return reinterpret_cast<PIMAGE_NT_HEADERS>(buffer.data() +
           reinterpret_cast<PIMAGE_DOS_HEADER>(buffer.data())->e_lfanew);
}
PIMAGE_SECTION_HEADER pe64::get_section(std::string name) {
    if (name.size() > IMAGE_SIZEOF_SHORT_NAME) return nullptr;
    char expected[IMAGE_SIZEOF_SHORT_NAME]{};
    memcpy(expected, name.data(), name.size());
    auto sections = IMAGE_FIRST_SECTION(get_nt());
    for (size_t i = 0; i < get_nt()->FileHeader.NumberOfSections; ++i)
        if (!_strnicmp(reinterpret_cast<const char*>(sections[i].Name), expected, IMAGE_SIZEOF_SHORT_NAME))
            return sections + i;
    return nullptr;
}
uint32_t pe64::align(uint32_t address, uint32_t alignment) {
    if (!alignment) throw std::runtime_error("alignment can't be zero");
    const uint64_t aligned = ((uint64_t(address) + alignment - 1) / alignment) * alignment;
    if (aligned > INT32_MAX) throw std::runtime_error("aligned address exceeds supported image size");
    return static_cast<uint32_t>(aligned);
}
PIMAGE_SECTION_HEADER pe64::create_section(std::string name, uint32_t size, uint32_t characteristics) {
    if (name.empty() || name.size() > IMAGE_SIZEOF_SHORT_NAME || get_section(name))
        throw std::runtime_error("invalid or duplicate output section name");
    auto nt = get_nt();
    auto sections = IMAGE_FIRST_SECTION(nt);
    const auto count = nt->FileHeader.NumberOfSections;
    if (count == UINT16_MAX) throw std::runtime_error("too many sections");
    const auto header_offset = reinterpret_cast<uint8_t*>(sections + count) - buffer.data();
    uint32_t first_section = nt->OptionalHeader.SizeOfImage;
    uint64_t end = nt->OptionalHeader.SizeOfHeaders;
    for (size_t i = 0; i < count; ++i) {
        first_section = std::min<uint32_t>(first_section, sections[i].VirtualAddress);
        end = std::max(end, uint64_t(sections[i].VirtualAddress) +
                      std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData));
    }
    const auto header_size = align(static_cast<uint32_t>(header_offset + sizeof(IMAGE_SECTION_HEADER)),
                                   nt->OptionalHeader.FileAlignment);
    if (header_size > first_section) throw std::runtime_error("no room for another section header");
    if (end > INT32_MAX || uint64_t(size) + 5 > INT32_MAX)
        throw std::runtime_error("output section is too large");
    IMAGE_SECTION_HEADER added{};
    memcpy(added.Name, name.data(), name.size());
    added.VirtualAddress = align(static_cast<uint32_t>(end), nt->OptionalHeader.SectionAlignment);
    added.Misc.VirtualSize = align(size + 5, nt->OptionalHeader.SectionAlignment);
    added.SizeOfRawData = align(size + 5, nt->OptionalHeader.FileAlignment);
    added.PointerToRawData = added.VirtualAddress; // Output uses an RVA-based file layout.
    added.Characteristics = characteristics;
    const uint64_t image_end = uint64_t(added.VirtualAddress) + added.Misc.VirtualSize;
    if (image_end > INT32_MAX) throw std::runtime_error("output image is too large");
    const auto image_size = align(static_cast<uint32_t>(image_end), nt->OptionalHeader.SectionAlignment);
    buffer.resize(image_size, 0);
    nt = get_nt();
    memcpy(buffer.data() + header_offset, &added, sizeof(added));
    nt->FileHeader.NumberOfSections++;
    nt->OptionalHeader.SizeOfImage = image_size;
    nt->OptionalHeader.SizeOfHeaders = std::max<uint32_t>(nt->OptionalHeader.SizeOfHeaders, header_size);
    return get_section(name);
}

std::vector<pe64::relocation_t> pe64::read_relocations() {
    std::vector<relocation_t> result;
    std::unordered_set<uint32_t> seen;
    const auto directory = get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    for (uint64_t offset = 0; offset < directory.Size;) {
        range(offset, sizeof(IMAGE_BASE_RELOCATION), directory.Size, "truncated relocation block");
        const auto block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(
            checked_rva(uint64_t(directory.VirtualAddress) + offset, sizeof(IMAGE_BASE_RELOCATION)));
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || block->SizeOfBlock % 2 ||
            block->VirtualAddress % 0x1000)
            throw std::runtime_error("invalid relocation block");
        range(offset, block->SizeOfBlock, directory.Size, "relocation block exceeds directory");
        const auto entries = reinterpret_cast<const uint16_t*>(block + 1);
        for (size_t i = 0; i < (block->SizeOfBlock - sizeof(*block)) / 2; ++i) {
            const auto type = static_cast<uint16_t>(entries[i] >> 12);
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (type != IMAGE_REL_BASED_DIR64 && type != IMAGE_REL_BASED_HIGHLOW)
                throw std::runtime_error("unsupported AMD64 base relocation type");
            const uint64_t rva = uint64_t(block->VirtualAddress) + (entries[i] & 0xFFF);
            checked_rva(rva, type == IMAGE_REL_BASED_DIR64 ? 8 : 4);
            if (!seen.insert(static_cast<uint32_t>(rva)).second)
                throw std::runtime_error("duplicate base relocation");
            result.push_back({static_cast<uint32_t>(rva), type});
        }
        offset += block->SizeOfBlock;
    }
    std::sort(result.begin(), result.end(), [](const auto& first, const auto& second) { return first.rva < second.rva; });
    return result;
}

std::vector<pe64::import_t> pe64::read_imports() {
    std::vector<import_t> result;
    auto thunks = [&](uint32_t lookup, uint32_t iat, uint32_t dll_rva, bool delayed) {
        const auto dll = read_string(dll_rva);
        if (!lookup || !iat || lookup % 8 || iat % 8) throw std::runtime_error("invalid import thunk table");
        size_t count = 0;
        for (uint64_t index = 0;; ++index) {
            const auto value = *reinterpret_cast<const uint64_t*>(checked_rva(uint64_t(lookup) + index * 8, 8));
            checked_rva(uint64_t(iat) + index * 8, 8);
            if (!value) break;
            import_t item{static_cast<uint32_t>(uint64_t(iat) + index * 8), dll};
            item.delayed = delayed;
            item.dll_name_rva = dll_rva;
            item.by_ordinal = (value & IMAGE_ORDINAL_FLAG64) != 0;
            if (item.by_ordinal) {
                if (value & ~(IMAGE_ORDINAL_FLAG64 | uint64_t(UINT16_MAX)))
                    throw std::runtime_error("invalid import ordinal");
                item.ordinal = static_cast<uint16_t>(value);
            } else {
                if (value > UINT32_MAX - 2) throw std::runtime_error("invalid import name RVA");
                checked_rva(value, 3);
                item.symbol_name_rva = static_cast<uint32_t>(value) + 2;
                item.name = read_string(item.symbol_name_rva);
            }
            result.push_back(std::move(item));
            ++count;
        }
        return count;
    };
    auto directory = get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    bool terminated = !directory.Size;
    for (uint64_t offset = 0; offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= directory.Size; offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            checked_rva(uint64_t(directory.VirtualAddress) + offset, sizeof(IMAGE_IMPORT_DESCRIPTOR)));
        if (!descriptor->Name && !descriptor->FirstThunk && !descriptor->OriginalFirstThunk &&
            !descriptor->TimeDateStamp && !descriptor->ForwarderChain) { terminated = true; break; }
        thunks(descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk : descriptor->FirstThunk,
               descriptor->FirstThunk, descriptor->Name, false);
    }
    if (!terminated) throw std::runtime_error("unterminated import descriptor table");
    struct delay_descriptor { uint32_t attributes, name, module, iat, names, bound, unload, timestamp; };
    directory = get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    terminated = !directory.Size;
    for (uint64_t offset = 0; offset + sizeof(delay_descriptor) <= directory.Size; offset += sizeof(delay_descriptor)) {
        const auto descriptor = reinterpret_cast<const delay_descriptor*>(
            checked_rva(uint64_t(directory.VirtualAddress) + offset, sizeof(delay_descriptor)));
        if (!descriptor->attributes && !descriptor->name && !descriptor->module && !descriptor->iat &&
            !descriptor->names && !descriptor->bound && !descriptor->unload && !descriptor->timestamp) {
            terminated = true; break;
        }
        if (descriptor->attributes != 1) throw std::runtime_error("expected RVA-based AMD64 delay imports");
        if (!descriptor->module) throw std::runtime_error("delay import has no module-handle slot");
        checked_rva(descriptor->module, 8);
        const auto count = thunks(descriptor->names, descriptor->iat, descriptor->name, true);
        if (descriptor->bound) checked_rva(descriptor->bound, (count + 1) * 8);
        if (descriptor->unload) checked_rva(descriptor->unload, (count + 1) * 8);
    }
    if (!terminated) throw std::runtime_error("unterminated delay-import descriptor table");
    return result;
}

void pe64::save_to_disk(std::string output, PIMAGE_SECTION_HEADER section, uint32_t total_size) {
    if (section != IMAGE_FIRST_SECTION(get_nt()) + get_nt()->FileHeader.NumberOfSections - 1 ||
        total_size > section->Misc.VirtualSize)
        throw std::runtime_error("invalid output section size");
    const auto debug = get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    for (size_t offset = 0; offset < debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        auto entry = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(checked_rva(uint64_t(debug.VirtualAddress) + offset,
                                                                         sizeof(IMAGE_DEBUG_DIRECTORY)));
        if (entry->SizeOfData && !entry->AddressOfRawData) {
            range(entry->PointerToRawData, entry->SizeOfData, buffer_not_relocated.size(), "truncated file-only debug data");
            total_size = align(total_size, 4);
            if (total_size > section->Misc.VirtualSize || entry->SizeOfData > section->Misc.VirtualSize - total_size)
                throw std::runtime_error("debug data exceeds output section capacity");
            const auto rva = section->VirtualAddress + total_size;
            memcpy(checked_rva(rva, entry->SizeOfData), buffer_not_relocated.data() + entry->PointerToRawData, entry->SizeOfData);
            entry->AddressOfRawData = rva;
            total_size += entry->SizeOfData;
        }
        if (entry->SizeOfData) entry->PointerToRawData = entry->AddressOfRawData;
    }
    const auto size = align(total_size, get_nt()->OptionalHeader.SectionAlignment);
    range(section->VirtualAddress, size, buffer.size(), "output exceeds image buffer");
    section->SizeOfRawData = size;
    section->Misc.VirtualSize = size;
    auto nt = get_nt();
    nt->OptionalHeader.SizeOfImage = section->VirtualAddress + size;
    auto sections = IMAGE_FIRST_SECTION(nt);
    for (size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        sections[i].PointerToRawData = sections[i].SizeOfRawData ? sections[i].VirtualAddress : 0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] = {};
    nt->FileHeader.PointerToSymbolTable = nt->FileHeader.NumberOfSymbols = 0;
    nt->OptionalHeader.CheckSum = 0;
    DWORD header_sum = 0, checksum = 0;
    if (!CheckSumMappedFile(buffer.data(), nt->OptionalHeader.SizeOfImage, &header_sum, &checksum))
        throw std::runtime_error("couldn't compute output checksum");
    nt->OptionalHeader.CheckSum = checksum;
    const auto destination = std::filesystem::absolute(std::filesystem::path(output));
    auto temporary = destination;
    temporary += L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("couldn't create temporary output");
    try {
        size_t written = 0;
        while (written < nt->OptionalHeader.SizeOfImage) {
            const auto chunk = static_cast<DWORD>(std::min<size_t>(1024 * 1024, nt->OptionalHeader.SizeOfImage - written));
            DWORD count = 0;
            if (!WriteFile(file, buffer.data() + written, chunk, &count, nullptr) || count != chunk)
                throw std::runtime_error("couldn't write output binary");
            written += count;
        }
        if (!FlushFileBuffers(file)) throw std::runtime_error("couldn't flush output binary");
        CloseHandle(file);
        file = INVALID_HANDLE_VALUE;
        if (!MoveFileExW(temporary.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            throw std::runtime_error("couldn't replace output binary");
    } catch (...) {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        DeleteFileW(temporary.c_str());
        throw;
    }
}
std::string pe64::get_path() { return path; }
