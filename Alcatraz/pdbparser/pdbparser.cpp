#include "pdbparser.h"

#include <Windows.h>
#define _NO_CVCONST_H 
#include <dbghelp.h>
#include <filesystem>
#include <algorithm>

#pragma comment(lib, "dbghelp.lib")

pdbparser::pdbparser(pe64* pe) {
    if (!SymInitialize(GetCurrentProcess(), nullptr, false))
        throw std::runtime_error("SymInitialize failed!");
    try {
        auto fallback = std::filesystem::path(pe->get_path());
        fallback.replace_extension(".pdb");
        std::filesystem::path selected;
        GUID expected_signature{};
        ULONG expected_age = 0;
        bool has_signature = false;
        const auto debug = pe->get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        const auto& image = *pe->get_buffer();
        const auto& file = *pe->get_buffer_not_relocated();
        if (debug.Size) {
            if (debug.VirtualAddress > image.size() || debug.Size > image.size() - debug.VirtualAddress)
                throw std::runtime_error("invalid debug directory");
            for (size_t offset = 0; offset + sizeof(IMAGE_DEBUG_DIRECTORY) <= debug.Size;
                 offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
                const auto directory = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(
                    image.data() + debug.VirtualAddress + offset);
                if (directory->Type != IMAGE_DEBUG_TYPE_CODEVIEW) continue;
                constexpr auto name_offset = offsetof(codeviewInfo_t, PdbFileName);
                if (directory->PointerToRawData > file.size() ||
                    directory->SizeOfData > file.size() - directory->PointerToRawData ||
                    directory->SizeOfData <= name_offset)
                    throw std::runtime_error("invalid CodeView directory");
                const auto info = reinterpret_cast<const codeviewInfo_t*>(file.data() + directory->PointerToRawData);
                if (info->CvSignature != 0x53445352) continue; // RSDS
                expected_signature = info->Signature;
                expected_age = info->Age;
                has_signature = true;
                const auto end = static_cast<const char*>(memchr(info->PdbFileName, 0,
                                                    directory->SizeOfData - name_offset));
                if (!end) throw std::runtime_error("unterminated PDB path");
                const std::filesystem::path candidate(std::string(info->PdbFileName, end));
                if (std::filesystem::exists(candidate)) selected = candidate;
                break;
            }
        }
        if (selected.empty() && std::filesystem::exists(fallback)) selected = fallback;
        if (selected.empty()) throw std::runtime_error("couldn't find matching PDB: " + fallback.string());
        const auto size = std::filesystem::file_size(selected);
        if (size > UINT32_MAX) throw std::runtime_error("PDB exceeds DbgHelp module size limit");
        module_base = reinterpret_cast<uint8_t*>(SymLoadModuleEx(GetCurrentProcess(), 0,
            selected.string().c_str(), 0, 0x10000000, static_cast<DWORD>(size), 0, 0));
        if (!module_base) throw std::runtime_error("SymLoadModuleEx failed!");
        if (has_signature) {
            IMAGEHLP_MODULE64 module{};
            module.SizeOfStruct = sizeof(module);
            if (!SymGetModuleInfo64(GetCurrentProcess(), reinterpret_cast<DWORD64>(module_base), &module) ||
                memcmp(&module.PdbSig70, &expected_signature, sizeof(GUID)) != 0 || module.PdbAge != expected_age)
                throw std::runtime_error("PDB GUID/age doesn't match the input image");
        }
    } catch (...) {
        SymCleanup(GetCurrentProcess());
        throw;
    }
}
pdbparser::~pdbparser() {
	SymCleanup(GetCurrentProcess());
}

std::vector<pdbparser::sym_func>pdbparser::parse_functions() {

	struct callb_str {
		DWORD64 base;
		std::vector<sym_func>* collector;
	};

	std::vector<sym_func>functions;

	std::vector<uint32_t>already_added;

	callb_str callbstr;
	callbstr.base = reinterpret_cast<DWORD64>(this->module_base);
	callbstr.collector = &functions;
	const auto collect_callback =
		[](PSYMBOL_INFO psym_info, ULONG sym_size, PVOID collector) {
		if (psym_info->Tag == SymTagFunction) {

			callb_str* callbstr = reinterpret_cast<callb_str*>(collector);

			sym_func new_function{};
			auto status = 
				SymGetTypeInfo(GetCurrentProcess(), callbstr->base, psym_info->Index, TI_GET_OFFSET, &new_function.offset);

			if (!status)
				SymGetTypeInfo(GetCurrentProcess(), callbstr->base, psym_info->Index, TI_GET_ADDRESSOFFSET, &new_function.offset);

			auto elem = std::find_if(callbstr->collector->begin(), callbstr->collector->end(), [&](const sym_func func) {return func.offset == new_function.offset; });

			if (elem == callbstr->collector->end()) {
				new_function.id = static_cast<int>(callbstr->collector->size());
				new_function.name = psym_info->Name;
				new_function.size = psym_info->Size;

				callbstr->collector->push_back(new_function);
			}

		
		}
		return TRUE;
	};

	if(!SymEnumSymbols(GetCurrentProcess(), reinterpret_cast<DWORD64>(this->module_base), NULL, (PSYM_ENUMERATESYMBOLS_CALLBACK)collect_callback, &callbstr))
		throw std::runtime_error("couldn't enum symbols");

	return functions;
}
