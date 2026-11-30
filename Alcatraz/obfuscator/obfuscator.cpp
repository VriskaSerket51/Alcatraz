#include "obfuscator.h"

#include <iostream>

ZydisFormatter formatter;
ZydisDecoder decoder;

int obfuscator::instruction_id = 0;

obfuscator::obfuscator(pe64* pe) {

	this->pe = pe;
	
	if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
		throw std::runtime_error("failed to init decoder");

	if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL)))
		throw std::runtime_error("failed to init formatter");

}

void obfuscator::create_functions(std::vector<pdbparser::sym_func>functions) {
	this->functions.clear();
	this->runtime_addr_track.clear();
	iat_thunks.clear();
	iat_targets.clear();
	entry_instructions.clear();
	original_relocations = pe->read_relocations();
	imports = pe->read_imports();
	original_runtime_functions.clear();
	const auto exception = pe->get_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (exception.Size) {
		if (exception.VirtualAddress > pe->get_buffer()->size() ||
			exception.Size > pe->get_buffer()->size() - exception.VirtualAddress ||
			exception.Size % sizeof(RUNTIME_FUNCTION))
			throw std::runtime_error("invalid exception directory");
		const auto begin = reinterpret_cast<RUNTIME_FUNCTION*>(pe->get_buffer()->data() + exception.VirtualAddress);
		original_runtime_functions.assign(begin, begin + exception.Size / sizeof(RUNTIME_FUNCTION));
	}

	auto text_section = this->pe->get_section(".text");

	if (!text_section)
		throw std::runtime_error("couldn't find .text section");

	std::vector<uint32_t>visited_rvas;

	for (auto function : functions) {

		if (function.obfuscate == false)
			continue;
		if (std::find(visited_rvas.begin(), visited_rvas.end(), function.offset) != visited_rvas.end())
			continue;
		if (function.size < 5)
			continue;

		ZydisDisassembledInstruction zyinstruction{};

		auto address_to_analyze = this->pe->get_buffer()->data() + text_section->VirtualAddress + function.offset;
		uint32_t offset = 0;

		function_t new_function(static_cast<int>(this->functions.size()), function.name, function.offset, function.size);
		const uint64_t begin_rva = uint64_t(text_section->VirtualAddress) + function.offset;
		if (begin_rva >= pe->get_buffer()->size() || function.size > pe->get_buffer()->size() - begin_rva)
			throw std::runtime_error("PDB function exceeds the image");
		bool keep_original = false;
		std::string keep_reason;
		for (const auto& entry : original_runtime_functions) {
			if (entry.EndAddress <= begin_rva || entry.BeginAddress >= begin_rva + function.size) continue;
			if (new_function.preserve_unwind || entry.BeginAddress != begin_rva ||
				entry.EndAddress > begin_rva + function.size || entry.UnwindData > pe->get_buffer()->size() - 4) {
				keep_original = true;
				keep_reason = "split or mismatched unwind range";
				break;
			}
			const auto unwind = pe->get_buffer()->data() + entry.UnwindData;
			// Handler-specific scopes, chained records, and newer unwind versions
			// need language-specific rewriting. Keep their original code and tables.
			if ((unwind[0] & 7) != 1 || (unwind[0] >> 3) != 0 ||
				entry.UnwindData + 4ull + 2ull * unwind[2] > pe->get_buffer()->size()) {
				keep_original = true;
				keep_reason = "unwind version " + std::to_string(unwind[0] & 7) +
					", flags " + std::to_string(unwind[0] >> 3);
				break;
			}
			new_function.preserve_unwind = true;
			new_function.original_unwind = entry;
		}
		if (keep_original) {
			std::cout << "Keeping original exception-managed function: " << function.name << " (" << keep_reason << ")\n";
			continue;
		}

		new_function.ctfflattening = function.ctfflattening;
		new_function.movobf = function.movobf;
		new_function.mutateobf = function.mutateobf;
		new_function.leaobf = function.leaobf;
		new_function.antidisassembly = function.antidisassembly;
		new_function.iatobf = function.iatobf;

		std::vector <uint64_t> runtime_addresses;

		while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, (ZyanU64)(address_to_analyze + offset), (const void*)(address_to_analyze + offset), function.size - offset, &zyinstruction))) {

			instruction_t new_instruction{};
			new_instruction.runtime_address = (uint64_t)address_to_analyze + offset;
			new_instruction.load(new_function.func_id, zyinstruction, new_instruction.runtime_address);
			const auto instruction_rva = begin_rva + offset;
			const auto first_fixup = std::lower_bound(original_relocations.begin(), original_relocations.end(),
				instruction_rva > 7 ? instruction_rva - 7 : 0,
				[](const auto& fixup, uint64_t rva) { return fixup.rva < rva; });
			for (auto current_fixup = first_fixup; current_fixup != original_relocations.end(); ++current_fixup) {
				const auto& fixup = *current_fixup;
				if (fixup.rva >= instruction_rva + zyinstruction.info.length) break;
				const auto width = fixup.type == IMAGE_REL_BASED_DIR64 ? 8 : 4;
				if (uint64_t(fixup.rva) + width <= instruction_rva || fixup.rva >= instruction_rva + zyinstruction.info.length)
					continue;
				if (fixup.rva < instruction_rva || uint64_t(fixup.rva) + width > instruction_rva + zyinstruction.info.length)
					throw std::runtime_error("base relocation crosses an instruction boundary");
				new_instruction.absolute_relocations.push_back({static_cast<uint32_t>(fixup.rva - instruction_rva), fixup.type});
			}
			if (offset == 0)
				new_instruction.is_first_instruction = true;
			new_function.instructions.push_back(new_instruction);
			offset += new_instruction.zyinstr.info.length;

			uint64_t inst_index = new_function.instructions.size() - 1;
			this->runtime_addr_track[new_instruction.runtime_address].inst_index = inst_index;
			runtime_addresses.push_back(new_instruction.runtime_address);

			new_function.inst_id_index[new_instruction.inst_id] = inst_index;
		}
		if (offset != function.size || new_function.instructions.empty())
			throw std::runtime_error("couldn't completely decode PDB function: " + function.name);

		visited_rvas.push_back(function.offset);
		this->functions.push_back(new_function);

		for (auto runtime_address = runtime_addresses.begin(); runtime_address != runtime_addresses.end(); ++runtime_address) {
			this->runtime_addr_track[*runtime_address].func_id = new_function.func_id;
		}
	}

}

bool obfuscator::find_inst_at_dst(uint64_t dst, instruction_t** instptr, function_t** funcptr) {

	if (this->runtime_addr_track.find(dst) != this->runtime_addr_track.end()) {
		*funcptr = &(this->functions[this->runtime_addr_track[dst].func_id]);

		if ((*funcptr)->has_jumptables)
			return false;

		*instptr = &(*funcptr)->instructions[this->runtime_addr_track[dst].inst_index];
		return true;
	}
	return false;
}

void obfuscator::remove_jumptables() {
	for (auto func = functions.begin(); func != functions.end(); func++) {
		for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); instruction++) {
			if (instruction->has_relative && !instruction->isjmpcall && instruction->relative.size == 32) {

				auto relative_address = instruction->runtime_address + *(int32_t*)(&instruction->raw_bytes.data()[instruction->relative.offset]) + instruction->zyinstr.info.length;

				if (relative_address == (uint64_t)this->pe->get_buffer()->data()) {
					func->has_jumptables = true;
					break;
				}
			}
		}
	}
}

bool obfuscator::analyze_functions() {

	this->remove_jumptables();

	for (auto func = functions.begin(); func != functions.end(); func++) {
		if (!func->has_jumptables) {
			for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); instruction++) {

				if (instruction->has_relative) {

					if (instruction->isjmpcall) {

						uint64_t absolute_address = 0;

						if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction->zyinstr.info, &instruction->zyinstr.operands[0], instruction->runtime_address, (ZyanU64*) & absolute_address)))
							return false;
						instruction->location_of_data = absolute_address;

						obfuscator::instruction_t* instptr;
						obfuscator::function_t* funcptr;

						if (!this->find_inst_at_dst(absolute_address, &instptr, &funcptr)) {
							instruction->relative.target_inst_id = -1; //It doesnt jump to a func we relocate so we use absolute
							continue;
						}

						instruction->relative.target_inst_id = instptr->inst_id;
						instruction->relative.target_func_id = funcptr->func_id;
					}
					else {

						uint64_t original_data = instruction->runtime_address + instruction->zyinstr.info.length;

						switch (instruction->relative.size) {
						case 8:
							original_data += *(int8_t*)(&instruction->raw_bytes.data()[instruction->relative.offset]);
							break;
						case 16:
							original_data += *(int16_t*)(&instruction->raw_bytes.data()[instruction->relative.offset]);
							break;
						case 32:
							original_data += *(int32_t*)(&instruction->raw_bytes.data()[instruction->relative.offset]);
							break;
						}
						instruction->location_of_data = original_data;
					}
				}
			}
		}
	}

	return true;
}

void obfuscator::relocate(PIMAGE_SECTION_HEADER new_section) {

	auto base = pe->get_buffer()->data() + 0x1000;

	int used_memory = 0;

	for (auto func = functions.begin(); func != functions.end(); ++func) {

		if (func->has_jumptables)
			continue;

		uint32_t dst = new_section->VirtualAddress + used_memory;

		int instr_ctr = 0;

		for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); ++instruction) {

			instruction->relocated_address = (uint64_t)base + dst + instr_ctr;
			instr_ctr += instruction->zyinstr.info.length;
		}

		used_memory += instr_ctr;
	}

	this->total_size_used = used_memory + 0x1000;
	if (this->total_size_used > new_section->Misc.VirtualSize)
		throw std::runtime_error("generated code exceeds output section capacity");
}

bool obfuscator::find_instruction_by_id(int funcid, int instid, instruction_t* inst) {

	auto func = std::find_if(this->functions.begin(), this->functions.end(), [&](const obfuscator::function_t& func) {
		return func.func_id == funcid;
		});

	if (func == this->functions.end())
		return false;

	auto it = std::find_if(func->instructions.begin(), func->instructions.end(), [&](const obfuscator::instruction_t& inst) {
		return inst.inst_id == instid;
		});

	if (it != func->instructions.end())
	{
		*inst = *it;
		return true;

	}
	return false;
}

uint16_t rel8_to16(ZydisMnemonic mnemonic) {
	switch (mnemonic)
	{
	case ZYDIS_MNEMONIC_JNBE:
		return 0x870F;
	case ZYDIS_MNEMONIC_JB:
		return 0x820F;
	case ZYDIS_MNEMONIC_JBE:
		return 0x860F;
	case ZYDIS_MNEMONIC_JCXZ:
		return 0;
	case ZYDIS_MNEMONIC_JECXZ:
		return 0;
	case ZYDIS_MNEMONIC_JKNZD:
		return 0;
	case ZYDIS_MNEMONIC_JKZD:
		return 0;
	case ZYDIS_MNEMONIC_JL:
		return 0x8C0F;
	case ZYDIS_MNEMONIC_JLE:
		return 0x8E0F;
	case ZYDIS_MNEMONIC_JNB:
		return 0x830F;
	case ZYDIS_MNEMONIC_JNL:
		return 0x8D0F;
	case ZYDIS_MNEMONIC_JNLE:
		return 0x8F0F;
	case ZYDIS_MNEMONIC_JNO:
		return 0x810F;
	case ZYDIS_MNEMONIC_JNP:
		return 0x8B0F;
	case ZYDIS_MNEMONIC_JNS:
		return 0x890F;
	case ZYDIS_MNEMONIC_JNZ:
		return 0x850F;
	case ZYDIS_MNEMONIC_JO:
		return 0x800F;
	case ZYDIS_MNEMONIC_JP:
		return 0x8A0F;
	case ZYDIS_MNEMONIC_JRCXZ:
		return 0;
	case ZYDIS_MNEMONIC_JS:
		return 0x880F;
	case ZYDIS_MNEMONIC_JZ:
		return 0x840F;
	case ZYDIS_MNEMONIC_JMP:
		return 0xE990;
	default:
		break;
	}

	return 0;
}

bool obfuscator::convert_relative_jmps(PIMAGE_SECTION_HEADER section) {
    // Expanding one branch moves every subsequent function. Recompute the whole
    // layout until no displacement needs a larger encoding.
    for (;;) {
        relocate(section);
        bool expanded = false;
        for (auto& function : functions) {
            if (function.has_jumptables) continue;
            for (size_t index = 0; index < function.instructions.size(); ++index) {
                auto& instruction = function.instructions[index];
                if (!instruction.has_relative || !instruction.isjmpcall) continue;
                uint64_t target = instruction.location_of_data;
                if (instruction.relative.target_inst_id != -1) {
                    instruction_t destination{};
                    if (!find_instruction_by_id(instruction.relative.target_func_id,
                                                instruction.relative.target_inst_id, &destination))
                        return false;
                    target = destination.relocated_address;
                    if (instruction.relative.size == 32 && destination.is_first_instruction)
                        target = destination.runtime_address;
                }
                const int64_t distance = static_cast<int64_t>(target) -
                    static_cast<int64_t>(instruction.relocated_address + instruction.zyinstr.info.length);
                if (instruction.relative.size == 32) {
                    if (distance < INT32_MIN || distance > INT32_MAX) return false;
                    continue;
                }
                if (instruction.relative.size != 8) return false;
                if (distance >= INT8_MIN && distance <= INT8_MAX) continue;
                if (function.preserve_unwind && instruction.runtime_address <
                    reinterpret_cast<uint64_t>(pe->get_buffer()->data()) + function.original_unwind.BeginAddress +
                    pe->checked_rva(function.original_unwind.UnwindData, 4)[1])
                    throw std::runtime_error("cannot widen a branch inside an unwind prologue");
                const auto opcode = rel8_to16(instruction.zyinstr.info.mnemonic);
                if (instruction.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                    instruction.raw_bytes = {0xE9, 0, 0, 0, 0};
                    instruction.reload();
                } else if (opcode) {
                    instruction.raw_bytes = {0x0F, static_cast<uint8_t>(opcode >> 8), 0, 0, 0, 0};
                    instruction.reload();
                } else {
                    // LOOP/LOOPE/LOOPNE/JRCXZ have no near form. Branch locally to
                    // a rel32 veneer, keeping the original counter/flag semantics.
                    instruction_t wide{}, skip{};
                    wide.load(function.func_id, {0xE9, 0, 0, 0, 0});
                    wide.relative.target_func_id = instruction.relative.target_func_id;
                    wide.relative.target_inst_id = instruction.relative.target_inst_id;
                    wide.location_of_data = instruction.location_of_data;
                    skip.load(function.func_id, {0xEB, 5});
                    if (index + 1 < function.instructions.size()) {
                        skip.relative.target_func_id = function.func_id;
                        skip.relative.target_inst_id = function.instructions[index + 1].inst_id;
                    } else {
                        skip.raw_bytes = {0xE9, 0, 0, 0, 0};
                        skip.reload();
                        skip.relative.target_inst_id = -1;
                        skip.location_of_data = instruction.runtime_address + instruction.zyinstr.info.length;
                    }
                    instruction.relative.target_func_id = function.func_id;
                    instruction.relative.target_inst_id = wide.inst_id;
                    function.instructions.insert(function.instructions.begin() + index + 1, {skip, wide});
                }
                expanded = true;
                break;
            }
            if (expanded) break;
        }
        if (!expanded) return true;
    }
}
bool obfuscator::apply_relocations(PIMAGE_SECTION_HEADER section) {
    relocate(section);
    for (auto& function : functions) {
        if (function.has_jumptables) continue;
        for (auto& instruction : function.instructions) {
            if (instruction.has_relative) {
                uint64_t target = instruction.location_of_data;
                if (instruction.isjmpcall && instruction.relative.target_inst_id != -1) {
                    instruction_t destination{};
                    if (!find_instruction_by_id(instruction.relative.target_func_id,
                                                 instruction.relative.target_inst_id, &destination))
                        return false;
                    target = instruction.relative.size == 32 && destination.is_first_instruction
                        ? destination.runtime_address : destination.relocated_address;
                }
                const auto distance = static_cast<int64_t>(target) -
                    static_cast<int64_t>(instruction.relocated_address + instruction.zyinstr.info.length);
                const auto offset = instruction.relative.offset;
                const auto width = instruction.relative.size / 8;
                if (offset > instruction.raw_bytes.size() || width > instruction.raw_bytes.size() - offset)
                    return false;
                switch (instruction.relative.size) {
                case 8: {
                    if (distance < INT8_MIN || distance > INT8_MAX) return false;
                    const auto value = static_cast<int8_t>(distance);
                    memcpy(instruction.raw_bytes.data() + offset, &value, sizeof(value));
                    break;
                }
                case 16: {
                    if (distance < INT16_MIN || distance > INT16_MAX) return false;
                    const auto value = static_cast<int16_t>(distance);
                    memcpy(instruction.raw_bytes.data() + offset, &value, sizeof(value));
                    break;
                }
                case 32: {
                    if (distance < INT32_MIN || distance > INT32_MAX) return false;
                    const auto value = static_cast<int32_t>(distance);
                    memcpy(instruction.raw_bytes.data() + offset, &value, sizeof(value));
                    break;
                }
                default: return false;
                }
            }
            memcpy(reinterpret_cast<void*>(instruction.relocated_address), instruction.raw_bytes.data(),
                   instruction.zyinstr.info.length);
        }
    }
    return true;
}
void obfuscator::compile(PIMAGE_SECTION_HEADER new_section) {

	const PIMAGE_SECTION_HEADER current_image_section = IMAGE_FIRST_SECTION(this->pe->get_nt());
	for (auto i = 0; i < this->pe->get_nt()->FileHeader.NumberOfSections; ++i) {
		current_image_section[i].PointerToRawData = current_image_section[i].VirtualAddress;
	}

	auto text_section = this->pe->get_section(".text");
	auto base = this->pe->get_buffer()->data();

	for (auto func = functions.begin(); func != functions.end(); ++func) {

		if (func->has_jumptables)
			continue;

		auto first_instruction = func->instructions.begin();

		uint8_t jmp_shell[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };

		if (func->offset != -1) {
			uint32_t src = text_section->VirtualAddress + func->offset;
			uint32_t dst = first_instruction->relocated_address - (uint64_t)pe->get_buffer()->data();


			*(int32_t*)&jmp_shell[1] = (signed int)(dst - src - sizeof(jmp_shell));

			for (int i = 0; i < func->size - 5; i++) {
				*(uint8_t*)((uint64_t)base + src + 5 + i) = rand() % 255 + 1;
			}

			memcpy((void*)(base + src), jmp_shell, sizeof(jmp_shell));
		}
	}

}

void obfuscator::run(PIMAGE_SECTION_HEADER new_section, bool obfuscate_entry_point, bool encode_import_names) {
	if (encode_import_names && !obfuscate_entry_point)
		throw std::runtime_error("import name encoding requires a custom EXE entry point");

	if (!this->analyze_functions())
		throw std::runtime_error("couldn't analyze functions");

	*(uint32_t*)(pe->get_buffer()->data() + new_section->VirtualAddress) = _rotl(pe->get_nt()->OptionalHeader.AddressOfEntryPoint, pe->get_nt()->FileHeader.TimeDateStamp) ^ pe->get_nt()->OptionalHeader.SizeOfStackCommit;

	code.init(rt.environment());
	code.attach(&this->assm);


	printf("OBFUSCATING: %zu\n", functions.size());

	//Actual obfuscation passes

	for (auto func = functions.begin(); func != functions.end(); func++) {

		if (func->has_jumptables)
			continue;

		//Obfuscate control flow
		if (func->ctfflattening && !func->preserve_unwind)
			this->flatten_control_flow(func);

		for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); instruction++) {



			//Obfuscate IAT
			if (func->iatobf && instruction->isjmpcall && instruction->relative.target_inst_id == -1 &&
				this->obfuscate_iat_call(func, instruction))
				continue;
			if (func->preserve_unwind)
				continue;


			//Obfuscate 0xFF instructions to throw off disassemblers
			if (func->antidisassembly) {
				if (instruction->raw_bytes.data()[0] == 0xFF)
					this->obfuscate_ff(func, instruction);
			}


			//Obfuscate ADD
			if (func->mutateobf) {
				if (instruction->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_ADD)
					this->obfuscate_add(func, instruction);
			}


			//Obfuscate LEA
			if (func->leaobf) {
				if (instruction->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_LEA && instruction->has_relative)
					this->obfuscsate_lea(func, instruction);
			}



			//Obfuscate MOV
			if (func->movobf) {
				if (instruction->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_MOV)
				{
					int randnum = rand() % 3 + 1;
					int i = 0;
					while (this->obfuscate_mov(func, instruction) && i < randnum) {
						instruction -= 6;
						i++;
					}
				}
			}

			if (func->antidisassembly) {
				int randval = rand() % 20 + 1;

				if (randval == 1) {
					this->add_junk(func, instruction);
				}
			}


		}

	}

	functions.insert(functions.end(), iat_thunks.begin(), iat_thunks.end());
	iat_thunks.clear();
	this->relocate(new_section);

	if (!this->convert_relative_jmps(new_section))
		throw std::runtime_error("couldn't convert relative jmps");

	if (!this->apply_relocations(new_section))
		throw std::runtime_error("couldn't apply relocs");

	this->compile(new_section);
	if (obfuscate_entry_point)
		this->add_custom_entry(new_section, encode_import_names);
	emit_base_relocations(new_section);
	emit_unwind(new_section);
}

uint32_t obfuscator::get_added_size() {
	return this->total_size_used;
}

std::vector<obfuscator::instruction_t>obfuscator::instructions_from_jit(const uint8_t* code, uint32_t size) {

	std::vector<instruction_t>instructions;

	uint32_t offset = 0;
	ZydisDisassembledInstruction zyinstruction{};
	while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, (ZyanU64)(code + offset), (const void*)(code + offset), size - offset, &zyinstruction))) {

		instruction_t new_instruction{};
		new_instruction.load(-1, zyinstruction, (uint64_t)(code + offset));
		instructions.push_back(new_instruction);
		offset += new_instruction.zyinstr.info.length;
	}

	return instructions;
}

bool is_jmpcall(ZydisDecodedInstruction instr)
{
	switch (instr.mnemonic)
	{
	case ZYDIS_MNEMONIC_JNBE:
	case ZYDIS_MNEMONIC_JB:
	case ZYDIS_MNEMONIC_JBE:
	case ZYDIS_MNEMONIC_JCXZ:
	case ZYDIS_MNEMONIC_JECXZ:
	case ZYDIS_MNEMONIC_JKNZD:
	case ZYDIS_MNEMONIC_JKZD:
	case ZYDIS_MNEMONIC_JL:
	case ZYDIS_MNEMONIC_JLE:
	case ZYDIS_MNEMONIC_JNB:
	case ZYDIS_MNEMONIC_JNL:
	case ZYDIS_MNEMONIC_JNLE:
	case ZYDIS_MNEMONIC_JNO:
	case ZYDIS_MNEMONIC_JNP:
	case ZYDIS_MNEMONIC_JNS:
	case ZYDIS_MNEMONIC_JNZ:
	case ZYDIS_MNEMONIC_JO:
	case ZYDIS_MNEMONIC_JP:
	case ZYDIS_MNEMONIC_JRCXZ:
	case ZYDIS_MNEMONIC_JS:
	case ZYDIS_MNEMONIC_JZ:
	case ZYDIS_MNEMONIC_JMP:
	case ZYDIS_MNEMONIC_CALL:
	case ZYDIS_MNEMONIC_LOOP:
	case ZYDIS_MNEMONIC_LOOPE:
	case ZYDIS_MNEMONIC_LOOPNE:
		return true;
	default:
		return false;
	}
	return false;
}

void obfuscator::instruction_t::load_relative_info() {

	if (!(this->zyinstr.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE))
	{
		this->relative.offset = 0; this->relative.size = 0; this->has_relative = false;
		return;
	}

	this->has_relative = true;
	this->isjmpcall = is_jmpcall(this->zyinstr.info);

	ZydisInstructionSegments segs;
	ZydisGetInstructionSegments(&this->zyinstr.info, &segs);
	for (uint8_t idx = 0; idx < this->zyinstr.info.operand_count; ++idx)
	{
		auto& op = this->zyinstr.operands[idx];


		if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
		{
			if (op.imm.is_relative)
			{
				for (uint8_t segIdx = 0; segIdx < segs.count; ++segIdx)
				{
					auto seg = segs.segments[segIdx];

					if (seg.type == ZYDIS_INSTR_SEGMENT_IMMEDIATE)
					{
						this->relative.offset = this->zyinstr.info.raw.imm->offset;
						this->relative.size = this->zyinstr.info.raw.imm->size;
						break;
					}
				}
			}
		}
		if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
		{
			if (op.mem.base == ZYDIS_REGISTER_RIP)
			{
				for (uint8_t segIdx = 0; segIdx < segs.count; ++segIdx)
				{
					auto seg = segs.segments[segIdx];

					if (seg.type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT)
					{
						this->relative.offset = this->zyinstr.info.raw.disp.offset;
						this->relative.size = this->zyinstr.info.raw.disp.size;
						break;
					}
				}
			}
		}
	}
}

void obfuscator::instruction_t::load(int funcid, std::vector<uint8_t>raw_data) {

	this->inst_id = instruction_id++;
	ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, (ZyanU64)raw_data.data(), (const void*)(raw_data.data()), raw_data.size(), &this->zyinstr);
	this->func_id = funcid;
	this->raw_bytes = raw_data;
	this->load_relative_info();
}
void obfuscator::instruction_t::load(int funcid, ZydisDisassembledInstruction zyinstruction, uint64_t runtime_address) {
	this->inst_id = instruction_id++;
	this->zyinstr = zyinstruction;
	this->func_id = funcid;
	this->raw_bytes.resize(this->zyinstr.info.length); memcpy(this->raw_bytes.data(), (void*)runtime_address, this->zyinstr.info.length);
	this->load_relative_info();
}

void obfuscator::instruction_t::reload() {
	ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, (ZyanU64)this->raw_bytes.data(), (const void*)this->raw_bytes.data(), this->raw_bytes.size(), &this->zyinstr);
	this->load_relative_info();
}

void obfuscator::instruction_t::print() {
	char buffer[256];
	ZydisFormatterFormatInstruction(&formatter, &this->zyinstr.info,this->zyinstr.operands,this->zyinstr.info.operand_count,
		buffer, sizeof(buffer), runtime_address, ZYAN_NULL);
	puts(buffer);
}

std::unordered_map<ZydisRegister_, x86::Gp>obfuscator::lookupmap = {
	//8bit
	{ZYDIS_REGISTER_AL, x86::al},
	{ZYDIS_REGISTER_CL, x86::cl},
	{ZYDIS_REGISTER_DL, x86::dl},
	{ZYDIS_REGISTER_BL, x86::bl},
	{ZYDIS_REGISTER_AH, x86::ah},
	{ZYDIS_REGISTER_CH, x86::ch},
	{ZYDIS_REGISTER_DH, x86::dh},
	{ZYDIS_REGISTER_BH, x86::bh},
	{ZYDIS_REGISTER_SPL, x86::spl},
	{ZYDIS_REGISTER_BPL, x86::bpl},
	{ZYDIS_REGISTER_SIL, x86::sil},
	{ZYDIS_REGISTER_DIL, x86::dil},
	{ZYDIS_REGISTER_R8B, x86::r8b},
	{ZYDIS_REGISTER_R9B, x86::r9b},
	{ZYDIS_REGISTER_R10B, x86::r10b},
	{ZYDIS_REGISTER_R11B, x86::r11b},
	{ZYDIS_REGISTER_R12B, x86::r12b},
	{ZYDIS_REGISTER_R13B, x86::r13b},
	{ZYDIS_REGISTER_R14B, x86::r14b},
	{ZYDIS_REGISTER_R15B, x86::r15b},


	//16bit
	{ZYDIS_REGISTER_AX, x86::ax},
	{ZYDIS_REGISTER_CX, x86::cx},
	{ZYDIS_REGISTER_DX, x86::dx},
	{ZYDIS_REGISTER_BX, x86::bx},
	{ZYDIS_REGISTER_SP, x86::sp},
	{ZYDIS_REGISTER_BP, x86::bp},
	{ZYDIS_REGISTER_SI, x86::si},
	{ZYDIS_REGISTER_DI, x86::di},
	{ZYDIS_REGISTER_R8W, x86::r8w},
	{ZYDIS_REGISTER_R9W, x86::r9w},
	{ZYDIS_REGISTER_R10W, x86::r10w},
	{ZYDIS_REGISTER_R11W, x86::r11w},
	{ZYDIS_REGISTER_R12W, x86::r12w},
	{ZYDIS_REGISTER_R13W, x86::r13w},
	{ZYDIS_REGISTER_R14W, x86::r14w},
	{ZYDIS_REGISTER_R15W, x86::r15w},

	//32bit

	{ZYDIS_REGISTER_EAX, x86::eax},
	{ZYDIS_REGISTER_ECX, x86::ecx},
	{ZYDIS_REGISTER_EDX, x86::edx},
	{ZYDIS_REGISTER_EBX, x86::ebx},
	{ZYDIS_REGISTER_ESP, x86::esp},
	{ZYDIS_REGISTER_EBP, x86::ebp},
	{ZYDIS_REGISTER_ESI, x86::esi},
	{ZYDIS_REGISTER_EDI, x86::edi},
	{ZYDIS_REGISTER_R8D, x86::r8d},
	{ZYDIS_REGISTER_R9D, x86::r9d},
	{ZYDIS_REGISTER_R10D, x86::r10d},
	{ZYDIS_REGISTER_R11D, x86::r11d},
	{ZYDIS_REGISTER_R12D, x86::r12d},
	{ZYDIS_REGISTER_R13D, x86::r13d},
	{ZYDIS_REGISTER_R14D, x86::r14d},
	{ZYDIS_REGISTER_R15D, x86::r15d},

	//64bit

	{ZYDIS_REGISTER_RAX, x86::rax},
	{ZYDIS_REGISTER_RCX, x86::rcx},
	{ZYDIS_REGISTER_RDX, x86::rdx},
	{ZYDIS_REGISTER_RBX, x86::rbx},
	{ZYDIS_REGISTER_RSP, x86::rsp},
	{ZYDIS_REGISTER_RBP, x86::rbp},
	{ZYDIS_REGISTER_RSI, x86::rsi},
	{ZYDIS_REGISTER_RDI, x86::rdi},
	{ZYDIS_REGISTER_R8, x86::r8},
	{ZYDIS_REGISTER_R9, x86::r9},
	{ZYDIS_REGISTER_R10, x86::r10},
	{ZYDIS_REGISTER_R11, x86::r11},
	{ZYDIS_REGISTER_R12, x86::r12},
	{ZYDIS_REGISTER_R13, x86::r13},
	{ZYDIS_REGISTER_R14, x86::r14},
	{ZYDIS_REGISTER_R15, x86::r15}
};
