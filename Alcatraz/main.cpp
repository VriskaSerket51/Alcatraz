#include "pe/pe.h"
#include "pdbparser/pdbparser.h"
#include "obfuscator/obfuscator.h"

#include <iostream>
#include <filesystem>
#include <ctime>

int main(int args, char* argv[]) {

	if (args < 2 || args > 3 || (args == 3 && std::string(argv[2]) != "--encode-import-names")) {
		printf("Usage: Alcatraz-con <binary_path> [--encode-import-names]\n");
		return 1;
	}


	std::string binary_path = argv[1];
	const clock_t begin_time = clock();

	try {
		srand(time(NULL));

		pe64 pe(binary_path);
		pdbparser pdb(&pe);
	
		auto functions = pdb.parse_functions();
		std::cout << "Successfully parsed " << functions.size() << " function(s)" << std::endl;

		auto new_section = pe.create_section(".0Dev", 10000000, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);

		obfuscator obf(&pe);
		obf.create_functions(functions);
		const auto nt = pe.get_nt();
		const bool custom_entry = !(nt->FileHeader.Characteristics & IMAGE_FILE_DLL) &&
			nt->OptionalHeader.Subsystem != IMAGE_SUBSYSTEM_NATIVE;
		obf.run(new_section, custom_entry, args == 3);
	
		auto extension = std::filesystem::path(binary_path).extension();
		pe.save_to_disk(std::filesystem::path(binary_path).replace_extension().string() + ".obf" + extension.string(), new_section, obf.get_added_size());
			

	}
	catch (const std::exception& e)
	{
		std::cout << "Runtime error: " << e.what() << std::endl;
		return 1;
	}

	std::cout << "Finished in " << float(clock() - begin_time) / CLOCKS_PER_SEC << " seconds" << std::endl;
	return 0;
}
