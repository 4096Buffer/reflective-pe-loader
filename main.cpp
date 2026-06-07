#include <iostream>
#include <windows.h>
#include <fstream>
#include <vector>

int main() {
	std::string dll_path = "test_dll.dll";

	std::ifstream file(dll_path, std::ios::binary);

	file.seekg(0, std::ios::end);
	size_t size = file.tellg();
	file.seekg(0, std::ios::beg);

	std::vector<BYTE> buffer(size);

	file.read(reinterpret_cast<char*>(buffer.data()), size);

	std::cout << "Wczytano plik dll";

	PIMAGE_DOS_HEADER dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(buffer.data());

	if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
		std::cout << "To nie jest poprawny plik PE! \n";
		return 1;
	}

	if (dos_header->e_lfanew + sizeof(IMAGE_DOS_HEADER) > size) {
		std::cout << "Struktura PE jest niepoprawna! \n";
		return 1;
	}

	PIMAGE_NT_HEADERS nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS>(buffer.data() + dos_header->e_lfanew);

	if (nt_headers->Signature != IMAGE_NT_SIGNATURE) {
		std::cout << "Sygnatura NT jest niepoprawna! \n";
		return 1;
	}

	PIMAGE_FILE_HEADER file_header = &nt_headers->FileHeader;
	PIMAGE_OPTIONAL_HEADER optional_header = &nt_headers->OptionalHeader;

	LPVOID base = VirtualAlloc(
		(LPVOID)optional_header->ImageBase,
		optional_header->SizeOfImage,
		MEM_COMMIT | MEM_RESERVE,
		PAGE_EXECUTE_READWRITE
	);

	if (!base) {
		base = VirtualAlloc(
			NULL,
			optional_header->SizeOfImage,
			MEM_COMMIT | MEM_RESERVE,
			PAGE_EXECUTE_READWRITE
		);
	}

	if (!base) {
		std::cout << "Blad alokacji pamieci \n";
		return 1;
	}

	memcpy(base, buffer.data(), optional_header->SizeOfHeaders);

	std::cout << "Pamiec zaalokowana. \n";

	PIMAGE_SECTION_HEADER section = reinterpret_cast<PIMAGE_SECTION_HEADER>(
		reinterpret_cast<uint8_t*>(nt_headers) + 4 + sizeof(IMAGE_FILE_HEADER) + file_header->SizeOfOptionalHeader
	);

	for (int i = 0; i < file_header->NumberOfSections; i++) {
		LPVOID dest = (LPVOID)((BYTE*)base + section[i].VirtualAddress);
		LPVOID src = (LPVOID)(buffer.data() + section[i].PointerToRawData);

		memcpy(dest, src, section[i].SizeOfRawData);

		std::cout << "Skopiowano sekcje: " << section[i].Name << "\n";
	}
	
	PIMAGE_DATA_DIRECTORY import_dir = &optional_header->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	PIMAGE_IMPORT_DESCRIPTOR import_desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
		(BYTE*)base + import_dir->VirtualAddress
	);

	while (import_desc->Name != 0) {
		char* dll_name = (char*)((BYTE*)base + import_desc->Name);
		HMODULE dll = LoadLibraryA(dll_name); // Zamien na rekurencje pozniej jbc loadlibrary

		if (!dll) {
			std::cout << "Blad podczas ladowania DLLek dllki xd\n";
			return 1;
		}

		std::cout << "importuje dll: " << dll_name << "\n";

		PIMAGE_THUNK_DATA thunk_orig = reinterpret_cast<PIMAGE_THUNK_DATA>(
			(BYTE*)base + import_desc->OriginalFirstThunk
		);

		PIMAGE_THUNK_DATA thunk_iat = reinterpret_cast<PIMAGE_THUNK_DATA>(
			(BYTE*)base + import_desc->FirstThunk
		);

		while (thunk_orig->u1.AddressOfData != 0) {
			if (IMAGE_SNAP_BY_ORDINAL(thunk_orig->u1.Ordinal)) {
				thunk_iat->u1.Function = (ULONG_PTR)GetProcAddress(dll, (LPCSTR)IMAGE_ORDINAL(thunk_orig->u1.Ordinal));
			}
			else {
				PIMAGE_IMPORT_BY_NAME ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
					(BYTE*)base + thunk_orig->u1.AddressOfData
					);
				thunk_iat->u1.Function = (ULONG_PTR)GetProcAddress(dll, ibn->Name);
			}

			thunk_orig++;
			thunk_iat++;
		}

		import_desc++;
	}

	ULONGLONG delta = (ULONGLONG)base - optional_header->ImageBase;

	if (delta != 0) {
		PIMAGE_DATA_DIRECTORY reloc_dir = &optional_header->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
		PIMAGE_BASE_RELOCATION reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
			(BYTE*)base + reloc_dir->VirtualAddress
		);

		while (reloc->VirtualAddress != 0) {
			DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
			WORD* entries = (WORD*)(reloc + 1);

			for (DWORD i = 0; i < count; i++) {
				if ((entries[i] >> 12) == IMAGE_REL_BASED_DIR64) {
					ULONGLONG* addr = (ULONGLONG*)((BYTE*)base + reloc->VirtualAddress + (entries[i] & 0xFFF));
					*addr += delta;
				}
			}

			reloc = (PIMAGE_BASE_RELOCATION)((BYTE*)reloc + reloc->SizeOfBlock);
		}
	}

	typedef BOOL(WINAPI* DLLMAIN)(HINSTANCE, DWORD, LPVOID);

	DLLMAIN entryPoint = (DLLMAIN)((BYTE*)base + optional_header->AddressOfEntryPoint);
	
	entryPoint((HINSTANCE)base, DLL_PROCESS_ATTACH, NULL);

	std::cout << "uruchomiona\n";

}
