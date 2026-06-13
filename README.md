# Custom Win32 PE Image Loader
**Disclaimer**
This project is intended for educational and personal use only. The author is not responsible for any misuse, damage, or illegal activities arising from the use of this code. Use at your own risk.

An educational project focused on Windows Internals and the anatomy of Portable Executable (PE) files. This code implements a custom memory loader that manually maps and executes a DLL file directly within the process's virtual address space, bypassing standard system APIs.

## Features
* **Header Validation:** Manual verification of DOS and NT structures (`IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS`).
* **Section Mapping:** Virtual memory allocation via `VirtualAlloc` and copying sections according to their virtual addresses.
* **IAT Resolution:** Parsing the Import Address Table and resolving function pointers with support for both named and ordinal imports (`IMAGE_SNAP_BY_ORDINAL`).
* **Base Relocation:** Adjusting absolute memory pointers (ASLR support) using bitwise operations (`>> 12` for type verification, `& 0xFFF` for page offset calculation).
* **Execution:** Locating the entry point (`AddressOfEntryPoint`) and invoking `DllMain` directly.

## Repository Structure
* `main.cpp` - Core C++ implementation of the loader.

---
*This repository is intended strictly for educational and research purposes.*
