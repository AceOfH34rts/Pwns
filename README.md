# Pwns

Three small binary-exploitation demos written in C++ for an isolated local Windows x64 VM.

- `SomeOverFlow` — network stack-overflow demo with an information leak, stack pivot, and IAT-based ROP chain.
- `LeftOvers` — heap use-after-free demo.
- `StringsGoDeep` — format-string demo.

Each folder has only `vuln.cpp`, `exploit.cpp`, a `Makefile`, and a short README. Build with MinGW-w64 from an MSYS2 shell. `SomeOverFlow` runs as a TCP service (loopback by default; `--any` binds all interfaces) and its harness computes runtime addresses from the handshake; `LeftOvers` and `StringsGoDeep` use the fixed addresses documented in their READMEs.

Image-relative offsets are documented for the toolchain in the Makefiles. Changing the compiler or linker options changes the constants.
