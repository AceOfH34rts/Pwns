# Pwns

Three small binary-exploitation demos written in C++ for an isolated local Windows x64 VM.

- `SomeOverFlow` — stack-overflow demo in a fixed-address PE.
- `LeftOvers` — heap use-after-free demo.
- `StringsGoDeep` — format-string demo.

Each folder has only `vuln.cpp`, `exploit.cpp`, a `Makefile`, and a short README. Build with MinGW-w64 and run `make run`.

Addresses are fixed for the documented build. Changing the compiler or linker options will change the constants.
