# Pwns

Three small binary-exploitation demos for an isolated local Windows x64 VM.

- `SomeOverFlow` — stack overflow; `exploit.exe` opens Calculator.
- `LeftOvers` — heap use-after-free; prints `status updated`.
- `StringsGoDeep` — format string; prints `status updated`.

Each folder has only `vuln.c`, `exploit.c`, a `Makefile`, and a short README. Build with MinGW-w64 and run `make run`.

Addresses are fixed for the documented build. Do not change the compiler or linker flags and expect the constants to stay valid.
