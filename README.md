# Pwns

Binary exploitation labs by `AceOfH34rts` (Raza Abbas Shah).

Three self-contained projects in one repository. Each folder has its own source, documentation, tests, license, credits, and build file. Every lab is built and verified locally before publication.

| Folder | Topic | What it demonstrates |
|---|---|---|
| [`SomeOverFlow`](SomeOverFlow) | Stack buffer overflow | Saved return address overwrite, deterministic `jmp esp` / `jmp rsp` pivot, position-independent shellcode. Windows x86, Windows x64, and Linux ELF64 targets. |
| [`LeftOvers`](LeftOvers) | Heap use-after-free | Freed-chunk reuse and tcache poisoning under glibc safe-linking, with an ELF64 symbol parser in the driver. Linux ELF64 target. |
| [`StringsGoDeep`](StringsGoDeep) | Format string | Unchecked `printf` format with a caller-supplied variadic pointer, positional write conversion, controlled integer write. Linux ELF64 target. |

## Layout

```text
.
├── SomeOverFlow/
├── LeftOvers/
├── StringsGoDeep/
├── .github/workflows/ci.yml
├── CREDITS.md
├── LICENSE
├── README.md
└── SECURITY.md
```

## Verify locally

```sh
cd SomeOverFlow && make clean && make all && make test && make test-remote && cd ..
cd LeftOvers && make clean && make all && make test && cd ..
cd StringsGoDeep && make clean && make all && make test && cd ..
```

CI runs the same builds and tests across all three folders. Build output is kept under each folder's `build/` directory and removed by `make clean`.

## Notes

- Source is C and C++ only. No third-party runtime libraries.
- Success is observed through plain diagnostics and exit status `42`; no CTF marker is used.
- Targets are deliberately insecure and intended for controlled local research only.
- Language mode is left to the compiler default. Build flags and offsets are documented in each folder.

See [`CREDITS.md`](CREDITS.md) for references and [`SECURITY.md`](SECURITY.md) for scope.
