# LeftOvers


Part of the `Pwns` repository.
`LeftOvers` is a local Linux ELF64 proof-of-concept demonstrating a heap use-after-free write that enables tcache poisoning under glibc safe-linking. The project is implemented in C and C++ only, with no external runtime dependencies.

## Layout

- `src/vuln.c`: vulnerable non-PIE target
- `src/elfutil.hpp`, `src/elfutil.cpp`: small ELF64 symbol parser
- `src/exploit.cpp`: C++ driver that resolves symbols, builds the encoded payload, and drives the target
- `tests/test_lab.cpp`: static and runtime checks
- `docs/`: vulnerability, exploitation, and verification notes

## Build

```sh
make clean
make all
make test
```

Build outputs are placed under `build/`.

## Exploit driver

```sh
./build/exploit --dry-run --dump
./build/exploit --dump
```

The driver parses `status_word` from the ELF symbol table, reads the leaked heap address from the target, computes the safe-linking encoded pointer, and sends the 8-byte payload.

## Notes

- The target is compiled with `-O0 -g -no-pie`.
- The project uses the compiler default language mode and does not set an explicit language-version compiler option.
- The proof-of-concept is intended for controlled local research and validation.
