# 3. Tool reference

All tooling is C or C++. The headers are shared by the exploit, tests, and build helper.

## `binfmt.hpp`

A small reader for PE32, PE32+, and little-endian ELF64. It parses:

- image base and `DllCharacteristics`;
- COFF symbols and ELF `.symtab`;
- import descriptors and IAT virtual addresses;
- executable section bytes.

`BinaryInfo::symbol("stack_pivot")` resolves the pivot. `bytesAt()` verifies its `ff e4` bytes.

## `shellcode.hpp`

Emits instruction bytes explicitly:

- `windowsX86()` and `windowsX64()` patch IAT addresses into the generated code;
- `linuxX64()` emits direct `write` and `exit` syscalls.

Field offsets are returned with the shellcode so tests can verify the patched values.

## `payload.hpp`

Single source of truth for the final bytes and the wire format. Both `exploit.cpp` and `tests/test_lab.cpp` call `buildPayload()` and `wireFormat()`.

## `exploit.cpp`

```text
TARGET [--host IP --port N] [--offset N] [--dump] [--dry-run]
```

Parses the target, builds the payload, runs it locally or over TCP, and checks the exit status. `--dry-run` prints the derivation without executing the target.

## `server.cpp`

One-shot relay:

```text
server TARGET [PORT] [LISTEN_ADDR]
```

It sends `<exit code>\n` followed by target output. The default listen address is `127.0.0.1`.

## `pe_flags.cpp`

Normalizes the two-byte PE `DllCharacteristics` field. The x64 target is built with:

```sh
./build/pe_flags build/vuln_x64.exe --clear-nx --clear-aslr
```

The resulting header has DYNAMIC_BASE off and NX_COMPAT off.

## `cyclic.cpp`

```sh
./build/cyclic gen 200 > pattern.bin
./build/cyclic find 71616161 pattern.bin
```

`find` accepts plain, `0x`-prefixed, spaced, or colon-separated hex and prints a decimal byte offset.

## `tests/test_lab.cpp`

Checks headers, symbols, IAT slots, pivot bytes, payload layout, wire format, cyclic offsets, and the native runtime PoC through `make test`.
