# SomeOverFlow


Part of the `Pwns` repository.
![C](https://img.shields.io/badge/language-C-00599C?logo=c&logoColor=white)
![C++](https://img.shields.io/badge/language-C%2B%2B-00599C?logo=cplusplus&logoColor=white)
![Targets](https://img.shields.io/badge/targets-Windows%20x86%20%2B%20x64%20%2B%20Linux-0078D6)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A clean stack buffer-overflow PoC written in C and C++. The same vulnerable C target is built as Windows PE32, Windows PE32+, and a native Linux ELF64 twin. The exploit overwrites the saved return address with an in-image `jmp esp` / `jmp rsp` pivot and executes position-independent shellcode.

- Windows x86/x64: `WinExec("calc.exe", SW_SHOW)` then `ExitProcess(42)`.
- Linux x64: `write(1, diagnostic, len)` then `exit(42)`.

Exit status `42` is the proof of control-flow hijack. No CTF marker is used.

## Layout

```text
.
├── include/
│   ├── binfmt.hpp       PE32/PE32+/ELF64 reader
│   ├── shellcode.hpp    shellcode byte builders
│   ├── payload.hpp      shared payload construction
│   ├── cyclic.hpp       cyclic pattern helper
│   └── lab_config.h     frame size, command, exit code
├── src/
│   ├── vuln.c           vulnerable target
│   ├── exploit.cpp      local and TCP exploit driver
│   ├── server.cpp       one-shot TCP relay
│   ├── pe_flags.cpp     PE header normalizer
│   └── cyclic.cpp       cyclic CLI
├── tests/test_lab.cpp
├── docs/
├── Makefile
└── CREDITS.md, LICENSE, SECURITY.md
```

## Quick start

```sh
make clean
make test
```

Expected tail:

```text
[+] all static checks passed
[*] offset   : 64 frame + 8 saved BP = 72
[*] pivot    : 0x4011a6 (jmp rsp)
[*] strategy : Linux write() shellcode -> exit(42)
[SomeOverFlow] native shellcode reached
[+] SUCCESS: shellcode executed; target exited 0x42
```

The relay path is tested with:

```sh
make test-remote
```

## Targets

| Target | Return address | Pivot | Payload |
|---|---:|---|---:|
| `vuln_x86.exe` | 68 | `jmp esp` | 109 bytes |
| `vuln_x64.exe` | 72 | `jmp rsp` | 146 bytes |
| `vuln_native` | 72 | `jmp rsp` | 165 bytes |

Offsets are `LAB_BUF_SIZE` (64) plus one saved frame-pointer slot. The pivot symbol is resolved from each binary; no stack address is guessed.

## Windows verification

Windows binaries cannot be executed on the Linux build host. Copy these into an isolated Windows VM:

```text
vuln_x86.exe
vuln_x64.exe
exploit_x64.exe
server_x64.exe
```

Then run:

```cmd
exploit_x64.exe vuln_x64.exe
exploit_x64.exe vuln_x86.exe
```

The expected result is `calc.exe` followed by exit code `42`. For remote mode, start `server_x64.exe vuln_x64.exe 4444 0.0.0.0` in the VM and run `./build/exploit build/vuln_x64.exe --host <VM_IP> --port 4444` on the build host.

Details: [docs/04-verification.md](docs/04-verification.md).

## Design notes

- The input format is `<length>\n<raw bytes>` via `fread()`, so NUL bytes in addresses and shellcode survive.
- Both PEs are fixed-base at `0x41410000` with ASLR disabled.
- DEP/NX is disabled on purpose because the PoC executes stack shellcode.
- The target imports `WinExec` and `ExitProcess` so the shellcode can patch their IAT addresses from the parsed PE.
- Everything is C/C++; no third-party libraries.

## Documentation

1. [The vulnerability](docs/01-vulnerability.md)
2. [Offset and payload layout](docs/02-offset-and-chain.md)
3. [Tool reference](docs/03-tools.md)
4. [Local and Windows verification](docs/04-verification.md)
5. [Credits](CREDITS.md)

## Safety

Use a disposable VM. Do not expose the relay to untrusted networks or run the target on a host with real credentials. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
