# SomeOverFlow

**64-bit Windows Stack Buffer Overflow → ROP → WinExec (Notepad execution)**

A compact C++ lab: a loopback TCP service accepts a client-supplied length and passes it to `recv` into a 64-byte stack buffer. The overflow reaches the saved `rbp` at offset `0x40` and the saved return address at `0x48`. The handshake leaks an image pointer and the buffer address, so the exploit computes every runtime address despite ASLR.

## Chain

1. `vuln.exe` listens on `127.0.0.1:4444`. On connect it sends eight bytes of image pointer (`handle`) and eight bytes of stack pointer (`buf`).
2. The exploit sends a four-byte length followed by the payload. `recv(s, buf, len, 0)` trusts that length.
3. The saved return address becomes a `pop rsp` pivot; the following qword sets `rsp` to the overflow buffer itself. Four pops consume the pivot frame and `ret` lands at payload offset `0x80`.
4. The second stage sets `rcx` to the `"notepad.exe"` string at offset `0x180`, loads the address of the imported `WinExec` slot into `rax`, and enters it with `jmp [rax]`. `ExitProcess` is reused the same way so the process ends cleanly.

Image-relative offsets used by the harness (same toolchain as the Makefile):

| item | offset |
| --- | --- |
| `handle` (leak reference) | `0x1490` |
| `pop rsp; pop r13; pop r14; pop r15; pop rbp; ret` | `0x1b77` |
| `pop rax; ret` | `0x1f1c` |
| `pop rcx; ret` | `0x2970` |
| `jmp qword ptr [rax]` | `0x1f42` |
| `__imp_ExitProcess` | `0x81f8` |
| `__imp_WinExec` | `0x8240` |

The values are added to the leaked image base at runtime; the stack pivot uses the leaked buffer address. No executable stack is needed.

## Mitigations

- **ASLR** — defeated by the handshake leak: the image pointer yields the module base and the stack pointer yields the pivot target. System DLLs stay randomized; their IAT slots are read through the image-relative import table.
- **DEP** — the chain uses existing instructions only. No bytes written by the overflow are executed as code.
- **CFG** — the first transfer is a `ret`, which CFG does not instrument. The indirect jump targets the legitimate imported entry, so it remains a valid call target.
- **CET / shadow stack** — hardware-enforced stack protection would reject the saved-return-address overwrite. This MinGW-built image is not opted in, so the chain runs; enabling hardware-enforced stack protection for the image stops it at the pivot.

## Build and run

From an MSYS2 shell with the MinGW-w64 cross compiler:

```
make
```

Start `vuln.exe`, then run `exploit.exe` in a second terminal. The harness prints the current user context, the computed image base, and the pivot address before sending the payload. The observable result is a new `notepad.exe` owned by the same user as the harness, followed by the service exiting. Close that Notepad instance when finished. The `uCmdShow` argument is left at its incoming value; it is only a window hint and does not affect process creation.

Only loopback traffic is used. The payload is generated in memory by `exploit.exe` at run time, so there is no fixed payload file.
