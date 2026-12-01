# SomeOverFlow

**64-bit Windows Stack Buffer Overflow → ROP → WinExec (Notepad execution)**

A compact C++ lab: a TCP service reads a client-supplied length and hands it to `recv` for a 64-byte stack buffer without comparing it to the buffer size. The handshake leaks the address of `handle` and of `buf`, so every runtime address is known before the payload is sent. The saved return address becomes a `pop rsp` pivot into the payload, and the chain calls `WinExec("notepad.exe", SW_SHOW)` through the import table, then `ExitProcess(0)`.

## Protocol

- `vuln.exe` listens on `127.0.0.1:4444`; `vuln.exe --any` binds `0.0.0.0:4444`.
- On connect it sends 16 bytes: the runtime address of `handle` followed by the address of `buf`.
- The client sends a 4-byte length and then that many bytes. `recv_all` and `send_all` loop until the full count has moved, so partial transfers cannot truncate the handshake or the payload. The length itself is never validated against `sizeof(buf)`; that is the bug.

## Stack layout

`handle` reserves a `0x80`-byte frame with `buf` as 64 bytes at `rbp-0x40`.

| offset from `buf` | content |
| --- | --- |
| `0x00`–`0x3f` | `buf[64]` |
| `0x40` | saved `rbp` |
| `0x48` | saved return address → pivot |
| `0x50` | new `rsp` value (`buf + 0x80`) |
| `0x80` | ROP chain |
| `0x180` | `"notepad.exe"` |

## Chain

1. The saved return address is `pop rsp; ret` (RVA `0x75ec`). It loads `buf + 0x80` into `rsp` and returns into the chain.
2. `xor eax, eax; ret` (RVA `0x19b0`), `pop rax; ret` (RVA `0x210c`) with `5`, then `cmove edx, eax; mov rax, rdx; ret` (RVA `0x29bf`). `ZF` stays set through the pops, so `edx` becomes `SW_SHOW`. The image has no clean `pop rdx; ret`: every `pop rdx` sequence either dereferences a pointer or takes a conditional branch and unwinds `rsp`, so this sequence sets `uCmdShow` deterministically.
3. `pop rcx; ret` (RVA `0x2b50`) loads `buf + 0x180`, `pop rax; ret` loads `__imp_WinExec` (RVA `0xe328`), and `jmp qword ptr [rax]` (RVA `0x2132`) enters `WinExec`.
4. `WinExec` is entered with `rsp ≡ 8 (mod 16)`, which satisfies the x64 ABI. Its 32-byte home area covers `buf+0xd0`–`buf+0xef`; the return address at `buf+0xc8` points to `add rsp, 0x28; ret` (RVA `0x1438`), which steps over that area and lands on the continuation at `buf+0xf8`.
5. The continuation sets `rcx = 0` and reuses `__imp_ExitProcess` (RVA `0xe2b0`) the same way, so the service terminates with code `0` instead of returning into the overwritten frame.

The image base is `&handle - 0x155c`. The module is 64 KiB aligned, so the harness checks the low 16 bits of the leak against `0x155c` before using it. The pivot reads the leaked `buf` address directly. No executable memory is needed and no payload file is written.

## Mitigations

- **ASLR** — defeated by the handshake: the module base and the stack address are leaked before the payload is sent. Image bases change on every run.
- **DEP** — nothing written by the overflow is executed; the chain reuses existing instructions and import slots only.
- **CFG** — the image is not built with control-flow guard. `DllCharacteristics` is `0x160` (`HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`); `GUARD_CF` is absent.
- **CET / hardware shadow stack** — `CET_COMPAT` is not set and the image contains no `endbr64`, so the overwritten return address is accepted. Enabling hardware-enforced stack protection stops the chain at the pivot.
- **Stack cookies** — no `__security_cookie` is emitted, and the build uses `-fno-stack-protector`, so nothing sits between `buf` and the saved return address.

## Build and run

```
make
```

Start `vuln.exe` (or `vuln.exe --any`), then run `exploit.exe`; pass a host as its first argument to reach a listener on another machine. The harness prints the account it runs under, the computed image base, and the pivot address before sending the payload. The service prints its own account and process id, so the privilege context on both sides is visible, and the launched process inherits the service's token. Close the Notepad instance when finished.
