# SomeOverFlow

C++ stack-overflow demo in a fixed-address x64 PE. The payload overwrites the saved return address at offset 72 with a `jmp rsp` pivot and places shellcode on the stack. The shellcode calls `WinExec` with `notepad.exe`, then `ExitProcess`.

Build from an MSYS2 shell in an isolated Windows x64 VM:

```
make
./exploit.exe
```

Constants in this build: pivot `0x140001494`, `WinExec` IAT `0x1400081e8`, `ExitProcess` IAT `0x1400081a0`.
