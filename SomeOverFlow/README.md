# SomeOverFlow

Stack overflow in a fixed-address x64 PE. The exploit overwrites the saved return address at offset 72 with a `jmp rsp` pivot, then places shellcode on the stack. The shellcode calls `WinExec("calc.exe", 5)` and exits with 42.

Build and run from an MSYS2 shell in an isolated Windows x64 VM:

```
make
./exploit.exe
```

Expected: Calculator opens.

Constants for this exact build: pivot `0x140001494`, `WinExec` IAT `0x1400081e8`, `ExitProcess` IAT `0x1400081a0`.
