# LeftOvers

C++ use-after-free demo. A function-pointer chunk is freed, reallocated, and overwritten with the address of `updated`; the stale pointer then calls through that address.

Build from an MSYS2 shell in an isolated Windows x64 VM:

```
make
./exploit.exe
```

Constant in this build: `updated` at `0x1400014a1`.
