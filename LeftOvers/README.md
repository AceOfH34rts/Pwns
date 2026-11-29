# LeftOvers

Heap use-after-free. A function-pointer chunk is freed, reallocated, and overwritten with the address of `updated`. The stale pointer then calls `updated`, which sets the status to 42.

Build and run from an MSYS2 shell in an isolated Windows x64 VM:

```
make
./exploit.exe
```

Expected output: `status updated`, with exit status 42.

Constant for this exact build: `updated` at `0x1400014a1`.
