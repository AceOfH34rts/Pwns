# StringsGoDeep

Format-string write. The target enables UCRT `%n`, then `%1$042d%2$n` writes 42 to `status_word`.

Build and run from an MSYS2 shell in an isolated Windows x64 VM:

```
make
./exploit.exe
```

Expected output: `status updated`, with exit status 42.
