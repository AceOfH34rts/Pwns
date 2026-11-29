# Verification

## Automated checks

`tests/test_lab.cpp` verifies:

- ELF symbol resolution for `status_word`
- Safe-linking encode math for a sample heap address
- Exact 8-byte encoded payload bytes
- Full runtime success against `build/vuln`

## Manual check

```sh
make clean
make all
make test
./build/exploit --dump
```

A successful run prints the resolved target, leaked chunk address, encoded payload, and the target diagnostic line `status updated`, then exits successfully from the driver perspective.
