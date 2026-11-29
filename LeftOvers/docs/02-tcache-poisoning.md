# Tcache Poisoning

Modern glibc protects singly linked tcache pointers with safe-linking. For a chunk stored at address `P`, the next pointer is encoded as:

```text
encoded = (P >> 12) ^ next
```

The allocator decodes it during allocation by XORing with `P >> 12`.

## Exploitation steps

1. Resolve `status_word` from the target ELF symbol table.
2. Run the target and parse the `chunk: 0x...` leak for chunk A.
3. Compute `encoded = (A >> 12) ^ status_word`.
4. Send the encoded value as 8 raw little-endian bytes into the freed chunk.
5. Let the target perform two allocations. The second allocation returns `status_word`, and the program writes `42`.

## Local adaptation

The proof-of-concept was validated on Debian glibc 2.43. The target is built as non-PIE so the global symbol address is stable and can be resolved directly from the ELF file.
