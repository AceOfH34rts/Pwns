# StringsGoDeep


Part of the `Pwns` repository.
A local, self-contained Linux ELF64 proof of concept for an unchecked format string passed to `printf`. The target accepts a length-prefixed byte blob on standard input, treats it as a format string, and passes a pointer to a global integer as the sole variadic argument. A positional write conversion turns the printed width into a controlled integer write.

## Layout

- `src/vuln.c` — the vulnerable target.
- `src/lab_io.hpp` — small process and pipe helper shared by the driver and tests.
- `src/exploit.cpp` — local driver with dump and dry-run modes.
- `tests/test_lab.cpp` — static and runtime checks.
- `docs/` — vulnerability, chain, and verification notes.

## Build and run

    make clean
    make all
    make test

Build artifacts are placed under `build/`. The C target is linked as a non-position-independent ELF64 executable with debug information and without stack protection, so the observed behaviour is deterministic across local runs.

## Input contract

The target reads a decimal byte count, consumes one delimiter byte, then reads exactly that many raw bytes. The bytes become the format string verbatim. The driver sends the count, a newline, and the payload.

## Payload

`%1$042d%1$n`

The first conversion emits a zero-padded decimal value of exactly forty-two characters. The second conversion stores the running output count into the caller-supplied integer pointer. The target then reports a verified status and exits with status 42.

## Modes

- `build/exploit` runs the target and verifies the outcome.
- `build/exploit --dump` prints the payload bytes.
- `build/exploit --dry-run` prints the planned input without launching the target.

## Policy

The tree is kept source-only. `make clean` removes all build output, and `make policy` checks that no build directory, object files, or source comments remain. Language mode is left to the compiler default; no explicit language mode is selected.

## Scope

Local educational use only. No network access, no external services, no third-party code.
