# Security policy

## Intentionally vulnerable target

`src/vuln.c` is deliberately exploitable. It must not be exposed to untrusted networks or run on a host with real credentials, keys, browser sessions, or cloud tokens. Use a disposable VM.

The relay binds to `127.0.0.1` by default. Passing `0.0.0.0` is only for an isolated sandbox VM.

## Repository policy

This repository must never contain private keys, API tokens, cookies, JWTs, VPN or C2 configuration, internal infrastructure details, or real CTF material. The only command executed by the PoC is `calc.exe`, and the only diagnostic text is the plain native trace line.

Before publishing:

```sh
grep -RInE --exclude-dir=build --exclude=SECURITY.md 'BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|session\.jwt|cookies\.txt' . || true
```

## Reporting

Report unintended issues in the tooling through a GitHub issue with a minimal reproduction. The overflow in `vuln.c` is intentional.
