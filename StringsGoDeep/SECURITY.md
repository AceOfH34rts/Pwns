# Security

This repository contains a deliberately vulnerable demonstration program. Run it only in a local, disposable environment that you control.

The target accepts arbitrary format text from standard input. The provided driver uses only a controlled payload and a local child process. Do not expose the executable to untrusted input over a network, and do not deploy it as a service.

No credentials, endpoint addresses, or external dependencies are included.
