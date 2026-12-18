# WinIPC

A secure, Native-AOT-friendly inter-process communication library for Windows, targeting .NET Standard 2.0.

- Host and Client roles in one library
- Four message types: Event (broadcast), Request (await a response with a timeout), Command (one-way) and Stream (file transfer handled by the library)
- Security set by the caller: named-pipe defaults with a safe baseline, or allowlists of trusted apps (MSIX package family, publisher, signed executable) with verification of every message
- Pluggable logging and security auditing

Status: design phase. See [docs/DESIGN.md](docs/DESIGN.md).
