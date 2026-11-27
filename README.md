# AES-GCM Nonce Reuse Inspector

[![GitHub Repository](https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge&logo=github)](https://github.com/Olamideakinade/gcm-nonce-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

![Project Snapshot](preview.svg)

`gcm-nonce-audit` is a lightweight Go command-line tool designed to inspect cryptographic log dumps and packet traces for AES-GCM nonce reuse vulnerabilities.

Reusing a nonce under the same symmetric key in AES-GCM compromises confidentiality and allows plaintext recovery via authentication tag collisions. This utility parses CSV-formatted audit logs to flag identical nonces tied to the same key identifier.

## Key Capabilities

- **Stream Processing**: Efficiently reads large log files line-by-line using buffered I/O.
- **Strict Hex Validation**: Validates nonce structures before tracking state.
- **Exit Code Integration**: Returns standardized exit codes (0 for clean, 2 for vulnerability discovered) for CI/CD pipeline integration.

## Terminal Demonstration

```bash
$ gcm-nonce-audit -file samples/audit_fail.csv
[!] CRITICAL: AES-GCM Nonce reuse detected across 1 distinct vectors!
  - Key ID: prod-key-01 | Nonce: 000000000000000000000001
    -> Line 2 (Ciphertext snippet: 4fbc3a8f110029bc...)
    -> Line 5 (Ciphertext snippet: 8871ab09fe1234aa...)

$ echo $?
2
```

## Quickstart

Clone the repository and run the test suite:

```bash
git clone https://github.com/audit-tools/gcm-nonce-audit.git
cd gcm-nonce-audit
go test -v ./...
```

Build and run against your target log files:

```bash
go build -o bin/gcm-nonce-audit main.go
./bin/gcm-nonce-audit -file path/to/logs.csv
```

## Architecture & Design

The tool avoids heavy dependencies by operating directly on standard library abstractions. The core audit loop constructs a nested map structure (`map[KeyID]map[Nonce][]AuditRecord`) to aggregate line occurrences and isolate collisions deterministically.

## License

MIT
