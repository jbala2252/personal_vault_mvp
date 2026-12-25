# Architecture decisions — Personal Digital Vault

This file records decisions that implementation must preserve. The approved
`personal_digital_vault_design_plan_v1.1.md` remains the complete architecture
baseline; this file is a concise engineering guardrail.

| Decision | Chosen direction | Do not substitute without explicit review |
|---|---|---|
| Client | Flutter + Dart | Separate native apps or web-first rewrite |
| Targets | Android, Windows, macOS | Treating one platform as the only target |
| Native security/crypto | Rust core via narrow Dart FFI; OS adapters | Long-lived raw keys in ordinary Dart objects |
| Local persistence | SQLCipher SQLite + FTS5 | Encrypted JSON file as final storage |
| Cloud | User-selected provider; ciphertext only | Product-hosted backend or plaintext cloud sync |
| Backend | No self-hosted backend initially | Spring Boot service |
| Offline | Vault usable offline | Cloud login required to unlock |
| Crypto | Vetted libraries and reviewed primitives | Custom algorithms or improvised protocols |
| Sync | Append-only per-device journals, versioning, conflict and rollback controls | Last-write-wins destructive overwrite |
| Recovery | Locally generated high-entropy recovery kit and tested restore | Email/support reset of master secret |
| Test data | Synthetic only | Real identity documents, account details or credentials |
| DigiLocker | Out of scope | Reintroduce without explicit product decision |

## Delivery order

Phase 0: prove platform/toolchain, Rust FFI, OS key store and SQLCipher/FTS5.
Phase 1: secure local vault and encrypted persistence.
Phase 2: recovery and trusted-device lifecycle foundations.
Phase 3: document management, version history, local search and OCR.
Phase 4: encrypted cloud synchronization and provider adapters.
Later: sharing, nearby transfer, autofill and emergency access after separate
threat models and security review.
