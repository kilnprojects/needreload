# Security Policy

## Architectural Security Guarantees

`needreload` inspects live process descriptors (`/proc/<pid>/fd`), environment maps, private keys, PKCS#12/JKS keystores, and TLS listeners. The workspace enforces strict compile-time and runtime hardening:

- **`#![forbid(unsafe_code)]`** across all workspace crates (`domain`, `linux`, `tls`, `app`, `cli`).
- **Path & Symlink Hardening (Anti-CVE-2024-48990):** `/proc` and disk reads use bounded file caps and `O_NOFOLLOW` / `rustix::fs` protections rather than blind unbounded reads.
- **Digest-Only Secret Handling (`NR014`):** `revoke-check` locks credentials inside `Zeroizing<Vec<u8>>` (`zeroize`), matches via constant-time `SHA-256` / `HMAC-SHA256` comparison (`subtle`), and never prints plaintext secrets or private keys to logs, JSON, SARIF, OpenMetrics, or `Debug` output.
- **Read-Only Kubernetes Auditing (`--k8s-api`):** Uses least-privilege `get`/`list` RBAC rules (opt-in and disabled by default in the Helm chart) with in-memory inspection only.
- **Verification Gates:** CI runs `cargo fmt`, `cargo clippy`, strict `rustdoc`, `cargo deny`, `cargo test` (`83` workspace tests), and `cargo +nightly miri test -p needreload-domain` on every push; Verus deductive proofs (`verus/state_proofs.rs`), Kani model checking harnesses, `cargo audit`, `actionlint`, and `zizmor` are run locally ahead of releases.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, credential leaks, or bypasses.

Send a report directly to:

- **Email:** `kilnprojects@proton.me`

Include:

1. A clear description of the vulnerability and affected subcommand/module (`scan`, `verify-wire`, `preflight`, `revoke-check`, `serve`, `--k8s-api`, Helm chart).
2. Minimal steps or a sample input (redacted of any real production keys/secrets) to reproduce the issue.
3. Any suggested remediation if known.

We aim to acknowledge reports within **48 hours** and provide an assessment or fix timeline shortly after reproduction.
