# needreload

**The missing `needrestart` for TLS certificates, API keys, bind mounts, `systemd` env files, and live sockets.**

Written in memory-safe Rust (`#![forbid(unsafe_code)]`, Rust Edition `2024`) by **KilnProjects** (`kilnprojects/needreload`).

## Why `needreload` Exists

Tools like `certbot`, `cert-manager`, HashiCorp Vault Agent, and External Secrets Operator update certificates and secrets **on disk** — while live processes silently keep old credentials pinned in memory, unlinked inodes, immutable `/proc/<pid>/environ`, frozen Kubernetes `subPath` bind mounts, or long-lived HTTP/2 / gRPC / DB connection pools.

With CA/Browser Forum **SC-081v3** cutting max TLS certificate lifetimes (`398d -> 200d -> 100d -> 47d`), disk-only exporters turn green while production drops dead weeks later.

### 16 Production Failure Traps Eliminated (`NR001..NR016`)

| Rule | Class | What `needreload` Catches | Exact Remediation |
| :--- | :--- | :--- | :--- |
| **NR001** | Unlinked `(deleted)` FDs / `mmap` | Process holds deleted `.pem`, `.crt`, `.key`, `.jks`, `.env` in RAM | Reload daemon / restart container |
| **NR002** | Stale Inode Swap | Certbot/Kubelet rotated symlink (`archive/2.pem`) while process holds `archive/1.pem` | Reload daemon (`SIGHUP`) |
| **NR003** | Bind-Mount / K8s `subPath` Freeze | Docker single-file bind mount or K8s `..timestamp` `subPath` pinned on stale host inode (`moby#15793`, `kubernetes#50345`) | **Restart/Recreate container** (`SIGHUP` cannot fix!) |
| **NR004** | Wire-vs-Disk TLS Mismatch | Socket (`HTTPS`, `gRPC/h2`, `PostgreSQL SSLRequest`, `Redis TLS`, `SMTP STARTTLS`, `etcd`, `Kafka`, `MQTT`, `AMQPS`) serves old serial != disk | Reload daemon / drain HTTP/2 |
| **NR005** | Split-Rotation Key Mismatch | Cryptographic SPKI or CA signature mismatch (`cert` vs `key`) + partial write mtime skew | **Block reload** until atomic pair fixed |
| **NR006** | Encrypted Key Trap | Passphrase key breaks silent PostgreSQL `pg_reload_conf()` without `ssl_passphrase_command_supports_reload` | Configure passphrase helper or `0600` key |
| **NR007** | Incomplete Chain | Leaf cert served without intermediate CA (`redis#7303`, HAProxy) | Append intermediate CA chain |
| **NR008** | Key Permissions / UID | Private key `mode & 0o077 != 0` or unreadable by non-root worker UID (`EACCES` on reload) | `chmod 0600` / `chown` |
| **NR009** | `RLIMIT_NOFILE` Exhaustion | Open FDs `>= 85%` soft limit (`nginx -s reload` silent fail risk) | Raise `LimitNOFILE` |
| **NR010** | Split-Brain Draining Workers | Older Nginx/worker generations still serving old certs while master reloaded | Drain or restart |
| **NR011** | `systemd` `EnvironmentFile` Drift | `/proc/<pid>/environ` diverged from `EnvironmentFile=` (`daemon-reload` NEVER updates env!) | **`systemctl restart <unit>`** |
| **NR012** | Connection Pool Staleness | Active established TCP sockets pre-date secret/cert file mutation | Evict/recreate pools |
| **NR013** | Dormant Scheduled Jobs | Monthly/weekly `cron` or `systemd.timer` scripts referencing rotated secrets/certs | Rotate dormant targets |
| **NR014** | Safe-to-Revoke Gate | Live PID env, open FD, env file, or dormant cron still uses compromised SHA-256 secret digest | **Exit code `2` — BLOCK REVOKE** |
| **NR015** | SC-081v3 Certificate Lifecycle | Expired, not-yet-valid, or past remaining days / lifetime percentage budget | Renew certificate |
| **NR016** | Stale OCSP Stapling | Live TLS socket staples an expired, soon-expiring, revoked, or >7d stale OCSP response | Refresh OCSP cache / reload TLS daemon |

## Quickstart

```bash
# Full node/container audit (human table, JSON, SARIF, or Prometheus OpenMetrics)
needreload scan
needreload scan --format sarif > needreload.sarif
needreload scan --format json

# Compare live TLS/PostgreSQL/Redis/SMTP endpoint against disk certificate
needreload verify-wire 127.0.0.1:5432 --proto postgres --cert /etc/postgresql/17/main/server.crt

# Pre-SIGHUP cryptographic safety validation (checks SPKI pairing, CA signature, perms, Postgres trap)
needreload preflight /etc/ssl/fullchain.pem /etc/ssl/privkey.pem --ca /etc/ssl/ca.crt --mode postgresql

# Zero-knowledge Safe-to-Revoke gate (returns exit code 2 if ANY live or dormant cron consumer remains)
printf '%s' "$OLD_API_KEY_SHA256" | needreload revoke-check --digest-stdin

# Continuous low-overhead Prometheus exporter daemon (/metrics, /healthz, /v1/report)
needreload serve --listen 127.0.0.1:9108 --interval-secs 30

# Inspect kernel capabilities (CAP_DAC_READ_SEARCH / CAP_SYS_PTRACE) and namespaces
needreload doctor
```

## Workspace Architecture

Strict Ports & Adapters layout designed for zero-overhead CLI today and headless UI/agent consumption tomorrow:

- `crates/needreload-domain` — `#![no_std]` pure domain model, Type-State blinded `SecretNeedle`, `SC-081v3` `ExpiryPolicy`, `#[repr(C, align(128))]` cache-isolated metrics, Kani formal proofs.
- `crates/needreload-linux` — Zero-`unsafe` hardened `/proc`, `mountinfo`, `net/tcp{,6}`, `systemd`, and `cron` parsers using `rustix` (`O_NOFOLLOW` + read caps, anti-CVE-2024-48990).
- `crates/needreload-tls` — `(dev, ino, mtime_ns, size)` cached PEM/DER/SPKI inspector + async multi-protocol wire prober.
- `crates/needreload-app` — Bounded concurrent `JoinSet` engine, SARIF/OpenMetrics exporters, HTTP daemon.
- `crates/needreload-cli` — `clap` CLI binary backed by `MiMalloc` and locked buffered I/O.
