<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.png" />
  <img alt="needreload logo" src="docs/assets/logo-light.png" width="108" />
</picture>

# needreload

**Read-only auditor that detects when renewed TLS certs, keys, bind mounts, or `systemd` env files failed to reload into running processes or live sockets.**

<p>
  <a href="https://github.com/kilnprojects/needreload/actions/workflows/ci.yml">
    <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/kilnprojects/needreload/ci.yml?branch=main&style=flat-square&label=CI" />
  </a>
  <a href="https://github.com/kilnprojects/needreload/releases">
    <img alt="Release" src="https://img.shields.io/github/v/release/kilnprojects/needreload?style=flat-square&color=0ea5e9" />
  </a>
  <a href="LICENSE">
    <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-22c55e?style=flat-square" />
  </a>
  <img alt="Rust 1.99+ | Edition 2024" src="https://img.shields.io/badge/rust-1.99%2B%20%7C%202024-f97316?style=flat-square" />
  <img alt="Unsafe Code: Forbidden" src="https://img.shields.io/badge/unsafe-forbidden-10b981?style=flat-square" />
</p>

</div>

```console
$ needreload scan --cert certs --kubeconfig k8s/prod.kubeconfig --keystore-pass demo-pass --wire 127.0.0.1:18445=certs/api-ingress.pem
needreload audit on 'debian' (109 ms) | procs=294 fds=3596 mounts=0 wire_probes=1 dedup_hits=1
summary: total=6 critical=1 high=2 medium=3 low=0 info=0
--------------------------------------------------------------------------------------------
[CRIT] NR004 | Wire/Disk TLS mismatch on 127.0.0.1:18445: serving 7595197ca3fc (serial 6b01b58204b527baa30b1565dc054142f17b61ea) != disk d698005f6027 (certs/api-ingress.pem)
       fix [RELOAD]: UNRELOADED ON WIRE! Daemon on 127.0.0.1:18445 serves old cert 7595197ca3fc while disk certs/api-ingress.pem holds d698005f6027.
[HIGH] NR015 | Disk certificate certs/auth-edge.pem is inside CRITICAL renewal window (remaining=172800s, life=42 permille)
       fix [RENEW CERT]: Renew certificate and reload consumers.
[HIGH] NR015 | Kubernetes cert k8s/prod.kubeconfig#cluster-admin:client-certificate-data is inside CRITICAL renewal window (remaining=432000s, life=50 permille)
       fix [RENEW CERT]: Rotate expiring kubeconfig/Webhook CA or Secret certificate and reload control plane consumers.
[MED ] NR015 | Disk certificate certs/payments-grpc.pem is inside SC-081v3 warning window (remaining=1382400s, life=160 permille)
       fix [RENEW CERT]: Renew certificate and reload consumers.
[MED ] NR015 | Keystore entry certs/kafka-broker.p12#pkcs12 is inside SC-081v3 warning window (remaining=1641600s, life=190 permille)
       fix [RENEW CERT]: Renew keystore certificate and perform rolling daemon restart.
[MED ] NR015 | Wire endpoint 127.0.0.1:18445 cert is inside SC-081v3 warning window (remaining=1209600s, life=155 permille)
       fix [RENEW CERT]: Renew certificate and reload live serving daemon.

$ needreload preflight certs/api-ingress.pem ingress-old.key
needreload audit on 'debian' (0 ms) | procs=0 fds=0 mounts=0 wire_probes=0 dedup_hits=0
summary: total=1 critical=1 high=0 medium=0 low=0 info=0
--------------------------------------------------------------------------------------------
[CRIT] NR005 | Private key ingress-old.key does NOT match public key of certs/api-ingress.pem - reload will abort TLS!
       fix [FIX PRE-RELOAD]: Do NOT reload! Complete certificate + key write atomically before signaling daemon.
```

<div align="center">
  <img src="docs/assets/demo-scan.png" alt="needreload scan and preflight real terminal capture" width="900" />
</div>

---

## Why `needrestart`, `lsof +L1`, and `ssl_exporter` miss this

Certbot, `cert-manager`, Vault Agent, and External Secrets Operator solve **writing new credentials to disk**. Incidents happen when the reload step fails or silently no-ops:

- **Kubernetes `subPath` & Docker single-file bind mounts (`NR003`):** `kubelet` rotates `..data` symlinks, but `subPath` bind mounts pin the original inode inside the container (`kubernetes#50345`, `moby#15793`). Sending `SIGHUP` accomplishes nothing; you have to recreate the pod.
- **Daemons that read and close FDs (`NR020`):** Binaries in Go, Caddy, Vault, Postgres, or Kafka often read TLS certs on startup and close the descriptor immediately. Nothing appears in `lsof +L1` or `/proc/<pid>/fd`, while the listening socket still serves the expired serial in RAM (`NR004`).
- **Load-balancer masking (`NR004`):** External TLS checks behind DNS round-robin or a load balancer stay intermittently green when one out of ten nodes holds an old cert in memory. `needreload` inspects locally on every node.
- **`systemd` `EnvironmentFile=` drift (`NR011`):** `systemctl daemon-reload` updates unit definitions on disk, never `/proc/<pid>/environ` of already-running services.
- **Split-rotation crashes (`NR005`):** Running `nginx -s reload` or `pg_reload_conf()` mid-write against a mismatched cert/key pair aborts or fails silently.
- **`SC-081v3` proportional expiry (`NR015`):** Fixed 30-day alerts stop making sense as public TLS lifetimes shrink (`200d -> 100d -> 47d`), while uncapped percentage rules page years early on Root CAs. `needreload` alerts *after* normal ACME `1/3`-lifetime renewal windows (`14d` / `20%` capped at `28d` warn; `7d` / `10%` capped at `14d` critical, ignoring self-signed Root CAs in chains), with configurable `--warn-days`, `--critical-days`, `--warn-pct`, and `--critical-pct` across `scan`, `verify-wire`, `preflight`, and `serve`.

---

## What it does NOT do (Limitations)

- **Privileges on Linux:** Reading `/proc/<pid>/fd`, `/proc/<pid>/environ`, and `mountinfo` of other UIDs requires `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` (or root). Unprivileged invocations still audit processes under the caller's UID, explicit `--cert` / `--kubeconfig` / `--wire` paths, and reachable TLS sockets. Run `needreload doctor` to check missing capabilities.
- **OS coverage:** Linux receives full `/proc`, `mountinfo`, `systemd`, and `cron` correlation. macOS (`lsof`) and Windows (`netstat`/`tasklist`) cover active listeners and open handles with narrower OS metadata scope.
- **Read-only auditor:** `needreload` prints diagnostics, SARIF, or OpenMetrics and exits (`0` clean, `2` findings, `1` CLI/I/O error). It never sends signals, patches YAML, or restarts daemons automatically.
- **Network-isolated hosts:** Local `NR015` expiry alerts still fire locally when thresholds cross, but if an isolated edge host cannot reach its ACME CA or telemetry backend due to an upstream outage, `needreload` cannot renew or deliver alerts across a dead link.

---

## Install

Single stripped static Linux `x86_64` musl binary (`~4.7 MB`, `~2.1 MiB` `.tar.gz`), native builds for Linux `arm64`, macOS, and Windows:

```bash
# Linux x86_64 (static musl, zero runtime deps)
curl -fsSLO https://github.com/kilnprojects/needreload/releases/latest/download/needreload-linux-amd64.tar.gz
curl -fsSLO https://github.com/kilnprojects/needreload/releases/latest/download/checksums.txt
sha256sum -c --ignore-missing checksums.txt
tar -xzf needreload-linux-amd64.tar.gz
sudo install -m 0755 needreload /usr/local/bin/needreload
```

Other archives on [**GitHub Releases**](https://github.com/kilnprojects/needreload/releases):
- Linux `arm64`: `needreload-linux-arm64.tar.gz`
- macOS Apple Silicon (`arm64`): `needreload-darwin-arm64.tar.gz`
- macOS Intel (`x86_64`): `needreload-darwin-amd64.tar.gz`
- Windows `x86_64`: `needreload-windows-amd64.zip`

```bash
# Cargo (Rust 1.99+)
cargo install --git https://github.com/kilnprojects/needreload --tag v0.1.0 --locked needreload-cli

# Multi-arch Distroless container (linux/amd64, linux/arm64)
docker run --rm --pid=host --net=host \
  --cap-drop=ALL --cap-add=DAC_READ_SEARCH --cap-add=SYS_PTRACE --cap-add=NET_RAW \
  -v /proc:/host/proc:ro -v /etc:/host/etc:ro \
  ghcr.io/kilnprojects/needreload:v0.1.0 scan --proc-root /host/proc --host-prefix /host

# Kubernetes DaemonSet + ServiceMonitor + PrometheusRule
helm install needreload deploy/helm/needreload --namespace monitoring --create-namespace
```

---

## Core Workflows

### 1. Host, Keystore, or Kubernetes Audit (`scan`)

```bash
needreload scan
needreload scan --format sarif > needreload.sarif
needreload scan \
  --cert /etc/kafka/server.p12 \
  --keystore-pass-file /run/secrets/p12-pass \
  --kubeconfig /etc/kubernetes/admin.conf
needreload scan --k8s-api --k8s-namespace prod --k8s-namespace ingress-nginx --format metrics
```

### 2. Multi-Protocol Wire Probe (`verify-wire`)

Supports HTTPS/`h2`, PostgreSQL `SSLRequest`, MySQL `CLIENT_SSL`, SMTP/IMAP/LDAP `STARTTLS`, Redis/Valkey, `etcd`, Kafka, MQTT, `AMQPS`, SNI/SAN hostname matching, mTLS client certs, `--timeout-ms` (`--wire-timeout-ms` alias, `5000 ms` default), configurable `--warn-days`/`--critical-days`/`--warn-pct`/`--critical-pct`, opt-in `--system-trust` (OS CA bundle verification), and opt-in HTTP CRL Distribution Point checks (`--check-cdp`). By design, `verify-wire` allows internal/self-signed PKIs by default unless `--cert` or `--system-trust` is passed:

```bash
needreload verify-wire api.internal:443 --check-cdp
needreload verify-wire example.com:443 --system-trust
needreload verify-wire 127.0.0.1:5432 --proto postgres --cert /etc/postgresql/17/main/server.crt
needreload verify-wire 127.0.0.1:8443 --sni api.internal \
  --client-cert /etc/ssl/client.crt --client-key /etc/ssl/client.key
```

### 3. Pre-`SIGHUP` Safety Gate (`preflight`)

Verifies SPKI cert/key matching, intermediate chain completeness, issuer signature, file mode `0600`, and encrypted-key reload traps before signaling Nginx, Envoy, HAProxy, or PostgreSQL:

```bash
needreload preflight /etc/ssl/fullchain.pem /etc/ssl/privkey.pem \
  --ca /etc/ssl/ca.crt --mode postgresql
needreload preflight /etc/haproxy/certs/site.pem --mode haproxy
```

### 4. Digest-Only Secret Revocation Gate (`revoke-check`)

Checks by `stdin` SHA-256 digest whether any live PID env/FD, `systemd` `EnvironmentFile=`, or dormant `cron`/`systemd.timer` job still holds an old credential before you revoke it. Plaintext inputs (when `--secret-stdin` is used) are wrapped in `zeroize::Zeroizing`, hashed via SHA-256 / HMAC-SHA256, compared in constant time via `subtle`, and never logged:

```bash
printf '%s' "$OLD_API_KEY_SHA256" | needreload revoke-check --digest-stdin
```

### 5. Prometheus Exporter & Capability Diagnostics (`serve` / `doctor`)

```bash
needreload serve --listen 127.0.0.1:9108 --interval-secs 30
needreload doctor
```

---

## Architecture

`needreload` separates pure `#![no_std]` domain policy from hardened OS/network adapters, `(dev, ino, mtime_ns, size)` deduplicated artifact parsers, and HTTP/SARIF exporters across a workspace enforcing `#![forbid(unsafe_code)]`:

<div align="center">
  <img src="docs/assets/architecture.png" alt="needreload Ports and Adapters architecture diagram" width="900" />
</div>

| Crate | Role | Key Implementation Details |
| :--- | :--- | :--- |
| [`crates/needreload-domain`](crates/needreload-domain) | `#![no_std]` rule model, `SC-081v3` `ExpiryPolicy`, `NR001..NR024` | `checked`/saturating integer policy evaluation, `Zeroizing` + `subtle` constant-time digest matchers |
| [`crates/needreload-linux`](crates/needreload-linux) | Linux `/proc`, `mountinfo`, `net/tcp{,6}`, `systemd`, `cron` + macOS/Windows adapters | `rustix` `O_NOFOLLOW` + bounded file read caps (anti-CVE-2024-48990), `#![forbid(unsafe_code)]` |
| [`crates/needreload-tls`](crates/needreload-tls) | X.509/DER/PEM/HAProxy/JKS/JCEKS/PKCS#12/`acme.json`/CRL/SSH/K8s parser & wire prober | `(dev, ino, mtime_ns, size)` inode dedup cache, pure-`rustls` + `tokio-rustls` |
| [`crates/needreload-app`](crates/needreload-app) | Bounded `JoinSet` audit engine, `--k8s-api` REST client, SARIF/OpenMetrics & HTTP daemon | Backpressure-bounded task fan-out, lock-free snapshot swap on `/metrics` |
| [`crates/needreload-cli`](crates/needreload-cli) | `clap` CLI binary with `MiMalloc` and locked buffered `BufWriter` outputs | Exit `0` clean, `2` findings, `1` runtime/usage error |

---

## Rules (`NR001..NR024`)

| Domain | Rule IDs | What They Catch |
| :--- | :--- | :--- |
| **Kernel Process & Mount Drift** | `NR001`, `NR002`, `NR003`, `NR009`, `NR010`, `NR020`, `NR022` | Unlinked `(deleted)` FDs, stale symlink targets, K8s `subPath` bind-mount freeze, `RLIMIT_NOFILE` exhaustion, draining workers, read-and-close daemons (`Go`/`Vault`/`Postgres`/`Caddy`), orphaned `SO_REUSEPORT` masters |
| **Wire & Pre-Reload TLS Safety** | `NR004`, `NR005`, `NR006`, `NR007`, `NR008`, `NR012`, `NR016`, `NR017` | Disk != wire mismatch (incl. Multi-SNI, `acme.json`, keystores), SPKI/CA split-rotation crash, encrypted-key `pg_reload_conf()` traps, missing intermediate CAs, unsafe key modes (`0644`), stale TCP pools, expired OCSP staples, stale `STEK` `ticket.key` |
| **PKI Lifecycle, CRL, SSH & Trust** | `NR015`, `NR018`, `NR019`, `NR021` | `SC-081v3` leaf & intermediate CA expiry (`2..=16` chain depth), expired `.crl` & live `--check-cdp` revocations, OpenSSH `*-cert.pub` expiry, OS CA truststore / env var desync |
| **Secrets, Cron & Kubernetes** | `NR011`, `NR013`, `NR014`, `NR023`, `NR024` | `systemd` `EnvironmentFile=` drift, dormant cron consumers, active references blocking key revocation, `<5m` projected `ServiceAccount` JWT expiry, expiring/corrupted kubeconfigs & Webhook `caBundle`s |

<details>
<summary><strong>Expand full table for all 24 rules (NR001..NR024)</strong></summary>

| Rule | Class | What `needreload` Catches | Action |
| :--- | :--- | :--- | :--- |
| **NR001** | Unlinked `(deleted)` FDs / `mmap` | Process holds deleted `.pem`, `.crt`, `.key`, `.jks`, `.p12`, `.env`, `acme.json` in RAM | Reload daemon / restart container |
| **NR002** | Stale Inode Swap | Rotated symlink (`archive/2.pem`) while process holds `archive/1.pem` | Reload daemon (`SIGHUP`) |
| **NR003** | Bind-Mount / K8s `subPath` Freeze | Docker single-file bind mount or K8s `..timestamp` `subPath` pinned on old host inode | **Restart/Recreate container** |
| **NR004** | Wire-vs-Disk TLS Mismatch | Socket (`HTTPS`, `h2`, `PostgreSQL`, `MySQL`, `Redis`, `STARTTLS`, `etcd`, `Kafka`, `MQTT`, `AMQPS`) serves old serial != disk | Reload daemon / drain HTTP/2 |
| **NR005** | Split-Rotation Key Mismatch | SPKI or CA signature mismatch (`cert` vs `key`), combined HAProxy `.pem` mismatch, missing `acme.json` key, or write skew | **Block reload** until pair matches |
| **NR006** | Encrypted Key Trap | Passphrase-encrypted key breaks unattended daemon or PostgreSQL reloads | Configure passphrase helper or unencrypted `0600` key |
| **NR007** | Incomplete Chain | Leaf cert served without intermediate CA chain | Append intermediate CA bundle |
| **NR008** | Key Permissions / UID | Private key or keystore `mode & 0o077 != 0` or `EACCES` for worker UID | `chmod 0600` / `chown` |
| **NR009** | `RLIMIT_NOFILE` Exhaustion | Open FDs `>= 85%` soft limit | Raise `LimitNOFILE` |
| **NR010** | Split-Brain Draining Workers | Older worker generations holding stale credentials alongside newer master | Drain or restart workers |
| **NR011** | `systemd` `EnvironmentFile` Drift | `/proc/<pid>/environ` diverged from `EnvironmentFile=` on disk | **`systemctl restart <unit>`** |
| **NR012** | Connection Pool Staleness | Long-lived established sockets opened before latest disk cert/secret mutation | Evict / recycle pools |
| **NR013** | Dormant Scheduled Jobs | Monthly/weekly `cron` or `systemd.timer` scripts referencing rotated certs/secrets | Update dormant job targets |
| **NR014** | Safe-to-Revoke Gate | Live PID env, open FD, env file, or dormant cron holds target SHA-256 digest | **Exit `2` — BLOCK REVOKE** |
| **NR015** | SC-081v3 Leaf & Intermediate Lifecycle | Expired, not-yet-valid, or inside configurable fixed/bounded-permille budget (default `14d`/`20%<=28d` warn, `7d`/`10%<=14d` crit; roots skipped in chains) | Renew leaf or intermediate CA |
| **NR016** | Stale OCSP Stapling | Live socket staples an expired, soon-expiring, revoked, or >7d stale OCSP response | Refresh OCSP staple cache / reload |
| **NR017** | Session Ticket Key (`STEK`) Drift | Over-permissive (`0644`), invalid RFC 5077 size, or stale unrotated session ticket key | Restrict `0600` & rotate `ticket.key` |
| **NR018** | Expired / Revoked CRL & CDP | Expired/soon-expiring on-disk `.crl` or revoked live HTTP CDP (`verify-wire --check-cdp`) | Refresh CRL / replace revoked cert |
| **NR019** | OpenSSH Host/CA Cert Expiry | Expired or expiring `*-cert.pub` host/user certificates (`Vault SSH`, `step-ca`, Teleport) | Re-sign cert & `systemctl reload sshd` |
| **NR020** | Read-and-Close Post-Boot Drift | Daemon (`Go`, `Caddy`, `Vault`, `sshd`, `Postgres`, `Kafka`, `Traefik`) closed FD on startup before disk rotation | Reload or restart stale daemon |
| **NR021** | Truststore Anchor Desync | Uncompiled system CA anchors newer than bundle, or post-boot drift in `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE` / Java `trustStore` | Run `update-ca-certificates` / restart process |
| **NR022** | Orphaned Socket / `SO_REUSEPORT` Conflict | Disjoint listener masters hold distinct socket inodes on exact same `ip:port` | Terminate orphaned listener PID |
| **NR023** | Projected Token / JWT Lease Expiry | Expired or `< 5m`-to-expiry Kubernetes projected `ServiceAccount` token or `.jwt` file | Refresh projection & restart process |
| **NR024** | Kubeconfig / K8s YAML Cert Drift | Corrupted, unreadable, or expiring `certificate-authority-data`, `client-certificate-data`, `caBundle`, or Secret `tls.crt` | Rotate kubeconfig / Webhook / Secret |

</details>

---

## Kubernetes, Prometheus & Grafana

Deployment manifests live in [`deploy/`](deploy/):
- **Helm Chart:** [`deploy/helm/needreload/`](deploy/helm/needreload/) (DaemonSet + `ServiceMonitor` + `PrometheusRule` + opt-in read-only RBAC for `k8sApi.enabled=true`).
- **Grafana Dashboard:** [`deploy/grafana/needreload-dashboard.json`](deploy/grafana/needreload-dashboard.json) (captured live from `needreload serve` -> Prometheus -> Grafana).
- **Systemd Unit:** [`deploy/systemd/needreload.service`](deploy/systemd/needreload.service) (`ProtectSystem=strict`, `MemoryMax=64M`, `CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_RAW`).

<div align="center">
  <img src="docs/assets/grafana-dashboard.png" alt="needreload Grafana dashboard showing live Prometheus metrics across certificates, NR001..NR024 rules, and collector efficiency" width="920" />
</div>

---

## Benchmarks & Verification

Measured on Linux `x86_64` (`AMD Ryzen 5 7520U`, 8 threads) with the stripped local release binary (`target/release/needreload`, `~4.6 MB`; the static `musl` CI release binary is `~4.7 MB`):

- **Live Linux host audit** (`hyperfine --warmup 2 --runs 5 './target/release/needreload scan --format json >/dev/null || true'`): **`108.1 ms ± 5.9 ms`** (`13.6 ms` user CPU, `96.4 ms` system CPU).
- **Stress & daemon concurrency test** (downloaded `v0.1.0` `linux-amd64` binary):
  - `554` hostile TLS artifacts (`400` PEMs, `100` corrupt PEMs, `50` random `.p12`, `0 B` empty file, `25 MB` blob, symlink loops): completed in **`117 ms`** wall time (`111 ms` engine duration), zero panics, zero OOM, zero symlink hang.
  - `needreload serve` under **`500` concurrent HTTP requests** across 24 worker threads (`/metrics`, `/v1/report`, `/healthz`) during background rescans: **`100%` HTTP 200**, **`25,696 KB`** (~`25.1 MB`) RSS.
- **Criterion hot-path microbenchmarks** (`cargo bench -p needreload-bench`):

| Benchmark | Median Time | What It Measures |
| :--- | :--- | :--- |
| `domain_sc081v3_expiry_evaluate` | **`4.51 ns`** | `SC-081v3` `ExpiryPolicy::evaluate` (`u128` permille math) |
| `domain_digest_parse_hex` | **`39.69 ns`** | 64-char SHA-256 hex digest parser |
| `tls_parse_invalid_cert_fast_reject` | **`49.97 ns`** | Fast rejection of non-PEM/corrupt input |
| `linux_parse_250_proc_maps` | **`38.45 µs`** | Scanning 250 `/proc/<pid>/maps` entries |
| `linux_parse_500_net_tcp` | **`62.75 µs`** | Decoding 500 `/proc/net/tcp` sockets |
| `linux_parse_250_mountinfo` | **`72.47 µs`** | Parsing 250 `/proc/<pid>/mountinfo` bind-mount lines |
| `domain_secret_ct_line_match` | **`5.20 µs`** | Constant-time sliding-window digest/secret line match |

### CI vs. Local Formal Verification

- **Runs in CI on every push** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)): `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets --all-features` (`CARGO_BUILD_WARNINGS=deny`), strict `RUSTDOCFLAGS="-D warnings" cargo doc`, `cargo-deny` license/advisory audit, `cargo test --locked --workspace --all-features` (`88` workspace tests via `nextest` locally as well), and `cargo +nightly miri test --locked -p needreload-domain` (`8/8` Miri tests).
- **Verified locally ahead of releases** (not executed on GitHub-hosted CI runners):
  - **Verus deductive proofs** (`verus verus/state_proofs.rs`): `6 verified, 0 errors` proving `permille <= 1000`, severity monotonicity, and socket lineage symmetry.
  - **Kani bounded model checking** (`cargo kani -p needreload-domain`): `4/4` library harnesses verified (`policy`, `metric`, `secret`), 0 failures.
  - **DHAT heap budget** (`cargo test --locked -p needreload-dhat --test heap_budget`): asserts `0` domain policy heap allocations in hot correlation loops.

---

## Security & License

- **Vulnerability reporting:** [`SECURITY.md`](SECURITY.md) — email `kilnprojects@proton.me` rather than opening public issues for credential or security bugs.
- **License:** **Apache License 2.0** ([`LICENSE`](LICENSE)).
