# needreload

**The missing `needrestart` for TLS certificates, API keys, bind mounts, `systemd` env files, and live sockets.**

Written in memory-safe Rust (`#![forbid(unsafe_code)]`, Rust Edition `2024`) by **KilnProjects** (`kilnprojects/needreload`).

## Why `needreload` Exists

Tools like `certbot`, `cert-manager`, HashiCorp Vault Agent, and External Secrets Operator update certificates and secrets **on disk** — while live processes silently keep old credentials pinned in memory, unlinked inodes, immutable `/proc/<pid>/environ`, frozen Kubernetes `subPath` bind mounts, or long-lived HTTP/2 / gRPC / DB connection pools.

With CA/Browser Forum **SC-081v3** cutting max TLS certificate lifetimes (`398d -> 200d -> 100d -> 47d`), disk-only exporters turn green while production drops dead weeks later.

### 24 Production Failure Traps Eliminated (`NR001..NR024`)

| Rule | Class | What `needreload` Catches | Exact Remediation |
| :--- | :--- | :--- | :--- |
| **NR001** | Unlinked `(deleted)` FDs / `mmap` | Process holds deleted `.pem`, `.crt`, `.key`, `.jks`, `.p12`, `.env`, `acme.json` in RAM | Reload daemon / restart container |
| **NR002** | Stale Inode Swap | Certbot/Kubelet rotated symlink (`archive/2.pem`) while process holds `archive/1.pem` | Reload daemon (`SIGHUP`) |
| **NR003** | Bind-Mount / K8s `subPath` Freeze | Docker single-file bind mount or K8s `..timestamp` `subPath` pinned on stale host inode (`moby#15793`, `kubernetes#50345`) | **Restart/Recreate container** (`SIGHUP` cannot fix!) |
| **NR004** | Wire-vs-Disk TLS Mismatch | Socket (`HTTPS`, `gRPC/h2`, `PostgreSQL`, `MySQL`, `Redis`, `SMTP/IMAP/LDAP STARTTLS`, `etcd`, `Kafka`, `MQTT`, `AMQPS`) serves old serial != disk (incl. multi-SNI vhost expansion, `acme.json`, and `JKS`/`PKCS#12` SAN correlation!) | Reload daemon / drain HTTP/2 |
| **NR005** | Split-Rotation Key Mismatch | Cryptographic SPKI or CA signature mismatch (`cert` vs `key`), combined HAProxy `.pem` cert/key mismatch, missing `acme.json` key, or partial write mtime skew | **Block reload** until atomic pair fixed |
| **NR006** | Encrypted Key Trap | Passphrase key (standalone `.key` or embedded in combined `.pem`) breaks silent PostgreSQL `pg_reload_conf()` / daemon reload | Configure passphrase helper or `0600` key |
| **NR007** | Incomplete Chain | Leaf cert (on disk, wire, `JKS`/`PKCS#12`, or `acme.json`) served without intermediate CA (`redis#7303`, HAProxy) | Append intermediate CA chain |
| **NR008** | Key Permissions / UID | Private key, key-bearing combined `.pem`, `acme.json`, or `JKS`/`PKCS#12` `mode & 0o077 != 0` or unreadable by worker UID (`EACCES`) | `chmod 0600` / `chown` |
| **NR009** | `RLIMIT_NOFILE` Exhaustion | Open FDs `>= 85%` soft limit (`nginx -s reload` silent fail risk) | Raise `LimitNOFILE` |
| **NR010** | Split-Brain Draining Workers | Older Nginx/worker generations still serving old certs while master reloaded | Drain or restart |
| **NR011** | `systemd` `EnvironmentFile` Drift | `/proc/<pid>/environ` diverged from `EnvironmentFile=` (`daemon-reload` NEVER updates env!) | **`systemctl restart <unit>`** |
| **NR012** | Connection Pool Staleness | Active established TCP sockets pre-date secret/cert file mutation | Evict/recreate pools |
| **NR013** | Dormant Scheduled Jobs | Monthly/weekly `cron` or `systemd.timer` scripts referencing rotated secrets/certs | Rotate dormant targets |
| **NR014** | Safe-to-Revoke Gate | Live PID env, open FD, env file, or dormant cron still uses compromised SHA-256 secret digest | **Exit code `2` — BLOCK REVOKE** |
| **NR015** | SC-081v3 Leaf & Intermediate Lifecycle | Expired, not-yet-valid, or past remaining days/lifetime budget across **leaf and intermediate CAs** (`2..=16` chain certs on disk, wire, `JKS`/`PKCS#12`, `acme.json`) | Renew leaf or intermediate CA bundle |
| **NR016** | Stale OCSP Stapling | Live TLS socket staples an expired, soon-expiring, revoked, or >7d stale OCSP response | Refresh OCSP cache / reload TLS daemon |
| **NR017** | Session Ticket Key (`STEK`) Drift | Over-permissive (`0644`), malformed RFC 5077 size, or stale unrotated session ticket key | Restrict `0600` & rotate `ticket.key` |
| **NR018** | Expired / Revoked CRL & CDP | Expired/soon-expiring on-disk `.crl` OR revoked/stale live HTTP CRL Distribution Point (`verify-wire --check-cdp`) | Refresh CRL / replace revoked cert & reload |
| **NR019** | OpenSSH Host/CA Cert Expiry | Expired or expiring `*-cert.pub` host/user certificates (`Vault SSH`, `step-ca`, Teleport) | Re-sign cert & `systemctl reload sshd` |
| **NR020** | Read-and-Close Post-Boot Drift | Daemon (`Go`, `Caddy`, `Vault`, `sshd`, `Postgres`, `Kafka`, `Traefik`) closed cert/keystore/`acme.json`/CRL FD at boot before file mutated on disk | Reload or restart stale daemon |
| **NR021** | Truststore Anchor Desync | Uncompiled `/usr/local/share/ca-certificates/*.crt` or `/etc/pki/ca-trust/source/anchors/*` newer than system bundle, OR post-boot drift in `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE` / `-Djavax.net.ssl.trustStore=` | Run `update-ca-certificates` / restart process |
| **NR022** | Orphaned Socket / `SO_REUSEPORT` Conflict | Disjoint listener masters hold distinct socket inodes on the exact same `ip:port` (`systemd` FD sharing and worker siblings automatically excluded) | Terminate orphaned listener PID |
| **NR023** | Projected Token / JWT Lease Expiry | Expired or `< 5m`-to-expiry Kubernetes projected `ServiceAccount` token or mounted `.jwt` file | Refresh token projection & restart process |
| **NR024** | Kubeconfig / K8s YAML Cert Drift | Corrupted/unreadable/expiring `certificate-authority-data`, `client-certificate-data`, `caBundle`, or Secret `tls.crt` across kubeconfigs & Webhook YAMLs | Repair or rotate kubeconfig / Secret CA bundle |

## Supported Formats & Coverage

- **Certificates & Bundles**: PEM, DER, HAProxy/Stunnel combined `CERTIFICATE + PRIVATE KEY` `.pem`, full chains (`leaf` + `earliest_intermediate` across `2..=16` certs), OCSP stapling, `.crl` (disk & live HTTP `--check-cdp`), TLS `ticket.key`, OpenSSH `*-cert.pub`.
- **Keystores, ACME & Kubernetes Artifacts**: Java `JKS` (`0xFEEDFEED`) / `JCEKS` (`0xCECECECE`), RFC 7292 `PKCS#12` (`.p12`/`.pfx` plaintext + PBES2/PBES1 with `--keystore-pass` / `--keystore-pass-file`), Traefik `acme.json`, `kubeconfig` (`/etc/kubernetes/*.conf`, `~/.kube/config`, `$KUBECONFIG`, `--kubeconfig`), Kubernetes `Secret`/`Webhook` `caBundle` YAML manifests, AND live Kubernetes REST API cluster auditing (`--k8s-api`, `--k8s-kubeconfig`, `--k8s-namespace` over pure-`rustls` HTTPS auditing paginated `Secrets` + `tls.key` SPKI matching + embedded `.p12`/`.jks` keystores, `ConfigMaps` + CRLs, `Mutating`/`ValidatingWebhookConfiguration`, `APIService`, and `CRD` `caBundle`s).
- **Multi-OS Portability**: Linux (`/proc`, `mountinfo`, `net/tcp{,6}`, `systemd`, `cron`), macOS (`/usr/sbin/lsof` open credential/FD + listening socket discovery), and Windows (`netstat`/`tasklist` listener discovery + disk/keystore/K8s API audits) — all strictly `#![forbid(unsafe_code)]`.
- **Wire Protocols & mTLS**: `HTTPS`/`gRPC (h2)`, PostgreSQL `SSLRequest`, MySQL `CLIENT_SSL`, SMTP/IMAP/LDAP `STARTTLS`, Redis/Valkey, `etcd`, Kafka, MQTT, AMQPS, direct `HOST:PORT` DNS resolution + multi-SNI virtual-host expansion (`--max-sni-probes`), and mutual TLS probes (`--client-cert` + `--client-key`).
- **Prometheus / Grafana / SARIF Observability**: Per-certificate (`needreload_cert_not_after_timestamp_seconds`, `needreload_cert_expires_in_seconds`, `needreload_cert_expired`) and per-CRL (`needreload_crl_next_update_timestamp_seconds`, `needreload_crl_stale`) gauges alongside drift rules, SARIF v2.1.0, and turnkey `deploy/` Helm chart (with opt-in read-only RBAC via `k8sApi.enabled=true`), Grafana dashboard, `PrometheusRule`, `Containerfile`, and `systemd` unit.

## Quickstart

```bash
# Full node/container audit (human table, JSON, SARIF, or Prometheus OpenMetrics)
needreload scan
needreload scan --format sarif > needreload.sarif
needreload scan --keystore-pass-file /run/secrets/p12-pass --cert /etc/kafka/server.p12 --kubeconfig /etc/kubernetes/admin.conf

# Live Kubernetes cluster audit (In-Cluster ServiceAccount or --k8s-kubeconfig)
needreload scan --k8s-api --k8s-kubeconfig ~/.kube/config
needreload scan --k8s-api --k8s-namespace prod --k8s-namespace ingress-nginx --format openmetrics

# Compare live TLS/PostgreSQL/Redis/SMTP/mTLS endpoint (DNS or IP) + opt-in HTTP CRL CDP check
needreload verify-wire api.internal:443 --check-cdp
needreload verify-wire 127.0.0.1:5432 --proto postgres --cert /etc/postgresql/17/main/server.crt
needreload verify-wire 127.0.0.1:8443 --sni api.internal --client-cert /etc/ssl/client.crt --client-key /etc/ssl/client.key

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
- `crates/needreload-linux` — Zero-`unsafe` hardened Linux `/proc`, `mountinfo`, `net/tcp{,6}`, `systemd`, and `cron` parsers (`rustix` `O_NOFOLLOW` anti-CVE-2024-48990) plus native macOS (`lsof`) and Windows (`netstat`/`tasklist`) runtime adapters.
- `crates/needreload-tls` — `(dev, ino, mtime_ns, size)` cached PEM/DER/SPKI inspector + async multi-protocol wire prober.
- `crates/needreload-app` — Bounded concurrent `JoinSet` engine, SARIF/OpenMetrics exporters, HTTP daemon.
- `crates/needreload-cli` — `clap` CLI binary backed by `MiMalloc` and locked buffered I/O.
