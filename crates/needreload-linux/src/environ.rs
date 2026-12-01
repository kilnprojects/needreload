//! Blinded `/proc/<pid>/environ` and `systemd` `EnvironmentFile=` parser.
//!
//! Computes SHA-256 digests per `KEY` directly inside `Zeroizing` memory and drops the raw
//! environment buffer immediately so NO plaintext secrets ever enter logs, metrics, or reports.

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use memchr::{memchr, memmem};
use needreload_domain::{SecretNeedle, VerifiedDigest, sha256_bytes};
use zeroize::Zeroizing;

use crate::os_runtime::extract_file_meta;

/// Hard read cap (256 KiB) per process `environ` or `.env` file.
const MAX_ENV_BYTES: usize = 256 * 1024;
const MAX_UNIT_BYTES: usize = 64 * 1024;

/// Map from environment variable `KEY` -> `[u8; 32]` SHA-256 digest of `VALUE`.
pub type EnvDigestMap = BTreeMap<String, [u8; 32]>;

/// Parsed `systemd` service unit metadata listing its `EnvironmentFile=` references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitEnvSpec {
    /// Unit file name (e.g. `billing-api.service`).
    pub unit_name: String,
    /// Full paths referenced via `EnvironmentFile=` (optional leading `-` stripped).
    pub env_files: Vec<PathBuf>,
}

/// Combined result from a single bounded read of `/proc/<pid>/environ`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcEnvironSummary {
    /// SHA-256 digests keyed by `KEY`.
    pub digests: EnvDigestMap,
    /// Non-secret CA truststore paths extracted from `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
    /// `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, and `PIP_CERT`.
    pub truststore_paths: Vec<PathBuf>,
}

/// Reads `/proc/<pid>/environ` once cleanly and returns both secret digests and public truststore
/// file overrides without retaining any plaintext secrets.
#[must_use]
pub fn read_proc_environ_summary(pid: u32, proc_base: &Path) -> Option<ProcEnvironSummary> {
    let env_path = proc_base.join(pid.to_string()).join("environ");
    let raw = read_proc_bounded(&env_path, MAX_ENV_BYTES)?;
    Some(parse_nul_delimited_env_summary(&raw))
}

/// Reads `/proc/<pid>/environ` cleanly and hashes every `KEY=VALUE` entry into `EnvDigestMap`
/// without retaining any plaintext value after function return.
#[must_use]
pub fn read_proc_environ_digests(pid: u32, proc_base: &Path) -> Option<EnvDigestMap> {
    read_proc_environ_summary(pid, proc_base).map(|summary| summary.digests)
}

/// Reads an `EnvironmentFile=` path cleanly with `O_NOFOLLOW` and returns per-key SHA-256 hashes.
#[must_use]
pub fn hash_env_file_bounded(path: &Path) -> Option<EnvDigestMap> {
    let raw = crate::read_bounded_nofollow(path, MAX_ENV_BYTES).ok()?;
    Some(parse_dotenv_digests(&raw))
}

/// Result of comparing one `EnvironmentFile=` on disk against a live process `environ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftedEnvFile {
    /// Path of the drifted environment file on disk.
    pub env_file: String,
    /// Keys whose SHA-256 digests diverged or are absent in live process memory.
    pub drifted_keys: Vec<String>,
}

struct KeyValueSlice<'a> {
    key: &'a [u8],
    val: &'a [u8],
}

/// Compares live process `/proc/<pid>/environ` digests against unit `EnvironmentFile=` bindings.
///
/// Returns ONLY variable key names that changed or were newly added on disk (`systemctl
/// daemon-reload` / `SIGHUP` cannot update live environment variables).
#[must_use]
pub fn compare_process_env_against_files(
    live_env: &EnvDigestMap,
    unit_spec: &SystemdUnitEnvSpec,
) -> Vec<DriftedEnvFile> {
    let mut drifted = Vec::new();
    for env_path in &unit_spec.env_files {
        let Some(disk_env) = hash_env_file_bounded(env_path) else {
            continue;
        };
        let mut keys = Vec::new();
        for (key, disk_hash) in &disk_env {
            match live_env.get(key) {
                Some(live_hash) if live_hash == disk_hash => {},
                Some(_) | None => keys.push(key.clone()),
            }
        }
        if !keys.is_empty() {
            drifted.push(DriftedEnvFile {
                env_file: env_path.display().to_string(),
                drifted_keys: keys,
            });
        }
    }
    drifted
}

/// Searches a process's `/proc/<pid>/environ` (when readable) for a blinded secret needle without
/// ever allocating plaintext logs, returning matching variable names (`KEY`).
#[must_use]
pub fn scan_proc_environ_for_secret(
    pid: u32,
    proc_base: &Path,
    needle: &SecretNeedle<VerifiedDigest>,
) -> Vec<String> {
    let env_path = proc_base.join(pid.to_string()).join("environ");
    let Some(raw) = read_proc_bounded(&env_path, MAX_ENV_BYTES) else {
        return Vec::new();
    };
    find_matching_keys_in_nul(&raw, needle)
}

/// Searches a `systemd` `EnvironmentFile=` cleanly with `O_NOFOLLOW` for a blinded secret needle,
/// returning matching variable names (`KEY`).
#[must_use]
pub fn scan_unit_for_secret(env_file: &Path, needle: &SecretNeedle<VerifiedDigest>) -> Vec<String> {
    let Ok(raw) = crate::read_bounded_nofollow(env_file, MAX_ENV_BYTES) else {
        return Vec::new();
    };
    find_matching_keys_in_dotenv(&raw, needle)
}

/// Scans standard `systemd` directories (or caller-supplied roots) for `.service` files that
/// define `EnvironmentFile=`, plus `.service.d/*.conf` drop-ins.
#[must_use]
pub fn scan_systemd_unit_specs(unit_dirs: &[&Path]) -> Vec<SystemdUnitEnvSpec> {
    scan_systemd_unit_specs_matching::<std::collections::hash_map::RandomState>(unit_dirs, None)
}

/// Scans `unit_dirs` for only the unit names listed in `target_units`.
///
/// Includes `.service.d/*.conf` drop-ins and instantiated `foo@.service` templates while
/// skipping unused host units to minimize syscall and CPU overhead.
#[must_use]
pub fn scan_systemd_unit_specs_for<S: core::hash::BuildHasher>(
    unit_dirs: &[&Path],
    target_units: &HashSet<String, S>,
) -> Vec<SystemdUnitEnvSpec> {
    if target_units.is_empty() {
        return Vec::new();
    }
    scan_systemd_unit_specs_matching(unit_dirs, Some(target_units))
}

#[inline]
fn matching_target_units<'a, S: core::hash::BuildHasher>(
    unit_name: &'a str,
    filter: Option<&'a HashSet<String, S>>,
) -> Vec<&'a str> {
    let Some(targets) = filter else {
        return vec![unit_name];
    };
    let mut matched = Vec::new();
    if targets.contains(unit_name) {
        matched.push(unit_name);
    }
    if let Some(prefix_at) = unit_name.strip_suffix(".service")
        && prefix_at.ends_with('@')
    {
        for target in targets {
            if target != unit_name && target.starts_with(prefix_at) && target.ends_with(".service")
            {
                matched.push(target.as_str());
            }
        }
    }
    matched
}

fn scan_systemd_unit_specs_matching<S: core::hash::BuildHasher>(
    unit_dirs: &[&Path],
    filter: Option<&HashSet<String, S>>,
) -> Vec<SystemdUnitEnvSpec> {
    let mut by_unit: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();

    for dir in unit_dirs {
        let Ok(dir_meta) = fs::metadata(dir) else {
            continue;
        };
        let df = extract_file_meta(&dir_meta);
        if !seen_dirs.insert((df.dev, df.ino)) {
            continue;
        }
        scan_single_unit_dir(dir, filter, &mut seen_files, &mut by_unit);
    }

    by_unit
        .into_iter()
        .filter(|(_, files)| !files.is_empty())
        .map(|(unit_name, env_files)| SystemdUnitEnvSpec {
            unit_name,
            env_files,
        })
        .collect()
}

fn scan_single_unit_dir<S: core::hash::BuildHasher>(
    dir: &Path,
    filter: Option<&HashSet<String, S>>,
    seen_files: &mut HashSet<(u64, u64)>,
    by_unit: &mut BTreeMap<String, Vec<PathBuf>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(unit_name) = name.strip_suffix(".d") {
            if unit_name.ends_with(".service") {
                let targets = matching_target_units(unit_name, filter);
                if !targets.is_empty() && path.is_dir() {
                    collect_dropin_env_files(&path, &targets, seen_files, by_unit);
                }
            }
        } else if name.ends_with(".service") {
            let targets = matching_target_units(name, filter);
            if !targets.is_empty() {
                collect_env_files_if_unseen(&path, &targets, seen_files, by_unit);
            }
        }
    }
}

fn collect_dropin_env_files(
    dropin_dir: &Path,
    unit_names: &[&str],
    seen_files: &mut HashSet<(u64, u64)>,
    by_unit: &mut BTreeMap<String, Vec<PathBuf>>,
) {
    let Ok(confs) = fs::read_dir(dropin_dir) else {
        return;
    };
    for entry in confs.flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|ext| ext == "conf") {
            collect_env_files_if_unseen(&p, unit_names, seen_files, by_unit);
        }
    }
}

fn collect_env_files_if_unseen(
    path: &Path,
    unit_names: &[&str],
    seen_files: &mut HashSet<(u64, u64)>,
    by_unit: &mut BTreeMap<String, Vec<PathBuf>>,
) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let mf = extract_file_meta(&meta);
    if !meta.is_file() || !seen_files.insert((mf.dev, mf.ino)) {
        return;
    }
    collect_env_files_from_unit(path, unit_names, by_unit);
}

fn collect_env_files_from_unit(
    path: &Path,
    unit_names: &[&str],
    by_unit: &mut BTreeMap<String, Vec<PathBuf>>,
) {
    static ENV_FILE_FINDER: OnceLock<memmem::Finder<'static>> = OnceLock::new();
    let finder = ENV_FILE_FINDER.get_or_init(|| memmem::Finder::new(b"EnvironmentFile"));

    let Ok(bytes) = crate::read_bounded_following(path, MAX_UNIT_BYTES) else {
        return;
    };
    if finder.find(&bytes).is_none() {
        return;
    }
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return;
    };
    let discovered = parse_environment_file_paths(text);
    if discovered.is_empty() {
        return;
    }
    for &unit_name in unit_names {
        let target = by_unit.entry(String::from(unit_name)).or_default();
        for pb in &discovered {
            if !target.contains(pb) {
                target.push(pb.clone());
            }
        }
    }
}

fn parse_environment_file_paths(text: &str) -> Vec<PathBuf> {
    let mut discovered = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((lhs, rest)) = trimmed.split_once('=') else {
            continue;
        };
        if lhs.trim() == "EnvironmentFile" {
            let clean = rest.trim().trim_start_matches('-').trim_matches('"');
            if !clean.is_empty() {
                let pb = PathBuf::from(clean);
                if !discovered.contains(&pb) {
                    discovered.push(pb);
                }
            }
        }
    }
    discovered
}

fn parse_nul_delimited_env_summary(raw: &[u8]) -> ProcEnvironSummary {
    const TRUSTSTORE_ENV_KEYS: &[&[u8]] = &[
        b"SSL_CERT_FILE",
        b"SSL_CERT_DIR",
        b"NODE_EXTRA_CA_CERTS",
        b"REQUESTS_CA_BUNDLE",
        b"CURL_CA_BUNDLE",
        b"CARGO_HTTP_CAINFO",
        b"PIP_CERT",
    ];
    let mut summary = ProcEnvironSummary::default();
    for item in raw.split(|&b| b == 0) {
        if item.is_empty() {
            continue;
        }
        if let Some(kv) = split_eq_kv(item)
            && let Ok(key_str) = core::str::from_utf8(kv.key)
        {
            summary
                .digests
                .insert(String::from(key_str), sha256_bytes(kv.val));
            if TRUSTSTORE_ENV_KEYS.contains(&kv.key)
                && let Ok(val_str) = core::str::from_utf8(kv.val)
            {
                let trimmed = val_str.trim();
                if trimmed.starts_with('/') {
                    let pb = PathBuf::from(trimmed);
                    if !summary.truststore_paths.contains(&pb) {
                        summary.truststore_paths.push(pb);
                    }
                }
            }
        }
    }
    summary
}

fn parse_dotenv_digests(raw: &[u8]) -> EnvDigestMap {
    let mut map = EnvDigestMap::new();
    let mut start = 0_usize;

    while let Some(rel_nl) = memchr(b'\n', raw.get(start..).unwrap_or(&[])) {
        let end = start.saturating_add(rel_nl);
        if let Some(line) = raw.get(start..end) {
            insert_dotenv_line(line, &mut map);
        }
        start = end.saturating_add(1);
    }
    if let Some(tail) = raw.get(start..)
        && !tail.is_empty()
    {
        insert_dotenv_line(tail, &mut map);
    }
    map
}

fn insert_dotenv_line(line: &[u8], map: &mut EnvDigestMap) {
    let trimmed = trim_ascii_whitespace(line);
    if trimmed.is_empty() || trimmed.first() == Some(&b'#') {
        return;
    }
    let clean = trimmed.strip_prefix(b"export ").unwrap_or(trimmed);
    if let Some(kv) = split_eq_kv(clean)
        && let Ok(k_str) = core::str::from_utf8(trim_ascii_whitespace(kv.key))
    {
        let val = strip_matching_quotes(trim_ascii_whitespace(kv.val));
        map.insert(String::from(k_str), sha256_bytes(val));
    }
}

fn find_matching_keys_in_nul(raw: &[u8], needle: &SecretNeedle<VerifiedDigest>) -> Vec<String> {
    let mut matched = Vec::new();
    for item in raw.split(|&b| b == 0) {
        if item.is_empty() {
            continue;
        }
        if let Some(kv) = split_eq_kv(item)
            && needle.matches_blob_or_line(kv.val)
            && let Ok(k_str) = core::str::from_utf8(kv.key)
        {
            matched.push(String::from(k_str));
        }
    }
    matched
}

fn find_matching_keys_in_dotenv(raw: &[u8], needle: &SecretNeedle<VerifiedDigest>) -> Vec<String> {
    let mut matched = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_whitespace(line);
        if trimmed.is_empty() || trimmed.first() == Some(&b'#') {
            continue;
        }
        let clean = trimmed.strip_prefix(b"export ").unwrap_or(trimmed);
        if let Some(kv) = split_eq_kv(clean) {
            let val = strip_matching_quotes(trim_ascii_whitespace(kv.val));
            if needle.matches_blob_or_line(val)
                && let Ok(k_str) = core::str::from_utf8(trim_ascii_whitespace(kv.key))
            {
                matched.push(String::from(k_str));
            }
        } else if needle.matches_blob_or_line(trimmed) {
            matched.push(String::from("<RAW_LINE>"));
        }
    }
    matched
}

#[inline]
fn split_eq_kv(slice: &[u8]) -> Option<KeyValueSlice<'_>> {
    let eq_idx = memchr(b'=', slice)?;
    let key = slice.get(..eq_idx)?;
    let val = slice.get(eq_idx.saturating_add(1)..)?;
    Some(KeyValueSlice { key, val })
}

#[inline]
const fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t' | b'\r') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn strip_matching_quotes(bytes: &[u8]) -> &[u8] {
    if bytes.len() >= 2
        && ((bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"'))
            || (bytes.first() == Some(&b'\'') && bytes.last() == Some(&b'\'')))
    {
        return bytes.get(1..bytes.len().saturating_sub(1)).unwrap_or(bytes);
    }
    bytes
}

fn read_proc_bounded(path: &Path, max_bytes: usize) -> Option<Zeroizing<Vec<u8>>> {
    crate::read_bounded_nofollow(path, max_bytes).ok()
}

/// Convenience helper for raw secret needle creation in tests without duplicating domain calls.
#[cfg(test)]
pub(crate) fn test_needle(
    secret: &[u8],
) -> Result<SecretNeedle<VerifiedDigest>, needreload_domain::DomainError> {
    use needreload_domain::RawInput;

    SecretNeedle::<RawInput>::from_cleartext(secret.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_environment_file_drift_and_blinded_secret() -> Result<(), Box<dyn core::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let unit_dir = tmp.path().join("systemd");
        fs::create_dir_all(&unit_dir)?;
        let env_path = tmp.path().join("app.env");
        fs::write(
            &env_path,
            b"API_KEY=nr_prod_tok_NEW_ROTATED_VALUE\nOTHER=ok\n",
        )?;

        let unit_path = unit_dir.join("billing.service");
        fs::write(
            &unit_path,
            format!("[Service]\nEnvironmentFile=-{}\n", env_path.display()),
        )?;

        let specs = scan_systemd_unit_specs(&[unit_dir.as_path()]);
        let spec = specs.first().ok_or("missing unit spec")?;

        // Simulate live `/proc/<pid>/environ` still carrying OLD key hash!
        let mut live = EnvDigestMap::new();
        live.insert(
            String::from("API_KEY"),
            sha256_bytes(b"nr_prod_tok_OLD_LEAKED"),
        );
        live.insert(String::from("OTHER"), sha256_bytes(b"ok"));

        let drift = compare_process_env_against_files(&live, spec);
        let first_drift = drift.first().ok_or("missing drifted env file")?;
        if first_drift.drifted_keys != vec![String::from("API_KEY")] {
            return Err("drifted keys did not match API_KEY".into());
        }

        let needle = test_needle(b"nr_prod_tok_NEW_ROTATED_VALUE")?;
        let matched = scan_unit_for_secret(&env_path, &needle);
        if matched != vec![String::from("API_KEY")] {
            return Err("secret needle did not match API_KEY".into());
        }
        Ok(())
    }

    #[test]
    fn scans_symlinked_systemd_units_dropins_and_proc_environ()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let lib_dir = tmp.path().join("lib_systemd");
        let etc_dir = tmp.path().join("etc_systemd");
        let dropin = etc_dir.join("edge.service.d");
        fs::create_dir_all(&lib_dir)?;
        fs::create_dir_all(&dropin)?;

        let env_main = tmp.path().join("edge.env");
        let env_extra = tmp.path().join("override.env");
        fs::write(
            &env_main,
            b"# comment\nexport TOKEN = \"nr_edge_secret_1\"\n",
        )?;
        fs::write(&env_extra, b"ALT='nr_edge_secret_2'\n")?;

        let real_unit = lib_dir.join("edge.service");
        fs::write(
            &real_unit,
            format!("[Service]\nEnvironmentFile = {}\n", env_main.display()),
        )?;
        std::os::unix::fs::symlink(&real_unit, etc_dir.join("edge.service"))?;
        fs::write(
            dropin.join("10-override.conf"),
            format!("[Service]\nEnvironmentFile=-{}\n", env_extra.display()),
        )?;

        let specs = scan_systemd_unit_specs(&[etc_dir.as_path()]);
        let spec = specs.first().ok_or("missing symlinked unit spec")?;
        if spec.env_files.len() != 2 {
            return Err("expected env files from symlinked unit and drop-in".into());
        }

        let proc_root = tmp.path().join("proc");
        fs::create_dir_all(proc_root.join("77"))?;
        fs::write(
            proc_root.join("77/environ"),
            b"PATH=/bin\0API_SECRET=nr_edge_secret_1\0NODE_EXTRA_CA_CERTS=/etc/ssl/custom-ca.pem\0",
        )?;
        let summary = read_proc_environ_summary(77, &proc_root).ok_or("missing environ summary")?;
        if !summary.digests.contains_key("API_SECRET")
            || !summary
                .truststore_paths
                .contains(&PathBuf::from("/etc/ssl/custom-ca.pem"))
        {
            return Err("missing API_SECRET digest or NODE_EXTRA_CA_CERTS truststore".into());
        }
        let needle = test_needle(b"nr_edge_secret_1")?;
        if scan_proc_environ_for_secret(77, &proc_root, &needle) != vec![String::from("API_SECRET")]
        {
            return Err("proc environ secret scan missed API_SECRET".into());
        }

        fs::write(
            etc_dir.join("ignored.service"),
            b"[Service]\nEnvironmentFile=/etc/ignored.env\n",
        )?;
        let empty_filter: HashSet<String> = HashSet::new();
        if !scan_systemd_unit_specs_for(&[etc_dir.as_path()], &empty_filter).is_empty() {
            return Err("empty unit filter should skip scanning".into());
        }
        let wanted: HashSet<String> = core::iter::once(String::from("edge.service")).collect();
        let filtered = scan_systemd_unit_specs_for(&[etc_dir.as_path()], &wanted);
        if filtered.len() != 1
            || filtered.first().map(|s| s.unit_name.as_str()) != Some("edge.service")
        {
            return Err("filtered scan should return only edge.service".into());
        }
        Ok(())
    }
}
