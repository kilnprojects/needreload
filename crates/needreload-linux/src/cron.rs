//! Scheduled job scanner (`cron` / `systemd.timer`) solving the silent dormant consumer trap.
//!
//! Catches weekly/monthly cron jobs and timers still pointing at stale `.env` files, certs, or
//! revoked API key digests that do not appear in `/proc` during normal daytime scans.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use needreload_domain::{ScanMetrics, SecretNeedle, VerifiedDigest};

use crate::{
    environ::scan_unit_for_secret, os_runtime::extract_file_meta,
    proc_fd::is_credential_or_tls_path,
};

const MAX_CRON_BYTES: usize = 128 * 1024;

/// A scheduled task entry referencing a TLS/credential file or containing a secret reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DormantJobEntry {
    /// Cron file path or `systemd` unit path where the job is defined.
    pub source_file: String,
    /// Credential/certificate path or systemd `EnvironmentFile` referenced.
    pub referenced_artifact: String,
    /// Variable key matching a blinded `revoke-check` needle, if any matched.
    pub matched_secret_keys: Vec<String>,
}

/// Scans standard cron paths & `systemd` unit directories cleanly with `O_NOFOLLOW` and read caps.
#[must_use]
pub fn scan_scheduled_jobs(
    cron_roots: &[&Path],
    systemd_roots: &[&Path],
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    metrics: &ScanMetrics,
) -> Vec<DormantJobEntry> {
    let mut results = Vec::new();
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();
    for root in cron_roots {
        collect_cron_root(
            root,
            secret_needle,
            metrics,
            &mut seen_dirs,
            &mut seen_files,
            &mut results,
        );
    }
    for root in systemd_roots {
        collect_systemd_timer_units(
            root,
            secret_needle,
            metrics,
            &mut seen_dirs,
            &mut seen_files,
            &mut results,
        );
    }
    results
}

fn collect_cron_root(
    root: &Path,
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    metrics: &ScanMetrics,
    seen_dirs: &mut HashSet<(u64, u64)>,
    seen_files: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DormantJobEntry>,
) {
    if root.is_file() {
        inspect_cron_if_unseen(root, secret_needle, metrics, seen_files, out);
        return;
    }
    let Ok(dir_meta) = fs::metadata(root) else {
        return;
    };
    let dir_f = extract_file_meta(&dir_meta);
    if !seen_dirs.insert((dir_f.dev, dir_f.ino)) {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            inspect_cron_if_unseen(&path, secret_needle, metrics, seen_files, out);
        }
    }
}

fn inspect_cron_if_unseen(
    file_path: &Path,
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    metrics: &ScanMetrics,
    seen_files: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DormantJobEntry>,
) {
    let Ok(meta) = fs::metadata(file_path) else {
        return;
    };
    let mf = extract_file_meta(&meta);
    if !seen_files.insert((mf.dev, mf.ino)) {
        return;
    }
    inspect_cron_file(file_path, secret_needle, metrics, out);
}

fn inspect_cron_file(
    file_path: &Path,
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    metrics: &ScanMetrics,
    out: &mut Vec<DormantJobEntry>,
) {
    let Ok(bytes) = crate::read_bounded_nofollow(file_path, MAX_CRON_BYTES) else {
        return;
    };
    metrics.dormant_jobs_scanned.increment();

    let Ok(text) = core::str::from_utf8(&bytes) else {
        return;
    };
    let source = file_path.display().to_string();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(needle) = secret_needle
            && needle.matches_blob_or_line(trimmed.as_bytes())
        {
            out.push(DormantJobEntry {
                source_file: source.clone(),
                referenced_artifact: source.clone(),
                matched_secret_keys: vec![String::from("<CRON_INLINE>")],
            });
        }
        inspect_tokens_for_artifacts(trimmed, &source, secret_needle, out);
    }
}

fn inspect_tokens_for_artifacts(
    line: &str,
    source: &str,
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    out: &mut Vec<DormantJobEntry>,
) {
    for raw_tok in line.split_ascii_whitespace() {
        let candidate = raw_tok
            .split_once('=')
            .map_or(raw_tok, |(_, rhs)| rhs)
            .trim_matches(|c| c == '"' || c == '\'' || c == ';');

        if candidate.starts_with('/') && is_credential_or_tls_path(candidate) {
            let pb = PathBuf::from(candidate);
            let matched = secret_needle
                .map(|n| scan_unit_for_secret(&pb, n))
                .unwrap_or_default();
            if !matched.is_empty() || pb.exists() {
                out.push(DormantJobEntry {
                    source_file: String::from(source),
                    referenced_artifact: String::from(candidate),
                    matched_secret_keys: matched,
                });
            }
        }
    }
}

fn collect_systemd_timer_units(
    root: &Path,
    secret_needle: Option<&SecretNeedle<VerifiedDigest>>,
    metrics: &ScanMetrics,
    seen_dirs: &mut HashSet<(u64, u64)>,
    seen_files: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DormantJobEntry>,
) {
    let Ok(dir_meta) = fs::metadata(root) else {
        return;
    };
    let dir_f = extract_file_meta(&dir_meta);
    if !seen_dirs.insert((dir_f.dev, dir_f.ino)) {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(base) = name.strip_suffix(".timer") {
            let service_path = root.join(format!("{base}.service"));
            if service_path.is_file() {
                metrics.dormant_jobs_scanned.increment();
                inspect_cron_if_unseen(&service_path, secret_needle, metrics, seen_files, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environ::test_needle;

    #[test]
    fn finds_dormant_cron_referencing_revoked_env_secret() -> Result<(), Box<dyn core::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let cron_dir = tmp.path().join("cron.d");
        fs::create_dir_all(&cron_dir)?;

        let secret_env = tmp.path().join("monthly-billing.env");
        fs::write(&secret_env, b"STRIPE_KEY=nr_test_tok_monthly_dormant_99\n")?;

        let cron_file = cron_dir.join("monthly-invoice");
        fs::write(
            &cron_file,
            format!(
                "0 3 1 * * root . {} && /usr/local/bin/invoice\n",
                secret_env.display()
            ),
        )?;

        let metrics = ScanMetrics::new();
        let needle = test_needle(b"nr_test_tok_monthly_dormant_99")?;
        let jobs = scan_scheduled_jobs(&[cron_dir.as_path()], &[], Some(&needle), &metrics);
        let first = jobs.first().ok_or("expected dormant cron job match")?;
        if first.matched_secret_keys != vec![String::from("STRIPE_KEY")] {
            return Err("cron job matched wrong key".into());
        }
        Ok(())
    }
}
