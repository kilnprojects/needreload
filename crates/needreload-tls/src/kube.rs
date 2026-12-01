//! Bounded parsers for Kubernetes `kubeconfig` and YAML manifests (`Secret`, `caBundle`).
//!
//! Extracts embedded base64 or file-referenced X.509 certificates without heavy client SDKs.

use std::{fs, path::Path};

use needreload_domain::CertIdentity;
use rustls_pki_types::{CertificateDer, pem::PemObject as _};

use crate::{
    artifacts::decode_base64_lines,
    cert_disk::{ChainMemberExpiry, chain_intermediates_earliest_expiry, parse_cert_chain_bytes},
    error::{TlsInspectError, TlsInspectResult},
    fs_meta::{extract_tls_meta, read_bounded_tls_file},
};

const MAX_KUBE_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CERTS_PER_KUBE_FILE: usize = 128;

/// Origin category for a certificate discovered inside a Kubernetes/kubeconfig YAML file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KubeSourceCategory {
    /// Standalone `kubeconfig` (`certificate-authority*`, `client-certificate*`).
    Kubeconfig,
    /// Kubernetes manifest (`Secret`, `ConfigMap`, `MutatingWebhookConfiguration`, etc.).
    KubeManifest,
}

impl KubeSourceCategory {
    /// Canonical OpenMetrics `source_kind` string.
    #[must_use]
    pub const fn as_source_kind(self) -> &'static str {
        match self {
            Self::Kubeconfig => "kubeconfig",
            Self::KubeManifest => "kube_yaml",
        }
    }
}

/// One parsed certificate bundle extracted from a `kubeconfig` or Kubernetes YAML file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeCertEntry {
    /// Whether entry came from a `kubeconfig` or a Kubernetes manifest.
    pub category: KubeSourceCategory,
    /// Logical key locator (`cluster/prod:ca-data`, `webhook/0:caBundle`, `tls.crt`, etc.).
    pub field_key: String,
    /// Leaf certificate metadata.
    pub leaf: CertIdentity,
    /// Earliest intermediate CA inside embedded bundle (`2 <= chain_len <= 16`).
    pub earliest_intermediate: Option<ChainMemberExpiry>,
    /// True if leaf issuer differs from subject with `chain_len == 1`.
    pub incomplete_chain: bool,
}

/// One recoverable parse/decode failure discovered inside an embedded Kubernetes cert field (`NR024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeParseIssue {
    /// Embedded key path (`cluster/prod:ca-data`, etc.).
    pub field_key: String,
    /// Machine-readable reason (`bad_base64`, `bad_pem`, `missing_referenced_file`).
    pub detail: String,
    /// Human summary.
    pub message: String,
}

/// Aggregated inspection summary for a `kubeconfig` or Kubernetes YAML artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeArtifactSummary {
    /// File modification timestamp UNIX seconds.
    pub mtime_secs: i64,
    /// Successfully parsed certificates.
    pub entries: Vec<KubeCertEntry>,
    /// Corrupted or unreadable embedded certificate entries (`NR024`).
    pub issues: Vec<KubeParseIssue>,
}

/// Returns `true` when path resembles a `kubeconfig` or YAML/YML Kubernetes manifest.
#[must_use]
pub fn is_kube_artifact_path(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname == "kubeconfig" || fname == "config" {
        let s = path.to_string_lossy().to_ascii_lowercase();
        if s.contains(".kube/") || s.contains("kubernetes") {
            return true;
        }
    }
    path.extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("kubeconfig")
            || ext.eq_ignore_ascii_case("conf")
            || ext.eq_ignore_ascii_case("yaml")
            || ext.eq_ignore_ascii_case("yml")
    })
}

/// Inspects a `kubeconfig` or Kubernetes resource YAML/JSON file for embedded or referenced X.509
/// certificates (`caBundle`, `certificate-authority-data`, `client-certificate-data`, `tls.crt`,
/// `ca.crt`).
///
/// # Errors
/// Returns [`TlsInspectError::IoFailed`] if metadata or bounded read fails cleanly.
pub fn inspect_kube_artifact(path: &Path) -> TlsInspectResult<KubeArtifactSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_KUBE_FILE_BYTES)?;
    let mtime_secs = extract_tls_meta(&meta).mtime_secs;
    let Ok(text) = core::str::from_utf8(&raw) else {
        return Ok(KubeArtifactSummary {
            mtime_secs,
            entries: Vec::new(),
            issues: Vec::new(),
        });
    };

    let mut summary = parse_kube_yaml_text(path, text);
    summary.mtime_secs = mtime_secs;
    Ok(summary)
}

/// Extracts and parses embedded or referenced X.509 certificates from YAML text.
#[must_use]
pub(crate) fn parse_kube_yaml_text(base_path: &Path, text: &str) -> KubeArtifactSummary {
    let mut entries = Vec::new();
    let mut issues = Vec::new();
    let mut state = YamlScanState::default();

    let lines: Vec<&str> = text.lines().collect();
    let mut idx = 0_usize;
    while let Some(&raw_line) = lines.get(idx) {
        if entries.len().saturating_add(issues.len()) >= MAX_CERTS_PER_KUBE_FILE {
            break;
        }
        let line_no_comment = strip_yaml_comment(raw_line);
        let trimmed = line_no_comment.trim();
        idx = idx.saturating_add(1);
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            if trimmed == "---" {
                state.reset_document();
            }
            continue;
        }
        state.observe_context(trimmed);
        if let Some((key, val)) = split_yaml_kv(trimmed) {
            process_yaml_pair(
                base_path,
                &lines,
                &mut idx,
                &state,
                key,
                val,
                &mut entries,
                &mut issues,
            );
        }
    }

    KubeArtifactSummary {
        mtime_secs: 0,
        entries,
        issues,
    }
}

#[derive(Default)]
struct YamlScanState {
    context_name: String,
    is_kubeconfig: bool,
    webhook_idx: usize,
}

impl YamlScanState {
    fn reset_document(&mut self) {
        self.context_name.clear();
        self.is_kubeconfig = false;
        self.webhook_idx = 0;
    }

    fn observe_context(&mut self, trimmed: &str) {
        let stripped = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
        if matches!(
            stripped,
            "clusters:" | "users:" | "contexts:" | "kind: Config" | "apiVersion: v1"
        ) && (stripped.starts_with("clusters:")
            || stripped.starts_with("users:")
            || stripped == "kind: Config")
        {
            self.is_kubeconfig = true;
        }
        if let Some((k, v)) = split_yaml_kv(stripped) {
            if k == "name" {
                let clean = clean_yaml_scalar(v);
                if !clean.is_empty() {
                    self.context_name = String::from(clean);
                }
            } else if k == "kind" && clean_yaml_scalar(v).eq_ignore_ascii_case("Config") {
                self.is_kubeconfig = true;
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "single pass stateful scanner collecting entries and issues cleanly"
)]
fn process_yaml_pair(
    base_path: &Path,
    lines: &[&str],
    idx: &mut usize,
    state: &YamlScanState,
    key: &str,
    val: &str,
    entries: &mut Vec<KubeCertEntry>,
    issues: &mut Vec<KubeParseIssue>,
) {
    let source_cat = if state.is_kubeconfig
        || matches!(
            key,
            "certificate-authority-data"
                | "client-certificate-data"
                | "certificate-authority"
                | "client-certificate"
        ) {
        KubeSourceCategory::Kubeconfig
    } else {
        KubeSourceCategory::KubeManifest
    };

    if matches!(
        key,
        "certificate-authority-data"
            | "client-certificate-data"
            | "caBundle"
            | "tls.crt"
            | "ca.crt"
    ) {
        let payload = collect_yaml_block_or_scalar(lines, idx, val);
        if is_placeholder_or_empty(&payload) {
            return;
        }
        let field_key = format_field_key(&state.context_name, key);
        parse_embedded_b64_or_pem(base_path, source_cat, &field_key, &payload, entries, issues);
        return;
    }

    if matches!(key, "certificate-authority" | "client-certificate") {
        let raw_ref = clean_yaml_scalar(val);
        if is_placeholder_or_empty(raw_ref) {
            return;
        }
        let field_key = format_field_key(&state.context_name, key);
        load_referenced_cert_file(base_path, source_cat, &field_key, raw_ref, entries, issues);
    }
}

fn format_field_key(ctx_name: &str, key: &str) -> String {
    if ctx_name.is_empty() {
        String::from(key)
    } else {
        format!("{ctx_name}:{key}")
    }
}

fn is_placeholder_or_empty(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "null" || t == "~" || t == "\"\"" || t.contains("{{") || t.contains("${")
}

fn collect_yaml_block_or_scalar(lines: &[&str], idx: &mut usize, first_val: &str) -> String {
    let trimmed = first_val.trim();
    if trimmed == "|" || trimmed == "|-" || trimmed == ">" || trimmed == ">-" {
        let mut collected = String::new();
        while let Some(&next_line) = lines.get(*idx) {
            if !next_line.starts_with(' ')
                && !next_line.starts_with('\t')
                && !next_line.trim().is_empty()
            {
                break;
            }
            if next_line.trim_start().contains(':') && !next_line.contains("-----") {
                break;
            }
            collected.push_str(next_line.trim());
            collected.push('\n');
            *idx = idx.saturating_add(1);
        }
        return collected;
    }
    String::from(clean_yaml_scalar(trimmed))
}

fn parse_embedded_b64_or_pem(
    base_path: &Path,
    category: KubeSourceCategory,
    field_key: &str,
    payload: &str,
    entries: &mut Vec<KubeCertEntry>,
    issues: &mut Vec<KubeParseIssue>,
) {
    let decoded = if payload.contains("-----BEGIN CERTIFICATE-----") {
        payload.as_bytes().to_vec()
    } else if let Some(raw) = decode_base64_lines(payload.as_bytes()) {
        raw
    } else {
        issues.push(KubeParseIssue {
            field_key: String::from(field_key),
            detail: String::from("bad_base64"),
            message: format!(
                "{} field '{}' contains invalid base64 certificate payload",
                base_path.display(),
                field_key
            ),
        });
        return;
    };

    let origin = format!("{}:{field_key}", base_path.display());
    decode_cert_bytes_into_entries(&origin, category, field_key, &decoded, entries, issues);
}

fn load_referenced_cert_file(
    base_path: &Path,
    category: KubeSourceCategory,
    field_key: &str,
    ref_path: &str,
    entries: &mut Vec<KubeCertEntry>,
    issues: &mut Vec<KubeParseIssue>,
) {
    let target = Path::new(ref_path);
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(target)
    };
    let Ok(bytes) = read_bounded_tls_file(&resolved, MAX_KUBE_FILE_BYTES) else {
        issues.push(KubeParseIssue {
            field_key: String::from(field_key),
            detail: String::from("missing_referenced_file"),
            message: format!(
                "{} field '{}' references unreadable file {}",
                base_path.display(),
                field_key,
                resolved.display()
            ),
        });
        return;
    };
    let origin = format!("{}#{}", base_path.display(), resolved.display());
    decode_cert_bytes_into_entries(&origin, category, field_key, &bytes, entries, issues);
}

fn decode_cert_bytes_into_entries(
    origin: &str,
    category: KubeSourceCategory,
    field_key: &str,
    bytes: &[u8],
    entries: &mut Vec<KubeCertEntry>,
    issues: &mut Vec<KubeParseIssue>,
) {
    match parse_cert_chain_bytes(bytes, origin) {
        Ok((leaf, incomplete_chain)) => {
            let ders: Vec<CertificateDer<'static>> = if bytes.windows(5).any(|w| w == b"-----") {
                CertificateDer::pem_slice_iter(bytes).flatten().collect()
            } else {
                vec![CertificateDer::from(bytes.to_vec())]
            };
            entries.push(KubeCertEntry {
                category,
                field_key: String::from(field_key),
                leaf,
                earliest_intermediate: chain_intermediates_earliest_expiry(&ders),
                incomplete_chain,
            });
        },
        Err(err) => {
            issues.push(KubeParseIssue {
                field_key: String::from(field_key),
                detail: String::from("bad_pem"),
                message: format!("{origin} invalid certificate: {err}"),
            });
        },
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    match line.find('#') {
        Some(pos)
            if pos == 0
                || line
                    .as_bytes()
                    .get(pos.saturating_sub(1))
                    .is_some_and(u8::is_ascii_whitespace) =>
        {
            line.get(..pos).unwrap_or(line)
        },
        _ => line,
    }
}

fn split_yaml_kv(trimmed: &str) -> Option<(&str, &str)> {
    let cleaned = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
    let (k, v) = cleaned.split_once(':')?;
    let key = clean_yaml_scalar(k.trim());
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

fn clean_yaml_scalar(val: &str) -> &str {
    let v = val.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        v.get(1..v.len().saturating_sub(1)).unwrap_or(v).trim()
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk.first().copied().unwrap_or(0);
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            let c0 = usize::try_from((n >> 18) & 0x3f).unwrap_or(0);
            let c1 = usize::try_from((n >> 12) & 0x3f).unwrap_or(0);
            let c2 = usize::try_from((n >> 6) & 0x3f).unwrap_or(0);
            let c3 = usize::try_from(n & 0x3f).unwrap_or(0);
            out.push(char::from(*TABLE.get(c0).unwrap_or(&b'A')));
            out.push(char::from(*TABLE.get(c1).unwrap_or(&b'A')));
            out.push(if chunk.len() > 1 {
                char::from(*TABLE.get(c2).unwrap_or(&b'A'))
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(*TABLE.get(c3).unwrap_or(&b'A'))
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn parses_kubeconfig_embedded_and_manifest_cabundle_without_panic()
    -> Result<(), Box<dyn core::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(["kube.internal".to_owned()])?;
        let pem = cert.cert.pem();
        let b64 = encode_b64(pem.as_bytes());
        let double_b64 = encode_b64(pem.as_bytes());

        let yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    certificate-authority-data: {b64}\nusers:\n- name: admin\n  user:\n    client-certificate-data: invalid_$$$_\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nwebhooks:\n- name: hook\n  clientConfig:\n    caBundle: |\n      {double_b64}\n"
        );
        let summary = parse_kube_yaml_text(Path::new("/etc/kubernetes/admin.conf"), &yaml);
        if summary.entries.len() != 2 || summary.issues.len() != 1 {
            return Err("unexpected kubeconfig entry or issue count".into());
        }
        if summary.issues.first().map(|i| i.detail.as_str()) != Some("bad_base64") {
            return Err("expected bad_base64 issue".into());
        }
        if !is_kube_artifact_path(Path::new("/root/.kube/config"))
            || !is_kube_artifact_path(Path::new("/tmp/webhook.yaml"))
        {
            return Err("kube artifact path detection failed".into());
        }
        Ok(())
    }
}
