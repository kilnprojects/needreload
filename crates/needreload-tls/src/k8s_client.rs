//! Zero-bloat Kubernetes REST API HTTPS client (`rustls` + `tokio-rustls` + `serde_json`).
//!
//! Authenticates via In-Cluster `ServiceAccount` token+CA or `--k8s-kubeconfig` (bearer token or
//! mTLS client certificate + key inside `Zeroizing` RAM) and performs paginated `limit=100` reads
//! across `Secrets`, `ConfigMaps`, Webhooks, `APIService`, and `CRD` `caBundle` resources.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _},
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::{
    artifacts::decode_base64_lines,
    error::{TlsInspectError, TlsInspectResult},
    fs_meta::read_bounded_tls_file,
};

const MAX_K8S_PAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_K8S_PAGES: usize = 50;
const PAGE_LIMIT: usize = 100;
const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

/// Resolved Kubernetes API connection configuration (bearer token and/or mTLS client auth).
#[derive(Clone)]
pub struct K8sConnectionConfig {
    /// API server base URL (`https://...`).
    pub server_url: String,
    /// Optional CA PEM/DER trust anchor bundle validating API server TLS identity.
    pub ca_pem: Option<Vec<u8>>,
    /// Optional bearer token kept in zeroizing memory.
    pub bearer_token: Option<Zeroizing<String>>,
    /// Optional mTLS client certificate PEM/DER chain.
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional mTLS client private key PEM/DER bytes in zeroizing memory.
    pub client_key_pem: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for K8sConnectionConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("K8sConnectionConfig")
            .field("server_url", &self.server_url)
            .field("has_ca", &self.ca_pem.is_some())
            .field("has_token", &self.bearer_token.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .finish_non_exhaustive()
    }
}

/// Paginated `Secret` item retrieved from `GET /api/v1/.../secrets`.
#[derive(Debug, Clone)]
pub struct K8sSecretItem {
    /// Secret namespace.
    pub namespace: String,
    /// Secret name.
    pub name: String,
    /// Secret `.type` (`kubernetes.io/tls`, `Opaque`, etc.).
    pub secret_type: String,
    /// Base64-encoded Secret `.data` map (dropped immediately after in-memory inspection).
    pub data_b64: BTreeMap<String, Zeroizing<String>>,
}

/// Paginated `ConfigMap` item retrieved from `GET /api/v1/.../configmaps`.
#[derive(Debug, Clone)]
pub struct K8sConfigMapItem {
    /// `ConfigMap` namespace.
    pub namespace: String,
    /// `ConfigMap` name.
    pub name: String,
    /// UTF-8 `.data` entries (e.g. inline PEM certificates/CRLs).
    pub data: BTreeMap<String, String>,
    /// Base64 `.binaryData` entries (e.g. DER CRLs/certs).
    pub binary_data_b64: BTreeMap<String, String>,
}

/// Cluster-scoped `caBundle` reference extracted from Webhook, `APIService`, or `CRD` resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sCaBundleItem {
    /// Resource kind (`mutating_webhook`, `validating_webhook`, `apiservice`, `crd`).
    pub kind: String,
    /// Cluster resource name.
    pub resource_name: String,
    /// Sub-webhook name or field locator.
    pub field_key: String,
    /// Raw decoded PEM/DER bytes of `.caBundle`.
    pub ca_bytes: Vec<u8>,
}

/// Complete snapshot retrieved from one Kubernetes API audit cycle.
#[derive(Debug, Default)]
pub struct K8sClusterSnapshot {
    /// API server URL audited.
    pub server_url: String,
    /// `Secrets` observed.
    pub secrets: Vec<K8sSecretItem>,
    /// `ConfigMaps` observed.
    pub configmaps: Vec<K8sConfigMapItem>,
    /// Webhook / `APIService` / CRD inline `caBundle` payloads observed.
    pub ca_bundles: Vec<K8sCaBundleItem>,
    /// Non-fatal RBAC or transport warnings (`(resource, reason)`).
    pub resource_errors: Vec<(String, String)>,
}

/// Loads Kubernetes API credentials cleanly from an explicit kubeconfig path or In-Cluster
/// `ServiceAccount` files.
///
/// # Errors
/// Returns [`TlsInspectError::IoFailed`] or [`TlsInspectError::InvalidCertificate`] if credentials
/// cannot be located or parsed cleanly.
pub fn resolve_k8s_connection(
    kubeconfig_path: Option<&Path>,
) -> TlsInspectResult<K8sConnectionConfig> {
    if let Some(kc_path) = kubeconfig_path {
        return load_kubeconfig_connection(kc_path);
    }
    if Path::new(SA_TOKEN_PATH).is_file() {
        return load_incluster_connection();
    }
    if let Ok(kc_env) = std::env::var("KUBECONFIG")
        && let Some(first_kc) = std::env::split_paths(&kc_env).find(|p| p.is_file())
    {
        return load_kubeconfig_connection(&first_kc);
    }
    if let Ok(home) = std::env::var("HOME") {
        let user_kc = PathBuf::from(home).join(".kube/config");
        if user_kc.is_file() {
            return load_kubeconfig_connection(&user_kc);
        }
    }
    Err(TlsInspectError::IoFailed {
        path: Box::from("k8s-api"),
        detail: Box::from("no In-Cluster ServiceAccount token or kubeconfig found"),
    })
}

fn load_incluster_connection() -> TlsInspectResult<K8sConnectionConfig> {
    let host = std::env::var("KUBERNETES_SERVICE_HOST")
        .unwrap_or_else(|_| String::from("kubernetes.default.svc"));
    let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| String::from("443"));
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let raw_token = read_bounded_tls_file(Path::new(SA_TOKEN_PATH), 64 * 1024)?;
    let tok_str = core::str::from_utf8(&raw_token)
        .map_err(|err| TlsInspectError::IoFailed {
            path: Box::from(SA_TOKEN_PATH),
            detail: format!("non-UTF8 serviceaccount token: {err}").into_boxed_str(),
        })?
        .trim()
        .to_owned();
    let ca_pem = read_bounded_tls_file(Path::new(SA_CA_PATH), 1024 * 1024)
        .ok()
        .map(|z| z.to_vec());

    Ok(K8sConnectionConfig {
        server_url: format!("https://{host_fmt}:{port}"),
        ca_pem,
        bearer_token: Some(Zeroizing::new(tok_str)),
        client_cert_pem: None,
        client_key_pem: None,
    })
}

/// Parses server URL, CA bundle, token, and optional mTLS client cert+key from kubeconfig YAML.
fn load_kubeconfig_connection(path: &Path) -> TlsInspectResult<K8sConnectionConfig> {
    let raw = read_bounded_tls_file(path, 2 * 1024 * 1024)?;
    let text = core::str::from_utf8(&raw).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: format!("kubeconfig is not UTF-8: {err}").into_boxed_str(),
    })?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut parsed = parse_kubeconfig_fields(text, base_dir);
    if parsed.server_url.is_empty() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: Box::from("kubeconfig contains no HTTPS cluster server URL"),
        });
    }
    if !parsed.server_url.starts_with("https://") {
        parsed.server_url = format!(
            "https://{}",
            parsed.server_url.trim_start_matches("http://")
        );
    }
    Ok(parsed)
}

fn parse_kubeconfig_fields(text: &str, base_dir: &Path) -> K8sConnectionConfig {
    let mut cfg = K8sConnectionConfig {
        server_url: String::new(),
        ca_pem: None,
        bearer_token: None,
        client_cert_pem: None,
        client_key_pem: None,
    };
    for line in text.lines() {
        let trim_outer = line.trim();
        let trimmed = trim_outer.strip_prefix("- ").unwrap_or(trim_outer).trim();
        let Some((k, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let v = v_raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if v.is_empty() {
            continue;
        }
        apply_kubeconfig_kv(k.trim(), v, base_dir, &mut cfg);
    }
    cfg
}

fn apply_kubeconfig_kv(k: &str, v: &str, base_dir: &Path, cfg: &mut K8sConnectionConfig) {
    match k {
        "server" if cfg.server_url.is_empty() => cfg.server_url = String::from(v),
        "certificate-authority-data" if cfg.ca_pem.is_none() => {
            cfg.ca_pem = decode_base64_lines(v.as_bytes());
        },
        "certificate-authority" if cfg.ca_pem.is_none() => {
            cfg.ca_pem = read_relative_opt(base_dir, v);
        },
        "token" if cfg.bearer_token.is_none() => {
            cfg.bearer_token = Some(Zeroizing::new(String::from(v)));
        },
        "client-certificate-data" if cfg.client_cert_pem.is_none() => {
            cfg.client_cert_pem = decode_base64_lines(v.as_bytes());
        },
        "client-certificate" if cfg.client_cert_pem.is_none() => {
            cfg.client_cert_pem = read_relative_opt(base_dir, v);
        },
        "client-key-data" if cfg.client_key_pem.is_none() => {
            cfg.client_key_pem = decode_base64_lines(v.as_bytes()).map(Zeroizing::new);
        },
        "client-key" if cfg.client_key_pem.is_none() => {
            cfg.client_key_pem = read_relative_opt(base_dir, v).map(Zeroizing::new);
        },
        _ => {},
    }
}

fn read_relative_opt(base_dir: &Path, p: &str) -> Option<Vec<u8>> {
    let target = Path::new(p);
    let full = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_dir.join(target)
    };
    read_bounded_tls_file(&full, 1024 * 1024)
        .ok()
        .map(|z| z.to_vec())
}

/// Fetches TLS Secrets, `ConfigMaps`, Webhooks, `APIServices`, and `CRDs` over paginated HTTPS.
///
/// # Errors
/// Returns [`TlsInspectError::WireProbeFailed`] if initial TLS client construction fails.
pub async fn fetch_k8s_cluster_snapshot(
    conn: &K8sConnectionConfig,
    namespaces: &[String],
    per_request_timeout: Duration,
) -> TlsInspectResult<K8sClusterSnapshot> {
    let tls_cfg = Arc::new(build_k8s_rustls_config(conn)?);
    let (host, port, base_path) = parse_https_url(&conn.server_url)?;
    let mut snap = K8sClusterSnapshot {
        server_url: conn.server_url.clone(),
        ..K8sClusterSnapshot::default()
    };
    let client = K8sHttpCtx {
        host: &host,
        port,
        base_path: &base_path,
        token: conn.bearer_token.as_deref().map(String::as_str),
        tls_cfg: &tls_cfg,
        timeout: per_request_timeout,
    };

    if namespaces.is_empty() {
        collect_secrets_from_path(&client, "/api/v1/secrets", &mut snap).await;
        collect_configmaps_from_path(&client, "/api/v1/configmaps", &mut snap).await;
    } else {
        for ns in namespaces {
            let sec_path = format!("/api/v1/namespaces/{ns}/secrets");
            let cm_path = format!("/api/v1/namespaces/{ns}/configmaps");
            collect_secrets_from_path(&client, &sec_path, &mut snap).await;
            collect_configmaps_from_path(&client, &cm_path, &mut snap).await;
        }
    }

    collect_cabundles(
        &client,
        "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
        "mutating_webhook",
        &mut snap,
    )
    .await;
    collect_cabundles(
        &client,
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        "validating_webhook",
        &mut snap,
    )
    .await;
    collect_cabundles(
        &client,
        "/apis/apiregistration.k8s.io/v1/apiservices",
        "apiservice",
        &mut snap,
    )
    .await;
    collect_cabundles(
        &client,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        "crd",
        &mut snap,
    )
    .await;

    Ok(snap)
}

struct K8sHttpCtx<'a> {
    host: &'a str,
    port: u16,
    base_path: &'a str,
    token: Option<&'a str>,
    tls_cfg: &'a Arc<ClientConfig>,
    timeout: Duration,
}

async fn collect_secrets_from_path(
    client: &K8sHttpCtx<'_>,
    api_path: &str,
    snap: &mut K8sClusterSnapshot,
) {
    match Box::pin(fetch_paginated_list(client, api_path)).await {
        Ok(items) => {
            for item in items {
                if let Some(sec) = parse_secret_item(&item) {
                    snap.secrets.push(sec);
                }
            }
        },
        Err(reason) => snap.resource_errors.push((String::from(api_path), reason)),
    }
}

async fn collect_configmaps_from_path(
    client: &K8sHttpCtx<'_>,
    api_path: &str,
    snap: &mut K8sClusterSnapshot,
) {
    match Box::pin(fetch_paginated_list(client, api_path)).await {
        Ok(items) => {
            for item in items {
                if let Some(cm) = parse_configmap_item(&item) {
                    snap.configmaps.push(cm);
                }
            }
        },
        Err(reason) => snap.resource_errors.push((String::from(api_path), reason)),
    }
}

async fn collect_cabundles(
    client: &K8sHttpCtx<'_>,
    api_path: &str,
    kind: &str,
    snap: &mut K8sClusterSnapshot,
) {
    match Box::pin(fetch_paginated_list(client, api_path)).await {
        Ok(items) => {
            for item in items {
                extract_cabundles_from_item(kind, &item, &mut snap.ca_bundles);
            }
        },
        Err(reason) => snap.resource_errors.push((String::from(kind), reason)),
    }
}

async fn fetch_paginated_list(
    client: &K8sHttpCtx<'_>,
    api_path: &str,
) -> Result<Vec<Value>, String> {
    let mut all_items = Vec::new();
    let mut cont: Option<String> = None;

    for _ in 0..MAX_K8S_PAGES {
        let query = cont.as_ref().map_or_else(
            || format!("{api_path}?limit={PAGE_LIMIT}"),
            |tok| format!("{api_path}?limit={PAGE_LIMIT}&continue={tok}"),
        );
        let body = Box::pin(k8s_https_get(client, &query)).await?;
        let parsed: Value = serde_json::from_slice(&body)
            .map_err(|err| format!("invalid k8s JSON response: {err}"))?;
        if let Some(items) = parsed.get("items").and_then(Value::as_array) {
            all_items.extend(items.iter().cloned());
        }
        let next = parsed
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if next.is_none() {
            break;
        }
        cont = next;
    }
    Ok(all_items)
}

async fn k8s_https_get(client: &K8sHttpCtx<'_>, rel_path: &str) -> Result<Vec<u8>, String> {
    let full_path = if client.base_path.is_empty() || client.base_path == "/" {
        String::from(rel_path)
    } else {
        format!("{}{}", client.base_path.trim_end_matches('/'), rel_path)
    };
    Box::pin(timeout(
        client.timeout,
        perform_https_get(client, &full_path),
    ))
    .await
    .map_err(|_elapsed| String::from("request timed out"))?
}

async fn perform_https_get(client: &K8sHttpCtx<'_>, path: &str) -> Result<Vec<u8>, String> {
    let addr = tokio::net::lookup_host((client.host, client.port))
        .await
        .map_err(|e| format!("DNS error: {e}"))?
        .next()
        .ok_or_else(|| String::from("DNS returned no addresses"))?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("TCP error: {e}"))?;
    let server_name = ServerName::try_from(String::from(client.host))
        .map_err(|e| format!("invalid SNI host: {e}"))?;
    let connector = TlsConnector::from(Arc::clone(client.tls_cfg));
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nConnection: close\r\nUser-Agent: needreload/0.1\r\n",
        client.host, client.port
    );
    if let Some(tok) = client.token {
        req.push_str("Authorization: Bearer ");
        req.push_str(tok);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0_u8; 8192];
    loop {
        match tls.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let slice = chunk.get(..n).unwrap_or_default();
                if buf.len().saturating_add(slice.len()) > MAX_K8S_PAGE_BYTES {
                    return Err(String::from("k8s API page exceeds 8 MiB bound"));
                }
                buf.extend_from_slice(slice);
            },
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {
                break;
            },
            Err(err) => return Err(format!("HTTP read failed: {err}")),
        }
    }
    decode_http_json_response(&buf)
}

fn decode_http_json_response(raw: &[u8]) -> Result<Vec<u8>, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| String::from("malformed HTTP response"))?;
    let head = core::str::from_utf8(raw.get(..sep).unwrap_or_default()).unwrap_or_default();
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        let code = status_line.split_ascii_whitespace().nth(1).unwrap_or("err");
        return Err(format!("http_{code}"));
    }
    let body = raw.get(sep.saturating_add(4)..).unwrap_or_default();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut cur = body;
        while let Some(crlf) = cur.windows(2).position(|w| w == b"\r\n") {
            let len_str = core::str::from_utf8(cur.get(..crlf).unwrap_or_default()).unwrap_or("");
            let chunk_len =
                usize::from_str_radix(len_str.split(';').next().unwrap_or("").trim(), 16)
                    .map_err(|err| format!("invalid chunked k8s length: {err}"))?;
            cur = cur.get(crlf.saturating_add(2)..).unwrap_or_default();
            if chunk_len == 0 {
                break;
            }
            let slice = cur
                .get(..chunk_len)
                .ok_or_else(|| String::from("truncated k8s chunk"))?;
            out.extend_from_slice(slice);
            cur = cur.get(chunk_len.saturating_add(2)..).unwrap_or_default();
        }
        return Ok(out);
    }
    Ok(body.to_vec())
}

fn build_k8s_rustls_config(conn: &K8sConnectionConfig) -> TlsInspectResult<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_bytes) = &conn.ca_pem {
        for der in CertificateDer::pem_slice_iter(ca_bytes).flatten() {
            drop(roots.add(der));
        }
        if roots.is_empty() && ca_bytes.first() == Some(&0x30_u8) {
            drop(roots.add(CertificateDer::from(ca_bytes.clone())));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(conn.server_url.as_str()),
            detail: err.to_string().into_boxed_str(),
        })?
        .with_root_certificates(roots);

    if let (Some(cert_bytes), Some(key_bytes)) = (&conn.client_cert_pem, &conn.client_key_pem) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_bytes)
            .flatten()
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_bytes).map_err(|err| {
            TlsInspectError::InvalidPrivateKey {
                path: Box::from("k8s-kubeconfig-client-key"),
                detail: err.to_string().into_boxed_str(),
            }
        })?;
        return builder.with_client_auth_cert(certs, key).map_err(|err| {
            TlsInspectError::InvalidPrivateKey {
                path: Box::from("k8s-kubeconfig-client-auth"),
                detail: err.to_string().into_boxed_str(),
            }
        });
    }
    Ok(builder.with_no_client_auth())
}

fn parse_https_url(url: &str) -> TlsInspectResult<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(url),
            detail: Box::from("k8s server URL must start with https://"),
        })?;
    let (authority, base_path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
    {
        let parsed = p
            .parse::<u16>()
            .map_err(|err| TlsInspectError::WireProbeFailed {
                endpoint: Box::from(url),
                detail: format!("invalid k8s API port '{p}': {err}").into_boxed_str(),
            })?;
        (h.trim_matches(['[', ']']), parsed)
    } else {
        (authority.trim_matches(['[', ']']), 443_u16)
    };
    Ok((String::from(host), port, base_path))
}

fn parse_secret_item(val: &Value) -> Option<K8sSecretItem> {
    let name = val.pointer("/metadata/name")?.as_str()?;
    let ns = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let secret_type = val.get("type").and_then(Value::as_str).unwrap_or("Opaque");
    let mut data_b64 = BTreeMap::new();
    if let Some(obj) = val.get("data").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                data_b64.insert(k.clone(), Zeroizing::new(String::from(s)));
            }
        }
    }
    Some(K8sSecretItem {
        namespace: String::from(ns),
        name: String::from(name),
        secret_type: String::from(secret_type),
        data_b64,
    })
}

fn parse_configmap_item(val: &Value) -> Option<K8sConfigMapItem> {
    let name = val.pointer("/metadata/name")?.as_str()?;
    let ns = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let mut data = BTreeMap::new();
    if let Some(obj) = val.get("data").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                data.insert(k.clone(), String::from(s));
            }
        }
    }
    let mut binary_data_b64 = BTreeMap::new();
    if let Some(obj) = val.get("binaryData").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                binary_data_b64.insert(k.clone(), String::from(s));
            }
        }
    }
    Some(K8sConfigMapItem {
        namespace: String::from(ns),
        name: String::from(name),
        data,
        binary_data_b64,
    })
}

fn extract_cabundles_from_item(kind: &str, item: &Value, out: &mut Vec<K8sCaBundleItem>) {
    let Some(name) = item.pointer("/metadata/name").and_then(Value::as_str) else {
        return;
    };
    if let Some(webhooks) = item.get("webhooks").and_then(Value::as_array) {
        for (idx, wh) in webhooks.iter().enumerate() {
            if let Some(b64) = wh.pointer("/clientConfig/caBundle").and_then(Value::as_str)
                && !b64.is_empty()
                && let Some(ca_bytes) = decode_base64_lines(b64.as_bytes())
            {
                let wh_name = wh
                    .get("name")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("webhook[{idx}]"), String::from);
                out.push(K8sCaBundleItem {
                    kind: String::from(kind),
                    resource_name: String::from(name),
                    field_key: wh_name,
                    ca_bytes,
                });
            }
        }
        return;
    }
    for (pointer, field_key) in [
        ("/spec/caBundle", "caBundle"),
        (
            "/spec/conversion/webhook/clientConfig/caBundle",
            "conversion",
        ),
    ] {
        if let Some(b64) = item.pointer(pointer).and_then(Value::as_str)
            && !b64.is_empty()
            && let Some(ca_bytes) = decode_base64_lines(b64.as_bytes())
        {
            out.push(K8sCaBundleItem {
                kind: String::from(kind),
                resource_name: String::from(name),
                field_key: String::from(field_key),
                ca_bytes,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kubeconfig_https_auth_and_chunked_response() -> Result<(), Box<dyn core::error::Error>>
    {
        let yaml = "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://10.0.0.1:6443\nusers:\n- name: ops\n  user:\n    token: test-tok-123\n";
        let conn = parse_kubeconfig_fields(yaml, Path::new("/tmp"));
        if conn.server_url != "https://10.0.0.1:6443"
            || conn.bearer_token.as_deref().map(String::as_str) != Some("test-tok-123")
        {
            return Err("unexpected kubeconfig connection parse".into());
        }
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        if decode_http_json_response(raw)? != b"{}" {
            return Err("chunked JSON decode failed".into());
        }
        Ok(())
    }
}
