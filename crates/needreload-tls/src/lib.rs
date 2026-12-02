//! Bounded disk X.509/PKCS#8 analyzer and multi-protocol wire TLS/STARTTLS prober.
//!
//! Strictly `#![forbid(unsafe_code)]`. Enforces `(dev, ino, mtime_ns, size)` caching so high-scale
//! node scans never trigger read/IOPS amplification spikes (`enix/x509-certificate-exporter#490`).

#![forbid(unsafe_code)]

pub mod artifacts;
pub mod cert_disk;
pub mod crl_cdp;
pub mod error;
pub mod fs_meta;
pub mod k8s_client;
pub mod keystores;
pub mod kube;
#[doc(hidden)]
pub mod pkcs12;
pub mod wire_probe;

pub use artifacts::{
    CrlInspectionSummary, SshCertInspectionSummary, TicketKeyInspectionSummary,
    decode_base64_lines, inspect_crl_bytes, inspect_crl_file, inspect_session_ticket_key_file,
    inspect_ssh_cert_file,
};
pub use cert_disk::{
    ChainMemberExpiry, DiskCertCache, EmbeddedKeySummary, KeyInspectionSummary, ParsedCertBundle,
    ParsedCertSummary, extract_first_cert_der, inspect_pem_or_der_file, inspect_private_key_file,
    parse_cert_bundle_bytes, parse_cert_chain_bytes, read_bounded_cert_chain_ders,
    spki_hex_from_key_bytes, verify_cert_and_key_pair,
};
pub use crl_cdp::{CdpRevocationOutcome, check_leaf_cdp_revocation, extract_http_cdp_urls};
pub use error::{TlsInspectError, TlsInspectResult};
pub use k8s_client::{
    K8sCaBundleItem, K8sClusterSnapshot, K8sConfigMapItem, K8sConnectionConfig, K8sSecretItem,
    fetch_k8s_cluster_snapshot, resolve_k8s_connection,
};
pub use keystores::{
    AcmeCertEntry, AcmeKeyStatus, AcmeStoreInspectionSummary, JwtTokenSummary, KeystoreCertEntry,
    KeystoreFormatKind, KeystoreInspectionSummary, inspect_jwt_token_file, inspect_keystore_bytes,
    inspect_keystore_file, inspect_traefik_acme_json,
};
pub use kube::{
    KubeArtifactSummary, KubeCertEntry, KubeParseIssue, KubeSourceCategory, inspect_kube_artifact,
    is_kube_artifact_path,
};
pub use wire_probe::{
    ClientAuthSpec, OcspStapleInfo, WireProbeOutcome, WireProtocol, probe_endpoint,
    probe_endpoint_with_auth, resolve_wire_target, san_matches_hostname,
    verify_chain_against_system_trust,
};
