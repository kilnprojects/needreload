//! Hexagonal application orchestration layer shared between CLI (`needreload-cli`) and future
//! UI/agent adapters.
//!
//! Strictly `#![forbid(unsafe_code)]` with bounded concurrency, cancellation-safe tasks,
//! lock-free telemetry snapshots (`tokio::sync::watch`), and zero plaintext secret retention.

#![forbid(unsafe_code)]

pub mod audit_artifacts;
pub mod audit_infra;
pub mod config;
pub mod doctor;
pub mod engine;
pub mod error;
pub mod exporter;
#[expect(
    clippy::redundant_pub_crate,
    reason = "internal crate module: rustc unreachable_pub requires pub(crate) while clippy flags redundant_pub_crate"
)]
pub(crate) mod k8s_audit;
pub mod preflight;
pub mod revoke;
pub mod server;
#[expect(
    clippy::redundant_pub_crate,
    reason = "internal crate module: rustc unreachable_pub requires pub(crate) while clippy flags redundant_pub_crate"
)]
pub(crate) mod telemetry;

pub use config::{
    PreflightConfig, ScanConfig, ServeConfig, ServiceMode, VerifyWireOptions, WireTargetSpec,
};
pub use doctor::{CapabilityFlags, DoctorReport, NamespaceScope, run_doctor};
pub use engine::{
    run_scan, run_verify_wire, run_verify_wire_checked, run_verify_wire_with_options,
};
pub use error::{AppError, AppResult};
pub use exporter::{render_openmetrics, render_sarif_json};
pub use preflight::run_preflight;
pub use revoke::{RevokeCheckConfig, run_revoke_check};
pub use server::run_server;
