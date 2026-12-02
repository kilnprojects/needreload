//! Locked buffered writers emitting `ScanReport` / `DoctorReport` in Table, JSON, SARIF,
//! or OpenMetrics format without ever touching `println!` / `eprintln!`.

use std::io::{self, BufWriter, Write as _};

use needreload_app::{DoctorReport, render_openmetrics, render_sarif_json};
use needreload_domain::{Finding, RemediationAction, ScanReport, Severity};

use crate::cli::OutputFormat;

/// Writes a structured [`ScanReport`] cleanly to locked buffered `stdout`.
///
/// # Errors
/// Returns I/O or serialization errors cleanly rather than swallowing or panicking.
pub(crate) fn emit_scan_report(
    report: &ScanReport,
    format: OutputFormat,
) -> Result<(), Box<dyn core::error::Error>> {
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    match format {
        OutputFormat::Json => {
            let payload = serde_json::to_string_pretty(report)?;
            writeln!(writer, "{payload}")?;
        },
        OutputFormat::Sarif => {
            let sarif = render_sarif_json(report)?;
            writeln!(writer, "{sarif}")?;
        },
        OutputFormat::Metrics => {
            let prom = render_openmetrics(report)?;
            write!(writer, "{prom}")?;
        },
        OutputFormat::Table => {
            write_human_table(&mut writer, report)?;
        },
    }

    writer.flush()?;
    Ok(())
}

/// Writes [`DoctorReport`] to locked buffered `stdout`.
///
/// # Errors
/// Returns I/O or JSON serialization errors.
pub(crate) fn emit_doctor_report(
    doc: &DoctorReport,
    format: OutputFormat,
) -> Result<(), Box<dyn core::error::Error>> {
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    match format {
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Metrics => {
            let payload = serde_json::to_string_pretty(doc)?;
            writeln!(writer, "{payload}")?;
        },
        OutputFormat::Table => {
            writeln!(writer, "needreload host doctor diagnostics")?;
            writeln!(
                writer,
                "  euid={} cap_dac_read_search={} cap_sys_ptrace={}",
                doc.euid, doc.capabilities.cap_dac_read_search, doc.capabilities.cap_sys_ptrace
            )?;
            writeln!(
                writer,
                "  scope={:?} rlimit_nofile={:?}",
                doc.scope, doc.self_nofile_limit
            )?;
            if doc.recommendations.is_empty() {
                writeln!(writer, "  status: OPTIMAL — full host inspection enabled")?;
            } else {
                for rec in &doc.recommendations {
                    writeln!(writer, "  [!] {rec}")?;
                }
            }
        },
    }

    writer.flush()?;
    Ok(())
}

/// Writes a concise trust-scope hint for `verify-wire` table output when neither `--cert` nor
/// `--system-trust` was supplied.
pub(crate) fn emit_verify_wire_trust_note() -> io::Result<()> {
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    writeln!(
        writer,
        "note: self-signed/internal PKIs are allowed by default in verify-wire; pass --cert <FILE> to pin disk identity or --system-trust to verify OS CA trust."
    )?;
    writer.flush()
}

/// Emits a fatal error cleanly to locked `stderr`.
pub(crate) fn emit_error(msg: &str) {
    let stderr = io::stderr();
    let mut writer = BufWriter::new(stderr.lock());
    if writeln!(writer, "needreload error: {msg}").is_ok() {
        drop(writer.flush());
    }
}

fn write_human_table<W: io::Write>(w: &mut W, report: &ScanReport) -> io::Result<()> {
    writeln!(
        w,
        "needreload audit on '{}' ({} ms) | procs={} fds={} mounts={} wire_probes={} dedup_hits={}",
        report.host,
        report.duration_ms,
        report.stats.processes_scanned,
        report.stats.fds_inspected,
        report.stats.mounts_inspected,
        report.stats.wire_probes_run,
        report.stats.files_dedup_hits,
    )?;
    writeln!(
        w,
        "summary: total={} critical={} high={} medium={} low={} info={}",
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info
    )?;

    if report.findings.is_empty() {
        writeln!(
            w,
            "OK — 0 reload/rotation drift or unsafe secret consumers found."
        )?;
        return Ok(());
    }

    writeln!(w, "{:-<92}", "")?;
    for f in &report.findings {
        write_finding_block(w, f)?;
    }
    Ok(())
}

const fn severity_tag(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "[CRIT]",
        Severity::High => "[HIGH]",
        Severity::Medium => "[MED ]",
        Severity::Low => "[LOW ]",
        Severity::Info => "[INFO]",
    }
}

fn remediation_parts(action: &RemediationAction) -> (&'static str, &str) {
    match action {
        RemediationAction::ReloadProcess { hint } => ("RELOAD", hint.as_ref()),
        RemediationAction::RestartProcessOrRecreateContainer { hint } => {
            ("RESTART/RECREATE MANDATORY", hint.as_ref())
        },
        RemediationAction::BlockRevocationUntilDrained { hint } => {
            ("BLOCK REVOCATION", hint.as_ref())
        },
        RemediationAction::FixArtifactBeforeReload { hint } => ("FIX PRE-RELOAD", hint.as_ref()),
        RemediationAction::RenewCertificate { hint } => ("RENEW CERT", hint.as_ref()),
    }
}

fn write_finding_block<W: io::Write>(w: &mut W, f: &Finding) -> io::Result<()> {
    let tag = severity_tag(f.severity);
    writeln!(w, "{tag} {} | {}", f.rule_id, f.summary)?;

    if let Some(p) = &f.process {
        writeln!(
            w,
            "       proc: pid={} uid={} comm={} runtime={} unit={} container={}",
            p.pid,
            p.uid,
            p.comm,
            p.runtime_kind,
            p.systemd_unit.as_deref().unwrap_or("-"),
            p.container_id.as_deref().unwrap_or("-")
        )?;
    }

    let (action_label, hint) = remediation_parts(&f.remediation);
    writeln!(w, "       fix [{action_label}]: {hint}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use needreload_domain::ScanStatsSnapshot;

    use super::*;

    #[test]
    fn formats_human_table_blocks_cleanly() -> Result<(), Box<dyn core::error::Error>> {
        let finding = Finding {
            rule_id: Cow::Borrowed("NR003"),
            severity: Severity::High,
            summary: String::from("k8s subPath drift"),
            details: needreload_domain::FindingKind::EncryptedKeyReloadTrap {
                key_path: String::from("/tmp/k.key"),
            },
            process: Some(needreload_domain::ProcessContext {
                pid: 42,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: String::from("nginx"),
                cmdline_preview: String::from("nginx"),
                systemd_unit: Some(String::from("nginx.service")),
                container_id: None,
                runtime_kind: String::from("host"),
                nofile_usage: Some((10, 1024)),
            }),
            remediation: RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from("restart pod"),
            },
        };
        let report = ScanReport::build(
            String::from("edge-1"),
            1_700_000_000,
            5,
            ScanStatsSnapshot::default(),
            vec![finding],
        );
        let mut buf = Vec::new();
        write_human_table(&mut buf, &report)?;
        let text = String::from_utf8_lossy(&buf);
        if !text.contains("[HIGH] NR003") || !text.contains("RESTART/RECREATE MANDATORY") {
            return Err("human table output missing expected lines".into());
        }

        let empty_report = ScanReport::build(
            String::from("clean-1"),
            1_700_000_000,
            1,
            ScanStatsSnapshot::default(),
            Vec::new(),
        );
        let mut empty_buf = Vec::new();
        write_human_table(&mut empty_buf, &empty_report)?;
        if !String::from_utf8_lossy(&empty_buf).contains("OK — 0 reload/rotation drift") {
            return Err("clean table footer missing".into());
        }

        emit_scan_report(&empty_report, OutputFormat::Metrics)?;
        emit_scan_report(&empty_report, OutputFormat::Json)?;
        emit_scan_report(&empty_report, OutputFormat::Sarif)?;
        emit_scan_report(&empty_report, OutputFormat::Table)?;
        emit_error("harmless unit test error");
        Ok(())
    }

    #[test]
    fn emits_all_severities_remediations_and_doctor_scopes()
    -> Result<(), Box<dyn core::error::Error>> {
        emit_doctor_report(
            &DoctorReport {
                euid: 0,
                capabilities: needreload_app::CapabilityFlags {
                    cap_dac_read_search: true,
                    cap_sys_ptrace: true,
                },
                scope: needreload_app::NamespaceScope::Host,
                self_nofile_limit: Some(1024),
                recommendations: Vec::new(),
            },
            OutputFormat::Table,
        )?;
        emit_doctor_report(
            &DoctorReport {
                euid: 1000,
                capabilities: needreload_app::CapabilityFlags {
                    cap_dac_read_search: false,
                    cap_sys_ptrace: false,
                },
                scope: needreload_app::NamespaceScope::Host,
                self_nofile_limit: Some(1024),
                recommendations: vec![String::from("grant CAP_DAC_READ_SEARCH")],
            },
            OutputFormat::Table,
        )?;
        emit_doctor_report(
            &DoctorReport {
                euid: 1000,
                capabilities: needreload_app::CapabilityFlags {
                    cap_dac_read_search: false,
                    cap_sys_ptrace: false,
                },
                scope: needreload_app::NamespaceScope::ContainerIsolatedPid,
                self_nofile_limit: None,
                recommendations: Vec::new(),
            },
            OutputFormat::Json,
        )?;
        for (sev, expected_tag) in [
            (Severity::Critical, "[CRIT]"),
            (Severity::High, "[HIGH]"),
            (Severity::Medium, "[MED ]"),
            (Severity::Low, "[LOW ]"),
            (Severity::Info, "[INFO]"),
        ] {
            if severity_tag(sev) != expected_tag {
                return Err("unexpected severity tag".into());
            }
        }
        verify_all_remediation_labels()
    }

    fn verify_all_remediation_labels() -> Result<(), Box<dyn core::error::Error>> {
        for (action, expected_label) in [
            (
                RemediationAction::ReloadProcess {
                    hint: Box::from("reload"),
                },
                "RELOAD",
            ),
            (
                RemediationAction::RestartProcessOrRecreateContainer {
                    hint: Box::from("restart"),
                },
                "RESTART/RECREATE MANDATORY",
            ),
            (
                RemediationAction::BlockRevocationUntilDrained {
                    hint: Box::from("block"),
                },
                "BLOCK REVOCATION",
            ),
            (
                RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("fix"),
                },
                "FIX PRE-RELOAD",
            ),
            (
                RemediationAction::RenewCertificate {
                    hint: Box::from("renew"),
                },
                "RENEW CERT",
            ),
        ] {
            let mut single_buf = Vec::new();
            let item = Finding {
                rule_id: Cow::Borrowed("NR001"),
                severity: Severity::Critical,
                summary: String::from("test"),
                details: needreload_domain::FindingKind::EncryptedKeyReloadTrap {
                    key_path: String::from("/tmp/k.key"),
                },
                process: None,
                remediation: action,
            };
            write_finding_block(&mut single_buf, &item)?;
            if !String::from_utf8_lossy(&single_buf).contains(expected_label) {
                return Err("missing expected remediation label".into());
            }
        }
        Ok(())
    }
}
