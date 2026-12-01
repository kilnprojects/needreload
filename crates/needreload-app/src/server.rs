//! Lightweight bounded HTTP/1.1 daemon (`/metrics`, `/healthz`, `/v1/report`) with
//! lock-free `tokio::sync::watch` snapshot publishing, `SIGHUP` rescan, and clean shutdown.

use std::{sync::Arc, time::Duration};

use needreload_domain::ScanReport;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{interval, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
    config::ServeConfig,
    engine::run_scan,
    error::{AppError, AppResult},
    exporter::render_openmetrics,
};

const MAX_HTTP_REQ_BYTES: usize = 4096;

/// Starts the continuous monitoring server, performing an initial scan before accepting HTTP
/// scrapes on `/metrics`, `/healthz`, and `/v1/report`.
///
/// # Errors
/// Returns [`AppError::Io`] if binding the listener or initial signal registration fails.
pub async fn run_server(cfg: ServeConfig, host: String, token: CancellationToken) -> AppResult<()> {
    let initial = run_scan(&cfg.scan, &host).await?;
    let (tx, rx) = watch::channel(Arc::new(initial));

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|err| AppError::Io {
            detail: format!("failed binding {}: {err}", cfg.listen_addr).into_boxed_str(),
        })?;
    info!(addr = %cfg.listen_addr, interval_secs = cfg.interval.as_secs(), "needreload HTTP exporter started");

    let scan_cfg = cfg.scan.clone();
    let scan_host = host;
    let scan_token = token.clone();
    let scanner_task = tokio::spawn(async move {
        background_scan_loop(scan_cfg, scan_host, cfg.interval, tx, scan_token).await;
    });

    let accept_result = accept_loop(&listener, rx, token.clone()).await;
    token.cancel();
    if let Err(join_err) = scanner_task.await {
        warn!(error = %join_err, "background scan worker terminated abnormally");
    }
    accept_result
}

async fn background_scan_loop(
    cfg: crate::config::ScanConfig,
    host: String,
    period: Duration,
    tx: watch::Sender<Arc<ScanReport>>,
    token: CancellationToken,
) {
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    #[cfg(unix)]
    let mut sighup_stream = signal(SignalKind::hangup()).ok();

    loop {
        #[cfg(unix)]
        tokio::select! {
            () = token.cancelled() => break,
            _ = ticker.tick() => {}
            () = wait_sighup(&mut sighup_stream) => {
                info!("received SIGHUP; forcing immediate needreload audit scan");
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            () = token.cancelled() => break,
            _ = ticker.tick() => {}
        }

        match run_scan(&cfg, &host).await {
            Ok(report) => {
                if tx.send(Arc::new(report)).is_err() {
                    break;
                }
            },
            Err(err) => {
                warn!(error = %err, "scheduled needreload scan failed");
            },
        }
    }
}

#[cfg(unix)]
async fn wait_sighup(stream: &mut Option<tokio::signal::unix::Signal>) {
    match stream {
        Some(sig) => {
            let _received = sig.recv().await;
        },
        None => std::future::pending().await,
    }
}

async fn accept_loop(
    listener: &TcpListener,
    rx: watch::Receiver<Arc<ScanReport>>,
    token: CancellationToken,
) -> AppResult<()> {
    loop {
        tokio::select! {
            () = token.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let rx_clone = rx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_http_client(stream, rx_clone).await {
                                warn!(error = %err, "HTTP exporter request failed");
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "TCP accept error on metrics listener");
                    }
                }
            }
        }
    }
}

struct HttpReply {
    status: &'static str,
    content_type: &'static str,
    extra_headers: &'static str,
    body: String,
}

fn build_http_reply(req_head: &str, report: &ScanReport) -> AppResult<(HttpReply, bool)> {
    let mut req_parts = req_head
        .lines()
        .next()
        .unwrap_or("")
        .split_ascii_whitespace();
    let method = req_parts.next();
    let path = req_parts.next();
    let version = req_parts.next();
    let is_head = matches!(method, Some("HEAD"));

    let reply = match (method, path, version) {
        (Some(m), Some(p), Some(v)) if v.starts_with("HTTP/1.") => {
            if m == "GET" || m == "HEAD" {
                route_get_request(p, report)?
            } else {
                HttpReply {
                    status: "HTTP/1.1 405 Method Not Allowed",
                    content_type: "text/plain; charset=utf-8",
                    extra_headers: "Allow: GET, HEAD\r\n",
                    body: String::from("method not allowed\n"),
                }
            }
        },
        _ => HttpReply {
            status: "HTTP/1.1 400 Bad Request",
            content_type: "text/plain; charset=utf-8",
            extra_headers: "",
            body: String::from("bad request\n"),
        },
    };
    Ok((reply, is_head))
}

async fn handle_http_client(
    mut stream: TcpStream,
    rx: watch::Receiver<Arc<ScanReport>>,
) -> AppResult<()> {
    let mut buf = vec![0_u8; MAX_HTTP_REQ_BYTES];
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .map_err(|elapsed| AppError::Io {
            detail: format!("HTTP request read timeout: {elapsed}").into_boxed_str(),
        })?
        .map_err(|err| AppError::Io {
            detail: err.to_string().into_boxed_str(),
        })?;

    let req_head = core::str::from_utf8(buf.get(..n).unwrap_or(&[])).unwrap_or("");
    let (reply, is_head) = {
        let guard = rx.borrow();
        build_http_reply(req_head, &guard)?
    };

    let content_len = reply.body.len();
    let payload_body = if is_head { "" } else { reply.body.as_str() };
    let response = format!(
        "{}\r\n{}Content-Type: {}\r\nContent-Length: {content_len}\r\nConnection: close\r\n\r\n{payload_body}",
        reply.status, reply.extra_headers, reply.content_type
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|err| AppError::Io {
            detail: err.to_string().into_boxed_str(),
        })?;
    Ok(())
}

fn route_get_request(path: &str, report: &ScanReport) -> AppResult<HttpReply> {
    match path {
        "/healthz" | "/readyz" => Ok(HttpReply {
            status: "HTTP/1.1 200 OK",
            content_type: "application/json",
            extra_headers: "",
            body: format!(
                "{{\"status\":\"ok\",\"findings\":{},\"generated_at\":{}}}",
                report.summary.total, report.generated_at_unix
            ),
        }),
        "/v1/report" | "/report" => {
            let json = serde_json::to_string_pretty(report).map_err(|err| AppError::Io {
                detail: err.to_string().into_boxed_str(),
            })?;
            Ok(HttpReply {
                status: "HTTP/1.1 200 OK",
                content_type: "application/json",
                extra_headers: "",
                body: json,
            })
        },
        "/metrics" | "/" => {
            let prom = render_openmetrics(report)?;
            Ok(HttpReply {
                status: "HTTP/1.1 200 OK",
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                extra_headers: "",
                body: prom,
            })
        },
        _ => Ok(HttpReply {
            status: "HTTP/1.1 404 Not Found",
            content_type: "text/plain; charset=utf-8",
            extra_headers: "",
            body: String::from("not found\n"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_get_request_and_method_validation_work() -> AppResult<()> {
        let report = ScanReport::build(
            String::from("node-1"),
            1_700_000_000,
            2,
            needreload_domain::ScanStatsSnapshot::default(),
            Vec::new(),
        );
        for (req, expect_status, expect_substr, expect_head) in [
            (
                "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 200 OK",
                "\"status\":\"ok\"",
                false,
            ),
            (
                "GET /v1/report HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 200 OK",
                "node-1",
                false,
            ),
            (
                "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 200 OK",
                "needreload_up 1",
                false,
            ),
            (
                "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 200 OK",
                "needreload_up 1",
                true,
            ),
            (
                "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 404 Not Found",
                "not found",
                false,
            ),
            (
                "TRACE /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "HTTP/1.1 405 Method Not Allowed",
                "method not allowed",
                false,
            ),
            ("", "HTTP/1.1 400 Bad Request", "bad request", false),
        ] {
            let (reply, is_head) = build_http_reply(req, &report)?;
            if reply.status != expect_status
                || is_head != expect_head
                || !reply.body.contains(expect_substr)
            {
                return Err(AppError::Io {
                    detail: format!("unexpected HTTP reply for {req}").into_boxed_str(),
                });
            }
        }
        Ok(())
    }
}
