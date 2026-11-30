//! Criterion microbenchmark suite for `needreload`.

#![forbid(unsafe_code)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use needreload_domain::{DigestNeedle, ExpiryPolicy, RawInput, SecretNeedle, sha256_bytes};
use needreload_linux::{parse_maps_bytes, parse_mountinfo_bytes, parse_proc_net_tcp};
use needreload_tls::parse_cert_chain_bytes;

fn bench_needreload(c: &mut Criterion) {
    let sample_secret = b"nr_test_tok_needreload_benchmark_secret_token_2026_alpha";
    let hex_digest = hex::encode(sha256_bytes(sample_secret));
    let haystack = b"DATABASE_URL=postgres://svc:pass@db/prod OPENAI_API_KEY=nr_test_tok_needreload_benchmark_secret_token_2026_alpha ENV=prod";
    let policy = ExpiryPolicy::default();

    c.bench_function("domain_digest_parse_hex", |b| {
        b.iter(|| DigestNeedle::parse_hex(black_box(&hex_digest)));
    });

    if let Ok(needle) = SecretNeedle::<RawInput>::from_cleartext(sample_secret.to_vec()) {
        c.bench_function("domain_secret_ct_line_match", |b| {
            b.iter(|| needle.matches_blob_or_line(black_box(haystack)));
        });
    }

    c.bench_function("domain_sc081v3_expiry_evaluate", |b| {
        b.iter(|| {
            policy.evaluate(
                black_box(1_700_000_000),
                black_box(1_704_060_800),
                black_box(1_703_000_000),
            )
        });
    });

    let tcp_sample = "  sl  local_address rem_address st\n".to_string()
        + &"   0: 0100007F:01BB 00000000:0000 0A 0:0 0:0 0 100 0 98765 1 0\n".repeat(500);
    let mount_sample = "452 440 259:1 /var/lib/kubelet/pods/pod1/volumes/kubernetes.io~secret/tls/..2026_11_01_00_00_00.111/tls.crt /etc/ssl/tls.crt ro,nosuid - tmpfs tmpfs rw\n".repeat(250);
    let maps_sample =
        "7f9b0000-7f9b4000 r--p 00000000 fd:01 99887 /etc/kafka/tls/keystore.jks (deleted)\n"
            .repeat(250);

    c.bench_function("linux_parse_500_net_tcp", |b| {
        b.iter(|| parse_proc_net_tcp(black_box(tcp_sample.as_bytes()), false));
    });

    c.bench_function("linux_parse_250_mountinfo", |b| {
        b.iter(|| parse_mountinfo_bytes(black_box(mount_sample.as_bytes())));
    });

    c.bench_function("linux_parse_250_proc_maps", |b| {
        b.iter(|| parse_maps_bytes(black_box(maps_sample.as_bytes())));
    });

    let empty_pem: &[u8] = b"not a pem";
    c.bench_function("tls_parse_invalid_cert_fast_reject", |b| {
        b.iter(|| parse_cert_chain_bytes(black_box(empty_pem), "bench"));
    });
}

criterion_group!(benches, bench_needreload);
criterion_main!(benches);
