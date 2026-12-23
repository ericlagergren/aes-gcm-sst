//! Detached AES-GCM-SST throughput. Setup and buffer allocation are untimed.
#![allow(missing_docs, reason = "Criterion generates the benchmark entry point")]
#![allow(
    clippy::expect_used,
    reason = "a benchmark must abort on any failed operation"
)]
use core::{hint::black_box, time::Duration};

use aes_gcm_sst::{
    aead::{AeadInOut, Key, KeyInit, Nonce},
    Aes128GcmSst12, Aes128GcmSst14, Aes128GcmSst6, Aes256GcmSst12, Aes256GcmSst14, Aes256GcmSst6,
    NonceSize,
};
use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};

fn bench_alg<A: KeyInit + AeadInOut<NonceSize = NonceSize>>(c: &mut Criterion, name: &str) {
    let mut group = c.benchmark_group(name);
    let aead = A::new(&Key::<A>::default());
    let mut counter = 0u64;
    let mut input = |size| {
        counter = counter.checked_add(1).expect("benchmark counter exhausted");
        let mut nonce = Nonce::<A>::default();
        nonce
            .iter_mut()
            .zip(counter.to_le_bytes())
            .for_each(|(d, v)| *d = v);
        (nonce, vec![0; size])
    };
    for size in [64, 576, 1448, 4096, 8192, 16384] {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(BenchmarkId::new("encrypt", size), |b| {
            b.iter_batched_ref(
                || input(size),
                |(nonce, data)| {
                    black_box(&aead)
                        .encrypt_inout_detached(nonce, &[], data.as_mut_slice().into())
                        .expect("encrypt")
                },
                BatchSize::LargeInput,
            );
        });
        group.bench_function(BenchmarkId::new("decrypt", size), |b| {
            b.iter_batched_ref(
                || {
                    let (nonce, mut data) = input(size);
                    let tag = aead
                        .encrypt_inout_detached(&nonce, &[], data.as_mut_slice().into())
                        .expect("prepare ciphertext");
                    (nonce, data, tag)
                },
                |(nonce, data, tag)| {
                    black_box(&aead)
                        .decrypt_inout_detached(nonce, &[], data.as_mut_slice().into(), tag)
                        .expect("decrypt");
                    black_box(data);
                },
                BatchSize::LargeInput,
            );
        });
    }
}

fn bench_throughput(c: &mut Criterion) {
    bench_alg::<Aes128GcmSst6>(c, "AES-128-GCM-SST-6");
    bench_alg::<Aes128GcmSst12>(c, "AES-128-GCM-SST-12");
    bench_alg::<Aes128GcmSst14>(c, "AES-128-GCM-SST-14");
    bench_alg::<Aes256GcmSst6>(c, "AES-256-GCM-SST-6");
    bench_alg::<Aes256GcmSst12>(c, "AES-256-GCM-SST-12");
    bench_alg::<Aes256GcmSst14>(c, "AES-256-GCM-SST-14");
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_secs(1));
    targets = bench_throughput,
}
criterion_main!(benches);
