# GCM-SST

Rust implementation of the AES profiles in
[draft-mattsson-cfrg-aes-gcm-sst-21](https://www.ietf.org/archive/id/draft-mattsson-cfrg-aes-gcm-sst-21.html).
This is an experimental Internet-Draft implementation. Wire formats and limits
can change.

* [aes-gcm-sst](crates/aes-gcm-sst) provides the six AES profiles, RustCrypto
  bindings and optional per-direction record state. Start here for AES.
* [gcm-sst](crates/gcm-sst) provides a generic primitive for implementors.

Both libraries support Rust 1.89+, `no_std` and allocation-free use by default.
Run `cargo test --locked --workspace --all-features` for the vector, API and
record tests. CI runs library tests on x86-64, i686, AArch64 and big-endian
s390x. The two latter architectures use QEMU.

## Benchmarks

Run `cargo bench --locked --bench throughput` on the intended hardware.
Use `-- --test` for a smoke test. Record `rustc -Vv`, CPU model, target
features, Cargo.lock and build flags alongside any reported timings.
Each decryption sample receives a freshly prepared ciphertext and tag.
Previous measurements using an already decrypted buffer are incomparable.
