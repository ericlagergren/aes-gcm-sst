# GCM-SST

Low-level 12-byte-nonce primitive for
[draft-mattsson-cfrg-aes-gcm-sst-21](https://www.ietf.org/archive/id/draft-mattsson-cfrg-aes-gcm-sst-21.html).
For the six AES instances and optional record handling use the companion
`aes-gcm-sst` crate.

[`GcmSst`] takes a [`Generator`] and a compile-time tag length in bytes.
Generic tag lengths 4 through 16 support testing and custom protocols.
They do not all correspond to defined AES profiles. Each protocol must
validate input and invocation limits, reserve enough counter space for the
first 48 bytes, enforce deterministic nonce uniqueness and replay protection,
and restrict every uniformly random key to one tag length. Never use random
nonces (including `aead::Generate`). Use separate traffic keys per direction
and change keys before losing sequence state.

Both encryption and decryption validate input lengths via
[`Generator::check_lengths`] before initializing a keystream. The detached
methods preserve the destination on authentication failure. A custom
[`Keystream`] must check for exhaustion before writing to the output and clear
its internal sensitive state on drop. The supplied RustCrypto `rust_crypto::CtrGen`
adapter requires a block size of at least 16 bytes, uses a full-range 32-bit
big-endian counter (`0..=u32::MAX`) that never carries into the 12-byte nonce,
enforces its `2^32`-block capacity internally, and clears its IV and buffer
state on drop.

The default build requires neither allocation nor `std`. Enable `rust-crypto`
for the RustCrypto adapter, `alloc` for allocation support or `std` for
standard library integration. The internal `testing` feature loads draft
fixtures. The `zeroize` feature is retained for compatibility and sensitive
buffer cleanup is unconditional.

Invalid tag sizes are rejected at compile time during construction. For example,
a 3-byte tag cannot be constructed:

```compile_fail
use gcm_sst::{GcmSst, Generator};
fn invalid<G: Generator>(generator: G) {
    let _cipher = GcmSst::<G, 3>::new(generator);
}
```
