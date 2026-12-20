# AES-GCM-SST

AES-128 and AES-256 profiles from
[draft-mattsson-cfrg-aes-gcm-sst-21, §4.3](https://www.ietf.org/archive/id/draft-mattsson-cfrg-aes-gcm-sst-21.html#section-4.3).
The type suffix gives the tag size in bytes (6, 12 or 14). This draft can change.

## Sending and receiving records

Use a fresh uniformly random traffic key per direction and tag size, plus
an independent secret 12-byte salt shared by that direction's endpoints.
Keep one [`Sender`] and one [`Receiver`] for the life of the key. Never
restore stale state, fork a session or reuse its key after restart. Rekey
when either endpoint loses state or exhausts its budget. Protect and erase
your own copies of key material and plaintext.

```rust
use aes_gcm_sst::{Aes256GcmSst12, Error, Receiver, Sender};

// Supply independently generated secrets from the surrounding protocol.
fn example(key: &[u8; 32], salt: [u8; 12]) -> Result<(), Error> {
    let mut tx = Sender::new(Aes256GcmSst12::new(key), salt);
    let mut rx = Receiver::new(Aes256GcmSst12::new(key), salt);
    let mut data = *b"hello";
    let (seq, tag) = tx.seal(&mut data, b"header")?;
    // Transport seq, data and tag. The header must agree at both endpoints.
    rx.open(seq, &mut data, &tag, b"header")?;
    assert_eq!(&data, b"hello");
    Ok(())
}
# example(&[0; 32], [0; 12]).unwrap(); // Test inputs only.
```

The example record layer XORs the salt with a zero-extended big-endian
sequence number starting at zero. It allows reordering within 64 records.
This is a local protocol choice. It does not define a standard framing.
Opening an invalid record leaves the supplied bytes unchanged.

## Stateless API

Use the underlying AES types directly only if the surrounding protocol
enforces replay protection, unique deterministic nonces and per-key usage
limits. Never generate a random nonce for each message. Assign each key to
one tag size only. Clones share the same key and therefore the same budget.

The inherent methods use detached tags. Separate destinations need at least
the input length. Only the input-length prefix is written. RustCrypto's
combined format appends the tag immediately after the ciphertext. Reserve
enough space before calling `encrypt_in_place` and discard the buffer on
encryption failure. Authentication failure leaves ciphertext untouched.

Defaults support `no_std` without allocation. `alloc` adds RustCrypto's
allocating methods and `std` includes `alloc`. The `zeroize` feature remains
for compatibility. Cleanup of owned sensitive state is always enabled.
