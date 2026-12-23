# AES-GCM-SST conformance target

This workspace tracks [draft-mattsson-cfrg-aes-gcm-sst-21](https://www.ietf.org/archive/id/draft-mattsson-cfrg-aes-gcm-sst-21.html),
dated July 6, 2026. Scope is AES with 12-byte nonces. Rijndael-256 and
protocol-specific key establishment and framing are outside this scope.

## Section 4.3 profiles

Each row applies independently to both 128-bit and 256-bit AES keys.
Lengths are in bytes. The suffix of the Rust type is the detached tag size.

| Tag | Maximum plaintext or detached ciphertext | Maximum associated data |
| ---: | ---: | ---: |
| 6 | 2^36 − 48 | 2^32 |
| 12 | 2^32 | 2^28 |
| 14 | 2^16 | 2^12 |

Combined ciphertext adds exactly the tag size. Rust slice limits still apply.

## Requirements and responsibility

| Draft | Implementation and verification |
| --- | --- |
| §§3.1–3.2 | Generic primitive validates generator length limits and bit-length conversions before initializing the generator, uses little-endian lengths, compares tags with `subtle` and verifies before writing plaintext. Keys derived per record, counter IVs, hash intermediates and expected tags use drop-based cleanup, and owned cipher/session types implement `ZeroizeOnDrop`. Third-party generators must clear their own state. |
| §3.3 | Detached methods and RustCrypto `AeadInOut` combined ciphertext followed by tag (`TagPosition::Postfix`). Profile tests compare both encodings. |
| §4.1 | AES input is `nonce || BE32(i)` via an internal full-range 32-bit big-endian counter flavor supporting `0..=u32::MAX` (`2^32` blocks) that cannot carry into the 12-byte nonce. Tests verify both endpoints and exhaustion right after `u32::MAX` without giant allocations. |
| §4.3 | All six instances check independent message and associated-data limits in both directions. |
| §§3.4, 4.3, 5 | The optional `session` feature (enabled by default) provides `Sender`, `Receiver`, `Policy`, and `SessionError`. Default policies cap sender invocations at `floor(2^54 / (P_MAX + 48))` (accounting for the 48-byte subkey prefix and 16-byte block padding), cap total receiver decryptions at `D_MAX = 2^54`, default 6-byte tag failed decryptions to `2^24` (hard cap `2^40`), and provide configurable protocol-specific limits and observable budget accounting. |
| §§3.2, 5.4 | The receiver checks exhaustion, input limits and its 64-record replay window before decryption and commits only authenticated records. Replays, stale packets, oversized inputs and exhausted budgets release no plaintext. |
| Caller obligations | Supply fresh uniformly random keys, one tag length and direction per key, and a shared secret salt per direction. Never use random nonces (including `aead::Generate`). Use one durable session per key or rekey after restart. Stateless users must implement equivalent nonce, replay and budget controls. |

Cleanup covers owned buffers and enabled backend drop implementations.
Rust cannot guarantee erasure of every compiler-generated copy or CPU register.

## Appendix A

The shared [fixtures](crates/gcm-sst/src/testdata/draft21.json) follow Appendix A
of the [archived text](https://www.ietf.org/archive/id/draft-mattsson-cfrg-aes-gcm-sst-21.txt)
in order (1a–1e, 2, 3a–3e, 4). Tests check all 12 published outputs,
length blocks and full tags. AES-128 with 14-byte tags and AES-256 with
6-byte tags have no direct vector in that appendix. Those combinations
are additionally checked by truncating the published full tags.

## Migration and updates

This revision removes the draft-era four- and eight-byte AES wrappers.
The 12- and 14-byte wrappers have new limits. Negotiate a common profile
and provision fresh keys before migrating. Custom generators implement
upfront `check_lengths` validation and one fallible stream operation.
The supplied `CtrGen<C>` adapter enforces a 16-byte minimum block size and
a full-range 32-bit big-endian counter internally. The former internal test
constants are replaced by a shared fixture runner.

The scheduled [revision check](.github/workflows/spec.yml) reports new
revisions or RFC publication. Before changing the pin, compare normative
requirements, update this table, replace fixtures from the archived text,
review wire compatibility, rerun all targets and record migration guidance.
