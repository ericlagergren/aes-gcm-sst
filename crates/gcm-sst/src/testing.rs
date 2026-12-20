//! Shared Appendix A fixtures for both crates. For tests only.
#![cfg(any(test, feature = "testing"))]
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "fail the test on invalid fixtures"
)]

use crate::rust_crypto::NonceSize;
use aead::{AeadInOut, KeyInit};
use serde::Deserialize;
use std::sync::LazyLock;
use typenum::Unsigned;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    #[serde(with = "hex::serde")]
    key: Vec<u8>,
    #[serde(with = "hex::serde")]
    nonce: Vec<u8>,
    #[serde(with = "hex::serde")]
    aad: Vec<u8>,
    #[serde(with = "hex::serde")]
    plaintext: Vec<u8>,
    #[serde(with = "hex::serde")]
    lengths: Vec<u8>,
    #[serde(with = "hex::serde")]
    full_tag: Vec<u8>,
    #[serde(with = "hex::serde")]
    tag: Vec<u8>,
    #[serde(with = "hex::serde")]
    ciphertext: Vec<u8>,
}

static CASES: LazyLock<[Case; 12]> = LazyLock::new(|| {
    serde_json::from_str(include_str!("testdata/draft21.json")).expect("draft-21 Appendix A")
});

/// Check every vector with the matching key size. Test additional tag
/// sizes against the published full tag, and count exact Appendix A cases.
///
/// # Panics
/// Panics if an operation or fixture differs from its expected result.
pub fn run_tests<A: KeyInit + AeadInOut<NonceSize = NonceSize>>() -> usize {
    let mut exact = 0usize;
    for (index, c) in CASES
        .iter()
        .enumerate()
        .filter(|(_, c)| c.key.len() == A::KeySize::USIZE)
    {
        assert_eq!(c.nonce.len(), crate::NONCE_SIZE);
        let nonce = c.nonce.as_slice().try_into().expect("nonce");
        let cipher = A::new_from_slice(&c.key).expect("AES key");
        assert_eq!(c.full_tag.len(), 16);
        assert_eq!(c.full_tag.get(..c.tag.len()), Some(c.tag.as_slice()));
        assert_eq!(
            crate::gcm::encode_lengths(c.ciphertext.len(), c.aad.len())
                .expect("lengths")
                .as_slice(),
            c.lengths
        );
        if A::TagSize::USIZE == c.tag.len() {
            exact = exact.checked_add(1).expect("case count");
        }
        let mut buf = c.plaintext.clone();
        let tag = cipher
            .encrypt_inout_detached(&nonce, &c.aad, buf.as_mut_slice().into())
            .expect("encrypt");
        assert_eq!(buf, c.ciphertext, "case {index}");
        assert_eq!(
            Some(tag.as_slice()),
            c.full_tag.get(..A::TagSize::USIZE),
            "case {index}"
        );
        cipher
            .decrypt_inout_detached(&nonce, &c.aad, buf.as_mut_slice().into(), &tag)
            .expect("decrypt");
        assert_eq!(buf, c.plaintext, "case {index}");
    }
    exact
}
