//! Optional unidirectional record layer for a fresh key and a secret per-key salt.

use core::{error, fmt};

use crate::{Error, Nonce, NonceSize};
use aead::{AeadInOut, Tag};
use inout::InOutBuf;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(crate) trait Sealed {}

/// One of the six AES instances in draft-21, Table 1.
#[allow(private_bounds)]
pub trait Profile: Sealed + AeadInOut<NonceSize = NonceSize> + ZeroizeOnDrop {
    /// Upper bound per record plaintext or detached ciphertext, in bytes.
    const MAX_PLAINTEXT: u64;
    /// Upper bound per record associated data, in bytes.
    const MAX_AD: u64;
    /// Default failed-authentication cap for this profile.
    ///
    /// For 6-byte (48-bit) tag profiles this defaults to `2^24` (forgery
    /// probability `<= 2^-24`); for 12- and 14-byte profiles it equals `D_MAX`.
    const DEFAULT_MAX_FAILED_DECRYPTIONS: u64;
    /// Maximum allowed failed-authentication cap for this profile.
    ///
    /// Strictly below `2^48` (`2^40`) for 6-byte tag profiles and `D_MAX` for
    /// 12- and 14-byte tag profiles.
    const MAX_FAILED_DECRYPTIONS: u64;
    /// Default local sender policy. Bounds total AES-CTR keystream volume
    /// (including the 48-byte per-record subkey prefix) by `2^54` bytes.
    const MAX_ENCRYPTIONS: u64 = (1u64 << 54) / (Self::MAX_PLAINTEXT + 48);
}

/// Maximum decryption invocations per AES key (section 4.3).
pub const D_MAX: u64 = 1 << 54;

/// Maximum per-key encrypted volume enforced by [`Policy`] (2^54 bytes).
const MAX_VOLUME_BYTES: u128 = 1u128 << 54;

/// Errors returned by [`Sender`] and [`Receiver`].
///
/// # Security
///
/// Variant distinctions (such as `ReplayOrStale` vs `AuthenticationFailed`)
/// are intended for local diagnostics and rekeying logic. Applications should
/// not reflect these distinctions back to untrusted network peers.
#[derive(Copy, Clone, Debug, Hash, Eq, PartialEq)]
pub enum SessionError {
    /// The plaintext, ciphertext, or associated data exceeded the active
    /// policy or profile limits. No sequence number or budget was consumed.
    InputTooLong,
    /// The per-key encryption, decryption, or failed-authentication budget
    /// has been exhausted. The caller must rekey before continuing.
    BudgetExhausted,
    /// The sequence number is duplicate, outside the 64-record replay window,
    /// or at or above the configured encryption limit.
    ReplayOrStale,
    /// Underlying AEAD encryption failed.
    EncryptionFailed,
    /// Tag verification or underlying AEAD decryption failed.
    AuthenticationFailed,
}

impl error::Error for SessionError {}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong => write!(f, "record input exceeds session policy or profile limit"),
            Self::BudgetExhausted => write!(f, "session key budget exhausted; rekey required"),
            Self::ReplayOrStale => write!(f, "replayed, stale, or out-of-range sequence number"),
            Self::EncryptionFailed => write!(f, "record encryption failed"),
            Self::AuthenticationFailed => write!(f, "record authentication failed"),
        }
    }
}

/// Usage limits for a [`Sender`] or [`Receiver`] session.
///
/// Every limit is validated against the selected [`Profile`] and draft-21 §4.3
/// (`D_MAX = 2^54`) when constructing a session. Unless explicitly overridden
/// with [`Policy::with_max_failed_decryptions`], the failed-authentication cap
/// defaults to `min(A::DEFAULT_MAX_FAILED_DECRYPTIONS, max_decryptions)` (which
/// is `2^24` for 6-byte tag profiles and `max_decryptions` for 12- and 14-byte
/// profiles). Zero budgets (`0`) for encryptions, decryptions, or failed
/// decryptions are rejected at construction; set `max_failed_decryptions` to
/// `1` to exhaust the receiver upon the first authentication failure.
#[derive(Copy, Clone, Debug, Hash, Eq, PartialEq)]
pub struct Policy {
    max_plaintext: u64,
    max_ad: u64,
    max_encryptions: u64,
    max_decryptions: u64,
    default_max_failed: u64,
    max_failed_decryptions: Option<u64>,
}

impl Policy {
    /// Returns the default draft-compliant policy for profile `A`.
    #[must_use]
    pub const fn for_profile<A: Profile>() -> Self {
        Self {
            max_plaintext: A::MAX_PLAINTEXT,
            max_ad: A::MAX_AD,
            max_encryptions: A::MAX_ENCRYPTIONS,
            max_decryptions: D_MAX,
            default_max_failed: A::DEFAULT_MAX_FAILED_DECRYPTIONS,
            max_failed_decryptions: None,
        }
    }

    /// Maximum plaintext or detached ciphertext length per record, in bytes.
    #[must_use]
    pub const fn max_plaintext(&self) -> u64 {
        self.max_plaintext
    }

    /// Maximum associated data length per record, in bytes.
    #[must_use]
    pub const fn max_ad(&self) -> u64 {
        self.max_ad
    }

    /// Maximum encryption invocations (and accepted sequence numbers) per key.
    #[must_use]
    pub const fn max_encryptions(&self) -> u64 {
        self.max_encryptions
    }

    /// Maximum total decryption attempts (including failures) per key.
    #[must_use]
    pub const fn max_decryptions(&self) -> u64 {
        self.max_decryptions
    }

    /// Maximum failed decryption attempts per key. Defaults to
    /// `min(A::DEFAULT_MAX_FAILED_DECRYPTIONS, max_decryptions)` unless
    /// overridden with [`Policy::with_max_failed_decryptions`].
    #[must_use]
    pub const fn max_failed_decryptions(&self) -> u64 {
        match self.max_failed_decryptions {
            Some(limit) => limit,
            None => {
                if self.default_max_failed < self.max_decryptions {
                    self.default_max_failed
                } else {
                    self.max_decryptions
                }
            }
        }
    }

    /// Sets the maximum plaintext or detached ciphertext length per record.
    #[must_use]
    pub const fn with_max_plaintext(mut self, max_plaintext: u64) -> Self {
        self.max_plaintext = max_plaintext;
        self
    }

    /// Sets the maximum associated data length per record.
    #[must_use]
    pub const fn with_max_ad(mut self, max_ad: u64) -> Self {
        self.max_ad = max_ad;
        self
    }

    /// Sets the maximum number of encryptions (and accepted sequence numbers) per key.
    /// Must be non-zero.
    #[must_use]
    pub const fn with_max_encryptions(mut self, max_encryptions: u64) -> Self {
        self.max_encryptions = max_encryptions;
        self
    }

    /// Sets the maximum total number of decryption attempts per key.
    /// Must be non-zero.
    #[must_use]
    pub const fn with_max_decryptions(mut self, max_decryptions: u64) -> Self {
        self.max_decryptions = max_decryptions;
        self
    }

    /// Sets the maximum number of failed authentication attempts per key.
    /// Must be non-zero and at most `min(A::MAX_FAILED_DECRYPTIONS, max_decryptions)`;
    /// `1` exhausts the receiver upon the first failed authentication.
    #[must_use]
    pub const fn with_max_failed_decryptions(mut self, max_failed_decryptions: u64) -> Self {
        self.max_failed_decryptions = Some(max_failed_decryptions);
        self
    }

    fn validate<A: Profile>(&self) -> Result<(), Error> {
        let max_failed = self.max_failed_decryptions();
        if self.max_encryptions == 0
            || self.max_decryptions == 0
            || max_failed == 0
            || self.max_plaintext > A::MAX_PLAINTEXT
            || self.max_ad > A::MAX_AD
            || self.max_decryptions > D_MAX
            || max_failed > self.max_decryptions
            || max_failed > A::MAX_FAILED_DECRYPTIONS
            || self.max_encryptions > D_MAX
        {
            return Err(Error);
        }
        // Every record uses 3 AES subkey blocks (48 bytes) plus ceil(P / 16) payload blocks.
        let payload_bytes = self
            .max_plaintext
            .checked_next_multiple_of(16)
            .ok_or(Error)?;
        let effective_record = payload_bytes.checked_add(48).ok_or(Error)?;
        let total = u128::from(self.max_encryptions)
            .checked_mul(u128::from(effective_record))
            .ok_or(Error)?;
        if total > MAX_VOLUME_BYTES {
            return Err(Error);
        }
        Ok(())
    }

    fn check_lengths(&self, payload_len: usize, ad_len: usize) -> Result<(), SessionError> {
        if u64::try_from(payload_len).is_ok_and(|n| n <= self.max_plaintext)
            && u64::try_from(ad_len).is_ok_and(|n| n <= self.max_ad)
        {
            Ok(())
        } else {
            Err(SessionError::InputTooLong)
        }
    }
}

fn nonce(salt: &Nonce, sequence: u64) -> Zeroizing<Nonce> {
    let mut n = Zeroizing::new(*salt);
    for (byte, part) in n.iter_mut().skip(4).zip(sequence.to_be_bytes()) {
        *byte ^= part;
    }
    n
}

/// Sender for a single fresh traffic key. Rekey on restart or exhaustion.
/// Never create a second sender with the same key.
pub struct Sender<A> {
    cipher: A,
    salt: Zeroizing<Nonce>,
    policy: Policy,
    next: u64,
}

impl<A> fmt::Debug for Sender<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("policy", &self.policy)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl<A> Drop for Sender<A> {
    fn drop(&mut self) {
        self.next.zeroize();
    }
}

impl<A: ZeroizeOnDrop> ZeroizeOnDrop for Sender<A> {}

impl<A: Profile> Sender<A> {
    /// Use a fresh, uniformly random key and a separate secret salt with the
    /// default [`Policy`] for profile `A`.
    pub fn new(cipher: A, salt: &Nonce) -> Self {
        Self {
            cipher,
            salt: Zeroizing::new(*salt),
            policy: Policy::for_profile::<A>(),
            next: 0,
        }
    }

    /// Creates a sender with an explicit [`Policy`], validating all limits
    /// against profile `A` and draft-21 §4.3.
    pub fn with_policy(cipher: A, salt: &Nonce, policy: Policy) -> Result<Self, Error> {
        policy.validate::<A>()?;
        Ok(Self {
            cipher,
            salt: Zeroizing::new(*salt),
            policy,
            next: 0,
        })
    }

    /// Returns the active session [`Policy`].
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the next sequence number that will be assigned.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next
    }

    /// Returns the number of encryptions remaining under this key.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.policy.max_encryptions.saturating_sub(self.next)
    }

    /// Returns `true` if no encryptions remain under this key.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }

    /// Encrypt a record in place and return its sequence number and detached tag.
    ///
    /// Returns [`SessionError::BudgetExhausted`] if the key budget is already
    /// exhausted. Otherwise, inputs exceeding the configured length limits
    /// return [`SessionError::InputTooLong`] without consuming a sequence
    /// number. An error during encryption itself consumes the sequence number.
    pub fn seal(&mut self, data: &mut [u8], ad: &[u8]) -> Result<(u64, Tag<A>), SessionError> {
        self.seal_inout(data.into(), ad)
    }

    /// Encrypt a record across an [`InOutBuf`] and return its sequence number
    /// and detached tag.
    ///
    /// Returns [`SessionError::BudgetExhausted`] if the key budget is already
    /// exhausted. Otherwise, inputs exceeding the configured length limits
    /// return [`SessionError::InputTooLong`] without consuming a sequence
    /// number. An error during encryption itself consumes the sequence number.
    pub fn seal_inout(
        &mut self,
        buf: InOutBuf<'_, '_, u8>,
        ad: &[u8],
    ) -> Result<(u64, Tag<A>), SessionError> {
        if self.is_exhausted() {
            return Err(SessionError::BudgetExhausted);
        }
        self.policy.check_lengths(buf.len(), ad.len())?;
        let seq = self.next;
        self.next = seq.checked_add(1).ok_or(SessionError::BudgetExhausted)?;
        let n = nonce(&self.salt, seq);
        let tag = self
            .cipher
            .encrypt_inout_detached((&*n).into(), ad, buf)
            .map_err(|_| SessionError::EncryptionFailed)?;
        Ok((seq, tag))
    }
}

/// Receiver with a 64-record replay window. Keep one receiver per traffic
/// key. A lost window requires rekeying before further records are accepted.
pub struct Receiver<A> {
    cipher: A,
    salt: Zeroizing<Nonce>,
    policy: Policy,
    highest: u64,
    seen: u64,
    remaining_decryptions: u64,
    remaining_failed_decryptions: u64,
    failed_decryptions: u64,
}

impl<A> fmt::Debug for Receiver<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receiver")
            .field("policy", &self.policy)
            .field("highest", &self.highest)
            .field("remaining_decryptions", &self.remaining_decryptions)
            .field(
                "remaining_failed_decryptions",
                &self.remaining_failed_decryptions,
            )
            .field("failed_decryptions", &self.failed_decryptions)
            .finish_non_exhaustive()
    }
}

impl<A> Drop for Receiver<A> {
    fn drop(&mut self) {
        self.highest.zeroize();
        self.seen.zeroize();
        self.remaining_decryptions.zeroize();
        self.remaining_failed_decryptions.zeroize();
        self.failed_decryptions.zeroize();
    }
}

impl<A: ZeroizeOnDrop> ZeroizeOnDrop for Receiver<A> {}

impl<A: Profile> Receiver<A> {
    /// Use the key and salt agreed with the matching sender and the default
    /// [`Policy`] for profile `A`.
    pub fn new(cipher: A, salt: &Nonce) -> Self {
        let policy = Policy::for_profile::<A>();
        Self {
            cipher,
            salt: Zeroizing::new(*salt),
            policy,
            highest: 0,
            seen: 0,
            remaining_decryptions: policy.max_decryptions(),
            remaining_failed_decryptions: policy.max_failed_decryptions(),
            failed_decryptions: 0,
        }
    }

    /// Creates a receiver with an explicit [`Policy`], validating all limits
    /// against profile `A` and draft-21 §4.3.
    pub fn with_policy(cipher: A, salt: &Nonce, policy: Policy) -> Result<Self, Error> {
        policy.validate::<A>()?;
        Ok(Self {
            cipher,
            salt: Zeroizing::new(*salt),
            policy,
            highest: 0,
            seen: 0,
            remaining_decryptions: policy.max_decryptions(),
            remaining_failed_decryptions: policy.max_failed_decryptions(),
            failed_decryptions: 0,
        })
    }

    /// Returns the active session [`Policy`].
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the number of total decryption attempts remaining under this key.
    #[must_use]
    pub const fn remaining_decryptions(&self) -> u64 {
        self.remaining_decryptions
    }

    /// Returns the number of failed authentication attempts remaining before
    /// the key is considered exhausted.
    #[must_use]
    pub const fn remaining_failed_decryptions(&self) -> u64 {
        self.remaining_failed_decryptions
    }

    /// Returns the number of failed authentication attempts observed so far.
    #[must_use]
    pub const fn failed_decryptions(&self) -> u64 {
        self.failed_decryptions
    }

    /// Returns `true` if either the total decryption budget or the
    /// failed-authentication budget has been exhausted.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.remaining_decryptions == 0 || self.remaining_failed_decryptions == 0
    }

    /// Authenticate and decrypt once in place. Reject exhausted budgets,
    /// oversized inputs, and stale or duplicate records before decryption.
    /// An invalid tag cannot advance the replay window.
    pub fn open(
        &mut self,
        seq: u64,
        data: &mut [u8],
        tag: &Tag<A>,
        ad: &[u8],
    ) -> Result<(), SessionError> {
        self.open_inout(seq, data.into(), tag, ad)
    }

    /// Authenticate and decrypt once across an [`InOutBuf`]. Reject exhausted
    /// budgets, oversized inputs, and stale or duplicate records before
    /// decryption. An invalid tag cannot advance the replay window or modify
    /// the output buffer.
    pub fn open_inout(
        &mut self,
        seq: u64,
        buf: InOutBuf<'_, '_, u8>,
        tag: &Tag<A>,
        ad: &[u8],
    ) -> Result<(), SessionError> {
        if self.is_exhausted() {
            return Err(SessionError::BudgetExhausted);
        }
        self.policy.check_lengths(buf.len(), ad.len())?;
        if seq >= self.policy.max_encryptions {
            return Err(SessionError::ReplayOrStale);
        }
        let (highest, seen) = if seq > self.highest {
            let delta = seq.abs_diff(self.highest);
            let bits = u32::try_from(delta)
                .ok()
                .and_then(|n| self.seen.checked_shl(n))
                .unwrap_or(0);
            (seq, bits | 1)
        } else {
            let offset = u32::try_from(self.highest.abs_diff(seq))
                .map_err(|_| SessionError::ReplayOrStale)?;
            let bit = 1u64
                .checked_shl(offset)
                .ok_or(SessionError::ReplayOrStale)?;
            if self.seen & bit != 0 {
                return Err(SessionError::ReplayOrStale);
            }
            (self.highest, self.seen | bit)
        };
        self.remaining_decryptions = self
            .remaining_decryptions
            .checked_sub(1)
            .ok_or(SessionError::BudgetExhausted)?;
        let n = nonce(&self.salt, seq);
        if self
            .cipher
            .decrypt_inout_detached((&*n).into(), ad, buf, tag)
            .is_err()
        {
            self.remaining_failed_decryptions = self.remaining_failed_decryptions.saturating_sub(1);
            self.failed_decryptions = self.failed_decryptions.saturating_add(1);
            return Err(SessionError::AuthenticationFailed);
        }
        self.highest = highest;
        self.seen = seen;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Aes128GcmSst12, Aes128GcmSst14, Aes128GcmSst6 as A};

    #[test]
    fn replay_window() {
        let mut tx = Sender::new(A::new(&[0; 16]), &[9; 12]);
        let mut rx = Receiver::new(A::new(&[0; 16]), &[9; 12]);
        let mut send = || {
            let mut buf = [1; 17];
            let (seq, tag) = tx.seal(&mut buf, b"header").unwrap();
            (seq, buf, tag)
        };
        let (s0, mut zero, t0) = send();
        let (s1, mut one, t1) = send();
        let (s2, mut two, t2) = send();
        assert_eq!((s0, s1, s2), (0, 1, 2));
        let saved = two;
        assert_eq!(
            rx.open(100, &mut two, &t2, b"header"),
            Err(SessionError::AuthenticationFailed)
        );
        assert_eq!(two, saved);
        assert_eq!(rx.failed_decryptions(), 1);
        rx.open(s2, &mut two, &t2, b"header").unwrap();
        assert_eq!(two, [1; 17]);
        let mut replay = saved;
        assert_eq!(
            rx.open(s2, &mut replay, &t2, b"header"),
            Err(SessionError::ReplayOrStale)
        );
        assert_eq!(replay, saved);
        assert_eq!(
            rx.open(s1, &mut one, &t1, b"bad"),
            Err(SessionError::AuthenticationFailed)
        );
        assert_eq!(rx.failed_decryptions(), 2);
        rx.open(s1, &mut one, &t1, b"header").unwrap();
        tx.next = 64;
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        rx.open(seq, &mut [], &tag, &[]).unwrap();
        assert_eq!(
            rx.open(s0, &mut zero, &t0, b"header"),
            Err(SessionError::ReplayOrStale)
        );
        assert_eq!(rx.remaining_decryptions(), D_MAX.checked_sub(5).unwrap());
        tx.next = 200;
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        rx.open(seq, &mut [], &tag, &[]).unwrap();
        assert_eq!(rx.seen, 1);
    }

    #[test]
    fn replay_window_edge_cases() {
        let key = [0x11; 16];
        let salt = [0x22; 12];

        // Immediate replay of seq = 0 does not consume decryption budgets.
        let mut tx = Sender::new(A::new(&key), &salt);
        let mut rx = Receiver::new(A::new(&key), &salt);
        let mut p0 = *b"zero";
        let (s0, t0) = tx.seal(&mut p0, &[]).unwrap();
        let saved0 = p0;
        rx.open(s0, &mut p0, &t0, &[]).unwrap();
        let rem_d = rx.remaining_decryptions();
        let rem_f = rx.remaining_failed_decryptions();
        let mut dup0 = saved0;
        assert_eq!(
            rx.open(0, &mut dup0, &t0, &[]),
            Err(SessionError::ReplayOrStale)
        );
        assert_eq!(rx.remaining_decryptions(), rem_d);
        assert_eq!(rx.remaining_failed_decryptions(), rem_f);

        // seq = 0 then seq = 63 (delta = 63): bit 63 is preserved, so seq = 0 is still a replay.
        tx.next = 63;
        let mut p63 = *b"sixty3";
        let (s63, t63) = tx.seal(&mut p63, &[]).unwrap();
        let saved63 = p63;
        rx.open(s63, &mut p63, &t63, &[]).unwrap();
        assert_eq!(
            rx.open(0, &mut dup0, &t0, &[]),
            Err(SessionError::ReplayOrStale)
        );

        // First packet seq = 63 followed by seq = 0 (offset = 63) is accepted once, then replayed.
        let mut rx2 = Receiver::new(A::new(&key), &salt);
        let mut p63_b = saved63;
        rx2.open(63, &mut p63_b, &t63, &[]).unwrap();
        let mut p0_b = saved0;
        rx2.open(0, &mut p0_b, &t0, &[]).unwrap();
        assert_eq!(&p0_b, b"zero");
        let mut p0_c = saved0;
        assert_eq!(
            rx2.open(0, &mut p0_c, &t0, &[]),
            Err(SessionError::ReplayOrStale)
        );

        // delta > u32::MAX and seq == max_encryptions - 1 vs max_encryptions.
        let wide = Policy::for_profile::<A>()
            .with_max_plaintext(128)
            .with_max_encryptions(1u64 << 40);
        let mut tx_w = Sender::with_policy(A::new(&key), &salt, wide).unwrap();
        let mut rx_w = Receiver::with_policy(A::new(&key), &salt, wide).unwrap();
        let (s_first, t_first) = tx_w.seal(&mut [], &[]).unwrap();
        rx_w.open(s_first, &mut [], &t_first, &[]).unwrap();
        tx_w.next = (1u64 << 40).checked_sub(1).unwrap();
        let (s_last, t_last) = tx_w.seal(&mut [], &[]).unwrap();
        assert_eq!(s_last, (1u64 << 40).checked_sub(1).unwrap());
        rx_w.open(s_last, &mut [], &t_last, &[]).unwrap();
        assert_eq!(rx_w.seen, 1);
        assert_eq!(
            rx_w.open(1u64 << 40, &mut [], &t_last, &[]),
            Err(SessionError::ReplayOrStale)
        );

        // Exhausting remaining_decryptions via valid records.
        let two = Policy::for_profile::<A>().with_max_decryptions(2);
        let mut tx2 = Sender::with_policy(A::new(&key), &salt, two).unwrap();
        let mut rx3 = Receiver::with_policy(A::new(&key), &salt, two).unwrap();
        for _ in 0..2 {
            let (s, t) = tx2.seal(&mut [], &[]).unwrap();
            rx3.open(s, &mut [], &t, &[]).unwrap();
        }
        assert!(rx3.is_exhausted());
        let (s_extra, t_extra) = tx2.seal(&mut [], &[]).unwrap();
        assert_eq!(
            rx3.open(s_extra, &mut [], &t_extra, &[]),
            Err(SessionError::BudgetExhausted)
        );
    }

    #[test]
    fn detached_inout_leaves_dst_untouched_on_errors() {
        let key = [0x55; 16];
        let salt = [0x66; 12];
        let policy = Policy::for_profile::<Aes128GcmSst14>()
            .with_max_plaintext(4)
            .with_max_decryptions(2)
            .with_max_failed_decryptions(1);
        let mut tx = Sender::with_policy(Aes128GcmSst14::new(&key), &salt, policy).unwrap();
        let mut rx = Receiver::with_policy(Aes128GcmSst14::new(&key), &salt, policy).unwrap();

        let src = *b"abcd";
        let mut ct = [0u8; 4];
        let (seq, tag) = tx
            .seal_inout(InOutBuf::new(&src, &mut ct).unwrap(), b"ad")
            .unwrap();

        // InputTooLong leaves dst untouched.
        let big_src = [0x11u8; 5];
        let mut big_dst = [0xEEu8; 5];
        assert_eq!(
            tx.seal_inout(InOutBuf::new(&big_src, &mut big_dst).unwrap(), b"ad"),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(big_dst, [0xEEu8; 5]);
        assert_eq!(
            rx.open_inout(
                seq,
                InOutBuf::new(&big_src, &mut big_dst).unwrap(),
                &tag,
                b"ad"
            ),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(big_dst, [0xEEu8; 5]);

        // Valid open_inout writes plaintext to separate dst.
        let mut pt = [0xEEu8; 4];
        rx.open_inout(seq, InOutBuf::new(&ct, &mut pt).unwrap(), &tag, b"ad")
            .unwrap();
        assert_eq!(pt, src);

        // ReplayOrStale leaves dst untouched.
        let mut dst = [0xEEu8; 4];
        assert_eq!(
            rx.open_inout(seq, InOutBuf::new(&ct, &mut dst).unwrap(), &tag, b"ad"),
            Err(SessionError::ReplayOrStale)
        );
        assert_eq!(dst, [0xEEu8; 4]);

        // AuthenticationFailed leaves dst untouched and exhausts failure budget (1).
        let (seq2, tag2) = tx
            .seal_inout(InOutBuf::new(&src, &mut ct).unwrap(), b"ad")
            .unwrap();
        let mut bad_tag = tag2;
        *bad_tag.first_mut().unwrap() ^= 1;
        assert_eq!(
            rx.open_inout(seq2, InOutBuf::new(&ct, &mut dst).unwrap(), &bad_tag, b"ad"),
            Err(SessionError::AuthenticationFailed)
        );
        assert_eq!(dst, [0xEEu8; 4]);

        // BudgetExhausted leaves dst untouched even for valid tag.
        assert_eq!(
            rx.open_inout(seq2, InOutBuf::new(&ct, &mut dst).unwrap(), &tag2, b"ad"),
            Err(SessionError::BudgetExhausted)
        );
        assert_eq!(dst, [0xEEu8; 4]);
    }

    #[test]
    fn invocation_and_failure_limits() {
        let mut tx = Sender::new(A::new(&[0; 16]), &[0; 12]);
        tx.next = A::MAX_ENCRYPTIONS.checked_sub(1).unwrap();
        assert_eq!(tx.remaining(), 1);
        assert!(!tx.is_exhausted());
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        assert!(tx.is_exhausted());
        assert_eq!(tx.seal(&mut [], &[]), Err(SessionError::BudgetExhausted));

        let policy = Policy::for_profile::<A>()
            .with_max_decryptions(10)
            .with_max_failed_decryptions(1);
        let mut rx = Receiver::with_policy(A::new(&[0; 16]), &[0; 12], policy).unwrap();
        assert_eq!(
            rx.open(seq, &mut [], &tag, b"bad"),
            Err(SessionError::AuthenticationFailed)
        );
        assert!(rx.is_exhausted());
        assert_eq!(rx.remaining_failed_decryptions(), 0);
        assert_eq!(rx.failed_decryptions(), 1);
        assert_eq!(rx.remaining_decryptions(), 9);
        assert_eq!(
            rx.open(seq, &mut [], &tag, &[]),
            Err(SessionError::BudgetExhausted)
        );
    }

    #[test]
    fn input_too_long_does_not_consume_budget_or_sequence() {
        let policy = Policy::for_profile::<Aes128GcmSst14>()
            .with_max_plaintext(4)
            .with_max_ad(2);
        let mut tx = Sender::with_policy(Aes128GcmSst14::new(&[1; 16]), &[2; 12], policy).unwrap();
        let mut rx =
            Receiver::with_policy(Aes128GcmSst14::new(&[1; 16]), &[2; 12], policy).unwrap();

        let mut oversized = [0u8; 5];
        assert_eq!(
            tx.seal(&mut oversized, &[]),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(tx.next_seq(), 0);
        assert_eq!(
            tx.seal(&mut [0u8; 4], &[0u8; 3]),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(tx.next_seq(), 0);

        let mut ok = [9u8; 4];
        let (seq, tag) = tx.seal(&mut ok, b"ad").unwrap();
        assert_eq!(seq, 0);
        assert_eq!(tx.next_seq(), 1);

        assert_eq!(
            rx.open(seq, &mut oversized, &tag, b"ad"),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(
            rx.open(seq, &mut ok, &tag, b"too-long"),
            Err(SessionError::InputTooLong)
        );
        assert_eq!(rx.remaining_decryptions(), D_MAX);
        assert_eq!(rx.failed_decryptions(), 0);

        rx.open(seq, &mut ok, &tag, b"ad").unwrap();
        assert_eq!(ok, [9u8; 4]);
    }

    #[test]
    fn custom_policy_validation_and_small_packet_profile() {
        // 6-byte tag profile defaults to 2^24 failed decryptions and caps at 2^40.
        let default6 = Policy::for_profile::<A>();
        assert_eq!(default6.max_failed_decryptions(), 1u64 << 24);
        assert_eq!(
            Policy::for_profile::<Aes128GcmSst12>().max_failed_decryptions(),
            D_MAX
        );
        assert!(Receiver::with_policy(
            A::new(&[0; 16]),
            &[0; 12],
            default6.with_max_failed_decryptions(1u64 << 40),
        )
        .is_ok());
        assert!(Receiver::with_policy(
            A::new(&[0; 16]),
            &[0; 12],
            default6.with_max_failed_decryptions((1u64 << 40).checked_add(1).unwrap()),
        )
        .is_err());

        // Small-packet policy allows far more than 2^18 records under 6-byte tags.
        let small = Policy::for_profile::<A>()
            .with_max_plaintext(2048)
            .with_max_encryptions(1u64 << 40)
            .with_max_failed_decryptions(1u64 << 24);
        assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], small).is_ok());
        assert!(Receiver::with_policy(A::new(&[0; 16]), &[0; 12], small).is_ok());

        // Exact volume boundary (48 + ceil(max_plaintext / 16) * 16 bytes per record).
        for (p, effective) in [(0u64, 48u64), (16, 64), (47, 96), (48, 96), (49, 112)] {
            let max_e = (1u64 << 54).checked_div(effective).unwrap();
            let ok = Policy::for_profile::<A>()
                .with_max_plaintext(p)
                .with_max_encryptions(max_e);
            assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], ok).is_ok());
            let over = ok.with_max_encryptions(max_e.checked_add(1).unwrap());
            assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], over).is_err());
        }

        // Default profiles all pass validate (including 12- and 14-byte subkey accounting).
        assert!(Sender::with_policy(
            Aes128GcmSst12::new(&[0; 16]),
            &[0; 12],
            Policy::for_profile::<Aes128GcmSst12>(),
        )
        .is_ok());
        assert!(Sender::with_policy(
            Aes128GcmSst14::new(&[0; 16]),
            &[0; 12],
            Policy::for_profile::<Aes128GcmSst14>(),
        )
        .is_ok());

        // Exceeding profile P_MAX, A_MAX, D_MAX, failure > total, or 2^54 volume is rejected.
        let bad_p = Policy::for_profile::<Aes128GcmSst14>().with_max_plaintext((1 << 16) + 1);
        assert!(Sender::with_policy(Aes128GcmSst14::new(&[0; 16]), &[0; 12], bad_p).is_err());

        let bad_a = Policy::for_profile::<Aes128GcmSst14>().with_max_ad((1 << 12) + 1);
        assert!(Sender::with_policy(Aes128GcmSst14::new(&[0; 16]), &[0; 12], bad_a).is_err());

        let bad_d = Policy::for_profile::<A>().with_max_decryptions(D_MAX + 1);
        assert!(Receiver::with_policy(A::new(&[0; 16]), &[0; 12], bad_d).is_err());

        let bad_e = Policy::for_profile::<A>()
            .with_max_plaintext(0)
            .with_max_encryptions(D_MAX + 1);
        assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], bad_e).is_err());

        let bad_f = Policy::for_profile::<A>()
            .with_max_decryptions(10)
            .with_max_failed_decryptions(11);
        assert!(Receiver::with_policy(A::new(&[0; 16]), &[0; 12], bad_f).is_err());

        let bad_vol = Policy::for_profile::<A>().with_max_encryptions(A::MAX_ENCRYPTIONS + 1);
        assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], bad_vol).is_err());

        // Lowering max_decryptions independently clamps default max_failed_decryptions.
        let lowered = Policy::for_profile::<A>().with_max_decryptions(10);
        assert_eq!(lowered.max_failed_decryptions(), 10);
        let rx_low = Receiver::with_policy(A::new(&[0; 16]), &[0; 12], lowered).unwrap();
        assert_eq!(rx_low.remaining_decryptions(), 10);
        assert_eq!(rx_low.remaining_failed_decryptions(), 10);
        assert!(!rx_low.is_exhausted());

        // Zero invocation or failure budgets are rejected at construction.
        let zero_e = Policy::for_profile::<A>().with_max_encryptions(0);
        assert!(Sender::with_policy(A::new(&[0; 16]), &[0; 12], zero_e).is_err());
        let zero_d = Policy::for_profile::<A>().with_max_decryptions(0);
        assert!(Receiver::with_policy(A::new(&[0; 16]), &[0; 12], zero_d).is_err());
        let zero_f = Policy::for_profile::<A>().with_max_failed_decryptions(0);
        assert!(Receiver::with_policy(A::new(&[0; 16]), &[0; 12], zero_f).is_err());

        // Exhaustion takes precedence over InputTooLong on both Sender and Receiver.
        let tight = Policy::for_profile::<Aes128GcmSst14>()
            .with_max_plaintext(2)
            .with_max_encryptions(1)
            .with_max_decryptions(1);
        let mut tx_tight =
            Sender::with_policy(Aes128GcmSst14::new(&[0; 16]), &[0; 12], tight).unwrap();
        let mut rx_tight =
            Receiver::with_policy(Aes128GcmSst14::new(&[0; 16]), &[0; 12], tight).unwrap();
        let mut msg = [1u8; 2];
        let (seq, tag) = tx_tight.seal(&mut msg, &[]).unwrap();
        assert_eq!(
            tx_tight.seal(&mut [0u8; 3], &[]),
            Err(SessionError::BudgetExhausted)
        );
        rx_tight.open(seq, &mut msg, &tag, &[]).unwrap();
        assert_eq!(
            rx_tight.open(seq, &mut [0u8; 3], &tag, &[]),
            Err(SessionError::BudgetExhausted)
        );

        // Debug redacts key and salt; ZeroizeOnDrop is implemented.
        let tx = Sender::new(A::new(&[0xAB; 16]), &[0xCD; 12]);
        let rx = Receiver::new(A::new(&[0xAB; 16]), &[0xCD; 12]);
        let tx_dbg = format!("{tx:?}");
        let rx_dbg = format!("{rx:?}");
        assert!(!tx_dbg.contains("salt") && !tx_dbg.contains("205") && !tx_dbg.contains("171"));
        assert!(!rx_dbg.contains("salt") && !rx_dbg.contains("205") && !rx_dbg.contains("171"));

        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Sender<A>>();
        assert_zeroize_on_drop::<Receiver<A>>();
    }

    #[test]
    fn nonce_layout_at_seq_256() {
        let key = [0x42; 16];
        // Byte 10 is odd (0x1b) so XOR (0x1a), add (0x1c), and OR (0x1b) all differ.
        let salt = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1b, 0x1c,
        ];
        // Expected nonce for seq = 256 (0x0000_0000_0000_0100):
        // salt XOR (0^32 || BE64(256)) flips only byte 10 from 0x1b to 0x1a.
        let expected_nonce = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1c,
        ];
        let ad = b"header";
        let plaintext = *b"nonce layout check";

        let mut tx = Sender::new(A::new(&key), &salt);
        tx.next = 256;
        let mut ct = plaintext;
        let (seq, tag) = tx.seal(&mut ct, ad).unwrap();
        assert_eq!(seq, 256);

        // Independently verify Sender output against the stateless cipher and
        // hardcoded expected nonce without calling session::nonce or Receiver.
        let stateless = A::new(&key);
        let mut pt = ct;
        stateless
            .open_in_place(&expected_nonce, &mut pt, tag.as_ref(), ad)
            .unwrap();
        assert_eq!(pt, plaintext);

        // Independently seal with the hardcoded nonce and verify Receiver accepts it.
        let mut wire = plaintext;
        let wire_tag = stateless
            .seal_in_place(&expected_nonce, &mut wire, ad)
            .unwrap();
        assert_eq!(wire, ct);
        assert_eq!(wire_tag.as_slice(), tag.as_slice());

        let mut rx = Receiver::new(A::new(&key), &salt);
        rx.open(256, &mut wire, &wire_tag.into(), ad).unwrap();
        assert_eq!(wire, plaintext);
    }
}
