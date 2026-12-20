//! Optional unidirectional record layer for a fresh key and a secret per-key salt.

use crate::{Error, Nonce, NonceSize};
use aead::{AeadInPlace, Tag};
use zeroize::Zeroizing;

pub(crate) trait Sealed {}

/// One of the six AES instances in draft-21, Table 1.
#[allow(private_bounds)]
pub trait Profile: Sealed + AeadInPlace<NonceSize = NonceSize> {
    /// Upper bound per record, in bytes.
    const MAX_PLAINTEXT: u64;
    /// Local sender policy. The draft requires the protocol to set this
    /// limit. Bound the product of invocation count and P_MAX by 2^54.
    const MAX_ENCRYPTIONS: u64 = (1u64 << 54) / Self::MAX_PLAINTEXT;
}

/// Maximum decryption invocations per AES key (section 4.3).
pub const D_MAX: u64 = 1 << 54;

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
    next: u64,
}

impl<A: Profile> Sender<A> {
    /// Use a fresh, uniformly random key and a separate secret salt.
    pub fn new(cipher: A, salt: Nonce) -> Self {
        Self {
            cipher,
            salt: Zeroizing::new(salt),
            next: 0,
        }
    }

    /// Encrypt a record and return its sequence number and detached tag.
    /// An unsuccessful encryption also consumes the sequence number.
    pub fn seal(&mut self, data: &mut [u8], ad: &[u8]) -> Result<(u64, Tag<A>), Error> {
        let seq = self.next;
        if seq >= A::MAX_ENCRYPTIONS {
            return Err(Error);
        }
        self.next = seq.checked_add(1).ok_or(Error)?;
        let n = nonce(&self.salt, seq);
        let tag = self
            .cipher
            .encrypt_in_place_detached((&*n).into(), ad, data)?;
        Ok((seq, tag))
    }
}

/// Receiver with a 64-record replay window. Keep one receiver per traffic
/// key. A lost window requires rekeying before further records are accepted.
pub struct Receiver<A> {
    cipher: A,
    salt: Zeroizing<Nonce>,
    highest: u64,
    seen: u64,
    remaining: u64,
}

impl<A: Profile> Receiver<A> {
    /// Use the key and salt agreed with the matching sender.
    pub fn new(cipher: A, salt: Nonce) -> Self {
        Self {
            cipher,
            salt: Zeroizing::new(salt),
            highest: 0,
            seen: 0,
            remaining: D_MAX,
        }
    }

    /// Authenticate and decrypt once. Reject stale or duplicate records
    /// before decryption. An invalid tag cannot advance the window.
    pub fn open(
        &mut self,
        seq: u64,
        data: &mut [u8],
        tag: &Tag<A>,
        ad: &[u8],
    ) -> Result<(), Error> {
        if seq >= A::MAX_ENCRYPTIONS {
            return Err(Error);
        }
        let (highest, seen) = if seq > self.highest {
            let delta = seq.abs_diff(self.highest);
            let bits = u32::try_from(delta)
                .ok()
                .and_then(|n| self.seen.checked_shl(n))
                .unwrap_or(0);
            (seq, bits | 1)
        } else {
            let offset = u32::try_from(self.highest.abs_diff(seq)).map_err(|_| Error)?;
            let bit = 1u64.checked_shl(offset).ok_or(Error)?;
            if self.seen & bit != 0 {
                return Err(Error);
            }
            (self.highest, self.seen | bit)
        };
        self.remaining = self.remaining.checked_sub(1).ok_or(Error)?;
        let n = nonce(&self.salt, seq);
        self.cipher
            .decrypt_in_place_detached((&*n).into(), ad, data, tag)?;
        self.highest = highest;
        self.seen = seen;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Aes128GcmSst6 as A;

    #[test]
    fn replay_window() {
        let mut tx = Sender::new(A::new(&[0; 16]), [9; 12]);
        let mut rx = Receiver::new(A::new(&[0; 16]), [9; 12]);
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
        assert!(rx.open(100, &mut two, &t2, b"header").is_err());
        assert_eq!(two, saved);
        rx.open(s2, &mut two, &t2, b"header").unwrap();
        assert_eq!(two, [1; 17]);
        let mut replay = saved;
        assert!(rx.open(s2, &mut replay, &t2, b"header").is_err());
        assert_eq!(replay, saved);
        assert!(rx.open(s1, &mut one, &t1, b"bad").is_err());
        rx.open(s1, &mut one, &t1, b"header").unwrap();
        tx.next = 64;
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        rx.open(seq, &mut [], &tag, &[]).unwrap();
        assert!(rx.open(s0, &mut zero, &t0, b"header").is_err());
        assert_eq!(rx.remaining, D_MAX.checked_sub(5).unwrap());
        tx.next = 200;
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        rx.open(seq, &mut [], &tag, &[]).unwrap();
        assert_eq!(rx.seen, 1);
    }

    #[test]
    fn invocation_limits() {
        let mut tx = Sender::new(A::new(&[0; 16]), [0; 12]);
        tx.next = A::MAX_ENCRYPTIONS.checked_sub(1).unwrap();
        let (seq, tag) = tx.seal(&mut [], &[]).unwrap();
        assert!(tx.seal(&mut [], &[]).is_err());
        let mut rx = Receiver::new(A::new(&[0; 16]), [0; 12]);
        rx.remaining = 1;
        assert!(rx.open(seq, &mut [], &tag, b"bad").is_err());
        assert!(rx.open(seq, &mut [], &tag, &[]).is_err());
        assert_eq!(rx.remaining, 0);
    }
}
