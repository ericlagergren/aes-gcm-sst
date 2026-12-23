//! RustCrypto bindings.
//!
//! [RustCrypto]: https://github.com/rustcrypto

#![cfg(any(test, feature = "rust-crypto"))]

use core::fmt;

use crate::{Error, GcmSst, Generator, Keystream, MaxTagSize, MinTagSize, Nonce, NONCE_SIZE};
pub use aead::array::ArraySize;
use aead::{array::Array, AeadCore, AeadInOut, TagPosition};
use cipher::{
    BlockCipherEncrypt, InnerIvInit, Iv, Key, KeyInit, KeySizeUser, StreamCipher, StreamCipherCore,
    StreamCipherCoreWrapper,
};
use ctr::{CtrCore, CtrFlavor};
use inout::InOutBuf;
use typenum::{
    generic_const_mappings::{Const, ToUInt, U},
    GrEq, IsGreaterOrEqual, IsLess, IsLessOrEqual, LeEq, NonZero, True, Unsigned, U12, U16, U256,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The size in octets of a GCM-SST nonce.
pub type NonceSize = U12;

impl From<Error> for aead::Error {
    #[inline]
    fn from(_: Error) -> Self {
        Self
    }
}

impl From<aead::Error> for Error {
    #[inline]
    fn from(_: aead::Error) -> Self {
        Self
    }
}

/// RustCrypto's checked, buffered adapter. Its zeroize feature is always enabled.
pub type KeystreamWrapper<T> = StreamCipherCoreWrapper<T>;

impl<T: StreamCipherCore + ZeroizeOnDrop> Keystream for KeystreamWrapper<T>
where
    T::BlockSize: IsLess<U256, Output = True> + NonZero,
{
    fn apply(&mut self, buf: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        self.try_apply_keystream_inout(buf).map_err(|_| Error)
    }
}

impl<G, const T: usize> KeySizeUser for GcmSst<G, T>
where
    G: KeySizeUser,
{
    type KeySize = G::KeySize;
}

impl<G, const T: usize> KeyInit for GcmSst<G, T>
where
    G: KeyInit,
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
{
    #[inline]
    fn new(key: &Key<Self>) -> Self {
        Self::new(G::new(key))
    }
}

/// Implements RustCrypto's [`AeadCore`].
///
/// # Security
///
/// GCM-SST **must not** be used with random nonces (draft-21 §5). Never
/// generate nonces for this type with `aead::Generate` or any other random
/// nonce generator.
impl<G, const T: usize> AeadCore for GcmSst<G, T>
where
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
    U<T>: ArraySize,
{
    type NonceSize = NonceSize;
    type TagSize = U<T>;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

/// Implements RustCrypto's [`AeadInOut`].
///
/// # Security
///
/// [`AeadInOut::encrypt_in_place`] encrypts the buffer before appending the
/// tag. Always reserve at least `TagSize` bytes of spare capacity beforehand,
/// and discard both the buffer and nonce if encryption fails.
impl<G, const T: usize> AeadInOut for GcmSst<G, T>
where
    G: Generator,
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
    U<T>: ArraySize,
    [u8; T]: Into<aead::Tag<Self>>,
{
    #[inline]
    fn encrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
        let nonce: &Nonce = nonce.as_slice().try_into().map_err(|_| aead::Error)?;
        let tag = self.seal_inout(nonce, buffer, associated_data)?;
        Ok(tag.into())
    }

    #[inline]
    fn decrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {
        let nonce: &Nonce = nonce.as_slice().try_into().map_err(|_| aead::Error)?;
        let tag = tag.as_slice().try_into().map_err(|_| aead::Error)?;
        self.open_inout(nonce, buffer, tag, associated_data)
            .map_err(Into::into)
    }
}

/// Full-range 32-bit big-endian counter flavor for GCM-SST (draft-21 §4.1).
///
/// Formats each counter block as `nonce || 0* || BE32(i)` for `0 <= i <= u32::MAX`
/// (emitting at most `2^32` blocks) and never carries into the 12-byte nonce.
///
/// # Invariants
///
/// This flavor is intended solely for sequential consumption through
/// [`CtrKeystream`], which does not expose `StreamCipherSeek`. Seeking to an
/// unaligned byte offset at or past block `2^32` is unsupported because
/// `StreamCipherCoreWrapper::try_seek` pre-fills its byte buffer without
/// consulting `remaining_blocks`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Be32 {}

#[derive(Clone)]
pub(crate) struct Be32Nonce<B: ArraySize> {
    ctr: u64,
    block: Array<u8, B>,
}

impl<B: ArraySize> Drop for Be32Nonce<B> {
    fn drop(&mut self) {
        self.ctr.zeroize();
        self.block.zeroize();
    }
}

impl<B: ArraySize> ZeroizeOnDrop for Be32Nonce<B> {}

impl<B> CtrFlavor<B> for Be32
where
    B: ArraySize + IsGreaterOrEqual<U16>,
    GrEq<B, U16>: NonZero,
{
    type CtrNonce = Be32Nonce<B>;
    type Backend = u64;
    const NAME: &'static str = "GcmSst32BE";

    #[inline]
    fn remaining(cn: &Self::CtrNonce) -> Option<usize> {
        (1u64 << 32).saturating_sub(cn.ctr).try_into().ok()
    }

    #[inline(always)]
    fn current_block(cn: &Self::CtrNonce) -> Array<u8, B> {
        debug_assert!(cn.ctr < (1u64 << 32), "Be32 counter exhausted");
        let mut block = cn.block.clone();
        let [.., b0, b1, b2, b3] = cn.ctr.to_be_bytes();
        if let Some(tail) = block.last_chunk_mut::<4>() {
            *tail = [b0, b1, b2, b3];
        }
        block
    }

    #[inline]
    fn next_block(cn: &mut Self::CtrNonce) -> Array<u8, B> {
        let block = Self::current_block(cn);
        cn.ctr = cn.ctr.saturating_add(1).min(1u64 << 32);
        block
    }

    #[inline]
    fn from_nonce(block: &Array<u8, B>) -> Self::CtrNonce {
        let ctr = match block.last_chunk::<4>() {
            Some(tail) => u64::from(u32::from_be_bytes(*tail)),
            None => 0,
        };
        let mut base = block.clone();
        if let Some(tail) = base.last_chunk_mut::<4>() {
            *tail = [0; 4];
        }
        Be32Nonce { ctr, block: base }
    }

    #[inline]
    fn as_backend(cn: &Self::CtrNonce) -> Self::Backend {
        cn.ctr
    }

    #[inline]
    fn set_from_backend(cn: &mut Self::CtrNonce, v: Self::Backend) {
        cn.ctr = v.min(1u64 << 32);
    }
}

/// Non-seekable keystream adapter returned by [`CtrGen::init`].
///
/// Owns a [`Be32Nonce`] and `ReadBuffer` (both zeroized on drop) while
/// borrowing the parent block cipher by shared reference.
struct CtrKeystream<'a, C>(KeystreamWrapper<CtrCore<&'a C, Be32>>)
where
    C: BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero;

impl<C> ZeroizeOnDrop for CtrKeystream<'_, C>
where
    C: BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero,
{
}

impl<C> Keystream for CtrKeystream<'_, C>
where
    C: BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero,
{
    #[inline]
    fn apply(&mut self, buf: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        self.0.try_apply_keystream_inout(buf).map_err(|_| Error)
    }
}

/// A 32-bit big-endian counter-mode [`Generator`] per draft-21 §4.1.
///
/// Formats each counter block as `nonce || 0* || BE32(i)` for `0 <= i <= u32::MAX`,
/// requires a block size of at least 16 bytes (and less than 256 bytes), and
/// enforces the `2^32`-block keystream limit internally so the counter can never
/// carry into the 12-byte nonce.
///
/// # Security
///
/// `CtrGen` only enforces the `2^32`-block counter capacity (`MAX_PAYLOAD_LEN`)
/// and does **not** enforce draft-21 §4.3 per-tag-length `P_MAX` or `A_MAX`
/// limits. AES users should prefer the `aes-gcm-sst` crate, which enforces the
/// profile limits for each tag size.
///
/// Block ciphers with fewer than 16 bytes per block are rejected at compile time:
///
/// ```compile_fail
/// use cipher::{BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser};
/// use gcm_sst::{rust_crypto::CtrGen, typenum::U12};
///
/// struct SmallBlock;
/// impl BlockSizeUser for SmallBlock {
///     type BlockSize = U12;
/// }
/// impl BlockCipherEncrypt for SmallBlock {
///     fn encrypt_with_backend(&self, _: impl BlockCipherEncClosure<BlockSize = U12>) {}
/// }
/// let _ = CtrGen::new(SmallBlock);
/// ```
pub struct CtrGen<C> {
    cipher: C,
}

impl<C> CtrGen<C>
where
    C: BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero,
{
    /// Maximum payload length in octets after the 48-byte subkey prefix.
    pub const MAX_PAYLOAD_LEN: u64 = match (1u64 << 32).checked_mul(C::BlockSize::U64) {
        Some(total) => match total.checked_sub(48) {
            Some(max) => max,
            None => unreachable!(),
        },
        None => unreachable!(),
    };

    /// Creates a `CtrGen`.
    #[inline]
    pub fn new(cipher: C) -> Self {
        Self { cipher }
    }

    #[inline]
    fn init_wrapper(&self, nonce: &Nonce) -> KeystreamWrapper<CtrCore<&C, Be32>> {
        let mut iv = Zeroizing::new(Iv::<CtrCore<&C, Be32>>::default());
        #[allow(
            clippy::indexing_slicing,
            reason = "C::BlockSize >= U16 proves NONCE_SIZE (12) is in bounds"
        )]
        iv[..NONCE_SIZE].copy_from_slice(nonce);
        let core = CtrCore::<_, Be32>::inner_iv_init(&self.cipher, &iv);
        KeystreamWrapper::from_core(core)
    }
}

impl<C> Clone for CtrGen<C>
where
    C: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            cipher: self.cipher.clone(),
        }
    }
}

impl<C> fmt::Debug for CtrGen<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtrGen").finish_non_exhaustive()
    }
}

impl<C: ZeroizeOnDrop> ZeroizeOnDrop for CtrGen<C> {}

impl<C> Generator for CtrGen<C>
where
    C: BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero,
{
    #[inline]
    fn check_lengths(&self, payload_len: usize, _ad_len: usize) -> Result<(), Error> {
        if u64::try_from(payload_len).is_ok_and(|n| n <= Self::MAX_PAYLOAD_LEN) {
            Ok(())
        } else {
            Err(Error)
        }
    }

    #[inline]
    fn init(&self, nonce: &Nonce) -> impl Keystream {
        CtrKeystream(self.init_wrapper(nonce))
    }
}

impl<C> KeySizeUser for CtrGen<C>
where
    C: KeySizeUser,
{
    type KeySize = C::KeySize;
}

impl<C> KeyInit for CtrGen<C>
where
    C: KeyInit + BlockCipherEncrypt,
    C::BlockSize: IsGreaterOrEqual<U16> + IsLess<U256, Output = True> + NonZero,
    GrEq<C::BlockSize, U16>: NonZero,
{
    #[inline]
    fn new(key: &Key<Self>) -> Self {
        Self::new(C::new(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::{Aes128Enc, Aes256Enc};
    use cipher::StreamCipherSeek;

    fn check_be32_endpoints<C>()
    where
        C: BlockCipherEncrypt<BlockSize = U16> + KeyInit + Clone,
    {
        let key = Key::<C>::default();
        let cipher = C::new(&key);
        let gen = CtrGen::new(cipher.clone());
        let nonce = [0xffu8; NONCE_SIZE];
        let mut iv = Array::<u8, U16>::from([0xffu8; 16]);
        *iv.last_chunk_mut::<4>().unwrap() = [0; 4];
        // Exercise the exact counter constructor used by CtrGen::init.
        let mut ctr = gen.init_wrapper(&nonce);
        for i in [0u32, 1, 2, 3, u32::MAX] {
            let mut expected = iv;
            *expected.last_chunk_mut::<4>().unwrap() = i.to_be_bytes();
            cipher.encrypt_block(&mut expected);
            ctr.try_seek(u64::from(i) << 4).unwrap();
            let mut got = [0u8; 16];
            ctr.try_apply_keystream(&mut got).unwrap();
            assert_eq!(got.as_slice(), expected.as_slice());
        }
        // Exhausted right after block u32::MAX; must never carry into the nonce.
        let mut extra = [0xAAu8; 1];
        assert!(ctr.try_apply_keystream(&mut extra).is_err());
        assert_eq!(extra, [0xAAu8; 1]);

        // Partial-block consumption across the final block u32::MAX (1 + 15 bytes),
        // then exhaustion on the very next byte.
        let mut expected_last = iv;
        *expected_last.last_chunk_mut::<4>().unwrap() = u32::MAX.to_be_bytes();
        cipher.encrypt_block(&mut expected_last);
        let mut ctr = gen.init_wrapper(&nonce);
        ctr.try_seek(u64::from(u32::MAX) << 4).unwrap();
        let mut head = [0u8; 1];
        let mut tail = [0u8; 15];
        ctr.try_apply_keystream(&mut head).unwrap();
        ctr.try_apply_keystream(&mut tail).unwrap();
        let mut combined = [0u8; 16];
        let (first, rest) = combined.split_at_mut(1);
        first.copy_from_slice(&head);
        rest.copy_from_slice(&tail);
        assert_eq!(combined.as_slice(), expected_last.as_slice());
        assert!(ctr.try_apply_keystream(&mut extra).is_err());
        assert_eq!(extra, [0xAAu8; 1]);
    }

    #[test]
    fn be32_endpoints_and_exhaustion() {
        check_be32_endpoints::<Aes128Enc>();
        check_be32_endpoints::<Aes256Enc>();
        assert_eq!(CtrGen::<Aes128Enc>::MAX_PAYLOAD_LEN, (1u64 << 36) - 48);
        assert_eq!(CtrGen::<Aes256Enc>::MAX_PAYLOAD_LEN, (1u64 << 36) - 48);
    }
}
