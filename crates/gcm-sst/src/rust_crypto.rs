//! RustCrypto bindings.
//!
//! [RustCrypto]: https://github.com/rustcrypto

#![cfg(any(test, feature = "rust-crypto"))]

use core::{fmt, marker::PhantomData};

use crate::{Error, GcmSst, Generator, Keystream, MaxTagSize, MinTagSize, Nonce, NONCE_SIZE};
pub use aead::generic_array::ArrayLength;
use aead::{generic_array::GenericArray, AeadCore, AeadInPlace};
use cipher::{
    BlockCipher, BlockEncrypt, InnerIvInit, Iv, Key, KeyInit, KeySizeUser, StreamCipher,
    StreamCipherCore, StreamCipherCoreWrapper,
};
use ctr::{flavors::CtrFlavor, CtrCore};
use inout::InOutBuf;
use typenum::{
    generic_const_mappings::{Const, ToUInt, U},
    GrEq, IsGreaterOrEqual, IsLess, IsLessOrEqual, Le, LeEq, NonZero, U12, U256,
};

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

impl<T: StreamCipherCore> Keystream for KeystreamWrapper<T>
where
    T::BlockSize: IsLess<U256>,
    Le<T::BlockSize, U256>: NonZero,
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
{
    #[inline]
    fn new(key: &GenericArray<u8, Self::KeySize>) -> Self {
        Self::new(G::new(key))
    }
}

impl<G, const T: usize> AeadCore for GcmSst<G, T>
where
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
    U<T>: ArrayLength<u8>,
{
    type NonceSize = NonceSize;
    type TagSize = U<T>;
    type CiphertextOverhead = U<T>;
}

impl<G, const T: usize> AeadInPlace for GcmSst<G, T>
where
    G: Generator,

    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
    U<T>: ArrayLength<u8>,
    [u8; T]: Into<aead::Tag<Self>>,
{
    #[inline]
    fn encrypt_in_place_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> aead::Result<aead::Tag<Self>> {
        let nonce = nonce.as_slice().try_into().map_err(|_| aead::Error)?;
        let tag = self.seal_in_place(nonce, buffer, associated_data)?;
        Ok(tag.into())
    }

    #[inline]
    fn decrypt_in_place_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {
        let nonce = nonce.as_slice().try_into().map_err(|_| aead::Error)?;
        let tag = tag.as_slice().try_into().map_err(|_| aead::Error)?;
        self.open_in_place(nonce, buffer, tag, associated_data)
            .map_err(Into::into)
    }
}

/// A counter-mode [`Generator`]. The protocol must limit input lengths
/// so the chosen counter never carries into the 12-byte nonce.
pub struct CtrGen<C, F> {
    cipher: C,
    _flavor: PhantomData<F>,
}

impl<C, F> CtrGen<C, F> {
    /// Creates a `CtrGen`.
    #[inline]
    pub fn new(cipher: C) -> Self {
        Self {
            cipher,
            _flavor: PhantomData,
        }
    }
}

impl<C, F> Clone for CtrGen<C, F>
where
    C: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            cipher: self.cipher.clone(),
            _flavor: PhantomData,
        }
    }
}

impl<C, F> fmt::Debug for CtrGen<C, F>
where
    C: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtrGen").finish_non_exhaustive()
    }
}

impl<C, F> Generator for CtrGen<C, F>
where
    C: BlockEncrypt + BlockCipher,
    C::BlockSize: IsLess<U256> + IsGreaterOrEqual<U12>,
    Le<C::BlockSize, U256>: NonZero,
    GrEq<C::BlockSize, U12>: NonZero,
    F: CtrFlavor<C::BlockSize>,
{
    #[inline]
    fn init(&self, nonce: &Nonce) -> impl Keystream {
        let core = CtrCore::<_, F>::inner_iv_init(&self.cipher, &{
            let mut iv = Iv::<CtrCore<&C, F>>::default();
            #[allow(
                clippy::indexing_slicing,
                reason = "The compiler can prove that `NONCE_SIZE` is in bounds"
            )]
            iv[..NONCE_SIZE].copy_from_slice(nonce);
            iv
        });
        KeystreamWrapper::from_core(core)
    }
}

impl<C, F> KeySizeUser for CtrGen<C, F>
where
    C: KeySizeUser,
{
    type KeySize = C::KeySize;
}

impl<C, F> KeyInit for CtrGen<C, F>
where
    C: KeyInit,
{
    #[inline]
    fn new(key: &Key<Self>) -> Self {
        Self::new(C::new(key))
    }
}
