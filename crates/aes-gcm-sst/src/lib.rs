#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(feature = "session")]
mod session;
mod tests;
#[cfg(feature = "session")]
pub use session::{Policy, Profile, Receiver, Sender, SessionError, D_MAX};

pub use aead;
use aead::{AeadCore, AeadInOut, Key, KeyInit, KeySizeUser, TagPosition};
use aes::{Aes128Enc, Aes256Enc};
use gcm_sst::{rust_crypto::CtrGen, typenum::generic_const_mappings::U, GcmSst};
use inout::InOutBuf;
use zeroize::ZeroizeOnDrop;

/// Shortest tag in the AES profiles (bytes).
pub const MIN_TAG_SIZE: usize = 6;
/// Longest tag in the AES profiles (bytes).
pub const MAX_TAG_SIZE: usize = 14;
pub use gcm_sst::{rust_crypto::NonceSize, Error, Nonce, Tag, NONCE_SIZE};

// CtrGen formats every AES input as N || BE32(i) for 0 <= i <= u32::MAX
// (draft §4.1) and caps each keystream at 2^32 blocks internally.
type AesGcmSst<A, const T: usize> = GcmSst<CtrGen<A>, T>;

macro_rules! aead_impl {
    (
        $name:ident,
        $aes:ty,
        $aes_bits:literal,
        $tag_bytes:literal,
        $p_max:expr,
        $a_max:expr,
        $default_max_failed:expr,
        $max_failed:expr $(,)?
    ) => {
        #[doc = concat!("AES-", stringify!($aes_bits), "-GCM-SST")]
        #[doc = concat!("with a ", stringify!($tag_bytes), "-byte authentication tag.")]
        #[derive(Clone, Debug)]
        pub struct $name(AesGcmSst<$aes, $tag_bytes>);

        impl ZeroizeOnDrop for $name {}

        impl $name {
            /// The maximum allowed size in octets of
            /// a plaintext.
            pub const P_MAX: u64 = $p_max;
            /// The maximum allowed size in octets of
            /// a combined ciphertext including the tag.
            pub const C_MAX: u64 = match Self::P_MAX.checked_add(Self::TAG_SIZE as u64) {
                Some(n) => n,
                None => unreachable!(),
            };
            /// The maximum allowed size in octets of additional
            /// authenticated data.
            pub const A_MAX: u64 = $a_max;

            fn check_lengths(len: usize, ad: usize) -> Result<(), Error> {
                if u64::try_from(len).is_ok_and(|n| n <= Self::P_MAX)
                    && u64::try_from(ad).is_ok_and(|n| n <= Self::A_MAX)
                {
                    Ok(())
                } else {
                    Err(Error)
                }
            }
            /// The size in octets of a key.
            pub const KEY_SIZE: usize = $aes_bits / 8;
            /// The size in octets of a nonce.
            pub const NONCE_SIZE: usize = NONCE_SIZE;
            /// The size in octets of a tag.
            pub const TAG_SIZE: usize = $tag_bytes;

            /// Creates a stateless instance. Use a uniformly random key
            /// dedicated to this tag size. Prefer the stateful session API
            /// (`Sender` and `Receiver` when the `session` feature is enabled)
            /// unless the protocol manages nonces, replay and usage limits.
            #[inline]
            pub fn new(key: &[u8; $aes_bits / 8]) -> Self {
                let cipher = <$aes>::new(key.into());
                let generator = CtrGen::new(cipher);
                Self(GcmSst::new(generator))
            }

            /// Encrypts and authenticates `plaintext`,
            /// authenticates `additional_data`, and writes the
            /// result to `dst`.
            ///
            /// # Requirements
            ///
            /// - `dst` must be at least as long as `plaintext`. Only the
            ///   `plaintext.len()` prefix of `dst` is written.
            /// - Supply a unique, nonrandom nonce for each encryption under this key.
            #[inline]
            pub fn seal(
                &self,
                dst: &mut [u8],
                nonce: &Nonce,
                plaintext: &[u8],
                additional_data: &[u8],
            ) -> Result<Tag<{ Self::TAG_SIZE }>, Error> {
                Self::check_lengths(plaintext.len(), additional_data.len())?;
                self.0.seal(dst, nonce, plaintext, additional_data)
            }

            /// Encrypts and authenticates `data` in place and
            /// authenticates `additional_data`. Supply a unique, nonrandom
            /// nonce for each encryption under this key.
            #[inline]
            pub fn seal_in_place(
                &self,
                nonce: &Nonce,
                data: &mut [u8],
                additional_data: &[u8],
            ) -> Result<Tag<{ Self::TAG_SIZE }>, Error> {
                Self::check_lengths(data.len(), additional_data.len())?;
                self.0.seal_in_place(nonce, data, additional_data)
            }

            /// Encrypts and authenticates `buf`, authenticates `additional_data`,
            /// and returns the detached tag. Supply a unique, nonrandom nonce
            /// for each encryption under this key.
            #[inline]
            pub fn seal_inout(
                &self,
                nonce: &Nonce,
                buf: InOutBuf<'_, '_, u8>,
                additional_data: &[u8],
            ) -> Result<Tag<{ Self::TAG_SIZE }>, Error> {
                Self::check_lengths(buf.len(), additional_data.len())?;
                self.0.seal_inout(nonce, buf, additional_data)
            }

            /// Decrypts and authenticates `ciphertext`,
            /// authenticates `additional_data`, and writes the
            /// result to `dst`.
            ///
            /// # Requirements
            ///
            /// - `dst` must be at least as long as the detached `ciphertext`.
            ///   Only the `ciphertext.len()` prefix of `dst` is written.
            ///   On authentication failure, `dst` is unchanged.
            /// - The caller must enforce replay protection.
            #[inline]
            pub fn open(
                &self,
                dst: &mut [u8],
                nonce: &Nonce,
                ciphertext: &[u8],
                tag: &Tag<{ Self::TAG_SIZE }>,
                additional_data: &[u8],
            ) -> Result<(), Error> {
                Self::check_lengths(ciphertext.len(), additional_data.len())?;
                self.0.open(dst, nonce, ciphertext, tag, additional_data)
            }

            /// Decrypts and authenticates `ciphertext` in place
            /// and authenticates `additional_data`. The caller must enforce
            /// replay protection. Authentication failure leaves `data` unchanged.
            #[inline]
            pub fn open_in_place(
                &self,
                nonce: &Nonce,
                data: &mut [u8],
                tag: &Tag<{ Self::TAG_SIZE }>,
                additional_data: &[u8],
            ) -> Result<(), Error> {
                Self::check_lengths(data.len(), additional_data.len())?;
                self.0.open_in_place(nonce, data, tag, additional_data)
            }

            /// Decrypts and authenticates `buf` against `tag` and
            /// `additional_data`. The caller must enforce replay protection.
            /// Authentication failure leaves the output buffer unchanged.
            #[inline]
            pub fn open_inout(
                &self,
                nonce: &Nonce,
                buf: InOutBuf<'_, '_, u8>,
                tag: &Tag<{ Self::TAG_SIZE }>,
                additional_data: &[u8],
            ) -> Result<(), Error> {
                Self::check_lengths(buf.len(), additional_data.len())?;
                self.0.open_inout(nonce, buf, tag, additional_data)
            }
        }

        #[cfg(feature = "session")]
        impl session::Sealed for $name {}
        #[cfg(feature = "session")]
        impl Profile for $name {
            const MAX_PLAINTEXT: u64 = Self::P_MAX;
            const MAX_AD: u64 = Self::A_MAX;
            const DEFAULT_MAX_FAILED_DECRYPTIONS: u64 = $default_max_failed;
            const MAX_FAILED_DECRYPTIONS: u64 = $max_failed;
        }
        const _: () = assert!($name::P_MAX <= CtrGen::<$aes>::MAX_PAYLOAD_LEN);
        const _: () = assert!($name::P_MAX % 16 == 0);

        impl KeySizeUser for $name {
            type KeySize = U<{ $aes_bits / 8 }>;
        }

        impl KeyInit for $name {
            #[inline]
            fn new(key: &Key<$aes>) -> Self {
                Self::new(key.as_ref())
            }
        }

        /// Implements RustCrypto's [`AeadCore`].
        ///
        /// # Security
        ///
        /// GCM-SST **must not** be used with random nonces (draft-21 §5). Never
        /// generate nonces for this type with `aead::Generate` or any other
        /// random nonce generator.
        impl AeadCore for $name {
            type NonceSize = NonceSize;
            type TagSize = U<{ Self::TAG_SIZE }>;
            const TAG_POSITION: TagPosition = TagPosition::Postfix;
        }

        /// Implements RustCrypto's [`AeadInOut`].
        ///
        /// # Security
        ///
        /// [`AeadInOut::encrypt_in_place`] encrypts the buffer before appending
        /// the tag. Always reserve at least `TAG_SIZE` bytes of spare capacity
        /// beforehand, and discard both the buffer and nonce if encryption fails.
        impl AeadInOut for $name {
            #[inline]
            fn encrypt_inout_detached(
                &self,
                nonce: &aead::Nonce<Self>,
                associated_data: &[u8],
                buffer: InOutBuf<'_, '_, u8>,
            ) -> aead::Result<aead::Tag<Self>> {
                self.seal_inout(nonce.as_ref(), buffer, associated_data)
                    .map(Into::into)
                    .map_err(Into::into)
            }

            #[inline]
            fn decrypt_inout_detached(
                &self,
                nonce: &aead::Nonce<Self>,
                associated_data: &[u8],
                buffer: InOutBuf<'_, '_, u8>,
                tag: &aead::Tag<Self>,
            ) -> aead::Result<()> {
                self.open_inout(nonce.as_ref(), buffer, tag.as_ref(), associated_data)
                    .map_err(Into::into)
            }
        }
    };
}

// Section 4.3, Table 1. Limits are in bytes.
// 6-byte (48-bit) tag profiles cap failed decryptions at 2^24 by default
// (<= 2^-24 forgery probability) and at most 2^40 (strictly below 2^48).
aead_impl!(
    Aes128GcmSst6,
    Aes128Enc,
    128,
    6,
    (1 << 36) - 48,
    1 << 32,
    1 << 24,
    1 << 40
);
aead_impl!(
    Aes128GcmSst12,
    Aes128Enc,
    128,
    12,
    1 << 32,
    1 << 28,
    1 << 54,
    1 << 54
);
aead_impl!(
    Aes128GcmSst14,
    Aes128Enc,
    128,
    14,
    1 << 16,
    1 << 12,
    1 << 54,
    1 << 54
);
aead_impl!(
    Aes256GcmSst6,
    Aes256Enc,
    256,
    6,
    (1 << 36) - 48,
    1 << 32,
    1 << 24,
    1 << 40
);
aead_impl!(
    Aes256GcmSst12,
    Aes256Enc,
    256,
    12,
    1 << 32,
    1 << 28,
    1 << 54,
    1 << 54
);
aead_impl!(
    Aes256GcmSst14,
    Aes256Enc,
    256,
    14,
    1 << 16,
    1 << 12,
    1 << 54,
    1 << 54
);
