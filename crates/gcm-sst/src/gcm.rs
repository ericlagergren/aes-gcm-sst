use core::{error, fmt};

use inout::InOutBuf;
use polyhash::{Polyval, PolyvalLite};
use subtle::ConstantTimeEq;
use typenum::{
    generic_const_mappings::{Const, ToUInt, U},
    GrEq, IsGreaterOrEqual, IsLessOrEqual, LeEq, NonZero, Unsigned, U16, U4,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// An error returned by [`GcmSst`].
#[derive(Copy, Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Error;

impl error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GCM-SST error")
    }
}

/// A keystream generator.
pub trait Generator {
    /// Validates that `payload_len` (plaintext or detached ciphertext length
    /// in octets) and `ad_len` (associated data length in octets) are within
    /// this generator's supported bounds before initializing a keystream.
    ///
    /// Implementations with finite keystream capacity must reject inputs that
    /// exceed the remaining capacity after the 48-byte subkey prefix.
    fn check_lengths(&self, payload_len: usize, ad_len: usize) -> Result<(), Error>;

    /// Uses `nonce` to generate a new keystream.
    fn init(&self, nonce: &Nonce) -> impl Keystream;
}

/// A stream of cryptographically secure pseudorandom bytes.
///
/// Implementations must clear sensitive internal state on drop.
pub trait Keystream: Sized + ZeroizeOnDrop {
    /// XOR the next bytes into the output. On exhaustion, return an error
    /// without modifying the output. The first call requests 48 bytes.
    fn apply(&mut self, buf: InOutBuf<'_, '_, u8>) -> Result<(), Error>;
}

/// The size in octets of a GCM-SST nonce.
pub const NONCE_SIZE: usize = 12;

/// The nonce used by GCM-SST.
pub type Nonce = [u8; NONCE_SIZE];

/// A GCM-SST authentication tag.
pub type Tag<const N: usize> = [u8; N];

/// The maximum size in octets of a GCM-SST authentication tag.
pub const MAX_TAG_SIZE: usize = 16;

/// The maximum size in octets of a GCM-SST authentication tag.
pub type MaxTagSize = U16;

/// The minimum size in octets of a GCM-SST authentication tag.
pub const MIN_TAG_SIZE: usize = 4;

/// The minimum size in octets of a GCM-SST authentication tag.
pub type MinTagSize = U4;

const _: () = {
    assert!(MIN_TAG_SIZE < MAX_TAG_SIZE);
    assert!(MIN_TAG_SIZE > 0);
    assert!(MaxTagSize::USIZE == MAX_TAG_SIZE);
    assert!(MinTagSize::USIZE == MIN_TAG_SIZE);
};

/// Low-level GCM-SST primitive. The protocol must enforce instance limits,
/// nonce uniqueness, one tag size per key and replay protection.
#[derive(Clone)]
pub struct GcmSst<G, const T: usize> {
    generator: G,
}

impl<G, const T: usize> fmt::Debug for GcmSst<G, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcmSst").finish_non_exhaustive()
    }
}

impl<G: ZeroizeOnDrop, const T: usize> ZeroizeOnDrop for GcmSst<G, T> {}

impl<G, const T: usize> GcmSst<G, T>
where
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
{
    /// Creates a new instance of GCM-SST.
    ///
    /// Tag sizes outside `4..=16` bytes are rejected at compile time:
    ///
    /// ```compile_fail
    /// use gcm_sst::{GcmSst, Generator};
    /// fn zero<G: Generator>(generator: G) {
    ///     let _ = GcmSst::<G, 0>::new(generator);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use gcm_sst::{GcmSst, Generator};
    /// fn too_long<G: Generator>(generator: G) {
    ///     let _ = GcmSst::<G, 17>::new(generator);
    /// }
    /// ```
    pub fn new(generator: G) -> Self {
        Self { generator }
    }
}

impl<G, const T: usize> GcmSst<G, T>
where
    G: Generator,
    Const<T>: ToUInt,
    U<T>: IsGreaterOrEqual<MinTagSize> + IsLessOrEqual<MaxTagSize>,
    GrEq<U<T>, MinTagSize>: NonZero,
    LeEq<U<T>, MaxTagSize>: NonZero,
{
    /// Encrypts and authenticates `plaintext`, authenticates
    /// `additional_data`, and writes the result to `dst`.
    ///
    /// # Requirements
    ///
    /// - `dst` must be at least as long as `plaintext`. Only the
    ///   `plaintext.len()` prefix of `dst` is written.
    #[inline]
    pub fn seal(
        &self,
        dst: &mut [u8],
        nonce: &Nonce,
        plaintext: &[u8],
        additional_data: &[u8],
    ) -> Result<Tag<T>, Error> {
        let ciphertext = dst.get_mut(..plaintext.len()).ok_or(Error)?;
        let buf = InOutBuf::new(plaintext, ciphertext).map_err(|_| Error)?;
        self.seal_inout(nonce, buf, additional_data)
    }

    /// Encrypts and authenticates `data` in place and
    /// authenticates `additional_data`.
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: &Nonce,
        data: &mut [u8],
        additional_data: &[u8],
    ) -> Result<Tag<T>, Error> {
        self.seal_inout(nonce, data.into(), additional_data)
    }

    /// Encrypts and authenticates `buf`, authenticates `additional_data`, and
    /// returns the detached tag.
    #[inline]
    pub fn seal_inout(
        &self,
        nonce: &Nonce,
        mut buf: InOutBuf<'_, '_, u8>,
        additional_data: &[u8],
    ) -> Result<Tag<T>, Error> {
        self.generator
            .check_lengths(buf.len(), additional_data.len())?;
        let lengths = encode_lengths(buf.len(), additional_data.len())?;
        let mut ks = self.generator.init(nonce);
        let keys = subkeys(&mut ks)?;
        ks.apply(buf.reborrow())?;
        Ok(*Self::compute_tag(
            &keys,
            buf.get_out(),
            additional_data,
            lengths,
        ))
    }

    /// Decrypts and authenticates `ciphertext`, authenticates
    /// `additional_data`, and writes the result to `dst`.
    ///
    /// # Requirements
    ///
    /// - `dst` must be at least as long as the detached `ciphertext`. Only the
    ///   `ciphertext.len()` prefix of `dst` is written. Authentication failure
    ///   leaves the destination unchanged.
    #[inline]
    pub fn open(
        &self,
        dst: &mut [u8],
        nonce: &Nonce,
        ciphertext: &[u8],
        tag: &Tag<T>,
        additional_data: &[u8],
    ) -> Result<(), Error> {
        let plaintext = dst.get_mut(..ciphertext.len()).ok_or(Error)?;
        let buf = InOutBuf::new(ciphertext, plaintext).map_err(|_| Error)?;
        self.open_inout(nonce, buf, tag, additional_data)
    }

    /// Decrypts and authenticates `ciphertext` in place and
    /// authenticates `additional_data`.
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: &Nonce,
        data: &mut [u8],
        tag: &Tag<T>,
        additional_data: &[u8],
    ) -> Result<(), Error> {
        self.open_inout(nonce, data.into(), tag, additional_data)
    }

    /// Decrypts and authenticates `buf` against `tag` and `additional_data`.
    /// Authentication failure leaves the output buffer unchanged.
    #[inline]
    pub fn open_inout(
        &self,
        nonce: &Nonce,
        buf: InOutBuf<'_, '_, u8>,
        tag: &Tag<T>,
        additional_data: &[u8],
    ) -> Result<(), Error> {
        self.generator
            .check_lengths(buf.len(), additional_data.len())?;
        let lengths = encode_lengths(buf.len(), additional_data.len())?;
        let mut ks = self.generator.init(nonce);
        let keys = subkeys(&mut ks)?;
        let expected = Self::compute_tag(&keys, buf.get_in(), additional_data, lengths);
        if !bool::from(expected.ct_eq(tag)) {
            return Err(Error);
        }
        ks.apply(buf)
    }

    fn compute_tag(
        keys: &[[u8; 16]; 3],
        ct: &[u8],
        ad: &[u8],
        lengths: [u8; 16],
    ) -> Zeroizing<Tag<T>> {
        let [h, h2, mask] = keys;
        let mut poly = Polyval::new_unchecked(h);
        poly.update_padded(ad);
        poly.update_padded(ct);
        let mut x = Zeroizing::new(<[u8; 16]>::from(poly.tag()));
        for (byte, len) in x.iter_mut().zip(lengths) {
            *byte ^= len;
        }

        let mut second = PolyvalLite::new_unchecked(h2);
        second.update_block(&x);
        let full = Zeroizing::new(<[u8; 16]>::from(second.tag()));
        let mut tag = Zeroizing::new([0; T]);
        for ((out, byte), mask) in tag.iter_mut().zip(full.iter()).zip(mask) {
            *out = byte ^ mask;
        }
        tag
    }
}

// Section 3.1 encodes bit lengths in ciphertext-first order on every host.
pub(crate) fn encode_lengths(ct: usize, ad: usize) -> Result<[u8; 16], Error> {
    fn bits(n: usize) -> Result<[u8; 8], Error> {
        Ok(u64::try_from(n)
            .map_err(|_| Error)?
            .checked_mul(8)
            .ok_or(Error)?
            .to_le_bytes())
    }
    let mut block = [0; 16];
    let (left, right) = block.split_at_mut(8);
    left.copy_from_slice(&bits(ct)?);
    right.copy_from_slice(&bits(ad)?);
    Ok(block)
}

fn subkeys(ks: &mut impl Keystream) -> Result<Zeroizing<[[u8; 16]; 3]>, Error> {
    let mut keys = Zeroizing::new([[0; 16]; 3]);
    ks.apply(keys.as_flattened_mut().into())?;
    Ok(keys)
}

#[test]
fn length_encoding() {
    assert_eq!(
        encode_lengths(17, 15),
        Ok([136, 0, 0, 0, 0, 0, 0, 0, 120, 0, 0, 0, 0, 0, 0, 0])
    );
    #[cfg(target_pointer_width = "64")]
    assert_eq!(encode_lengths(usize::MAX, 0), Err(Error));
}
