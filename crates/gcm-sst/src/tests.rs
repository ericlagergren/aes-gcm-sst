#![cfg(test)]
use core::cell::Cell;

use crate::{rust_crypto::CtrGen, testing::run_tests, Error, GcmSst, Generator, Keystream, Nonce};
use aes::{Aes128Enc, Aes256Enc};
use inout::InOutBuf;
use zeroize::ZeroizeOnDrop;

#[test]
fn appendix_a() {
    type A128<const T: usize> = GcmSst<CtrGen<Aes128Enc>, T>;
    type A256<const T: usize> = GcmSst<CtrGen<Aes256Enc>, T>;
    assert_eq!(run_tests::<A128<6>>(), 1);
    assert_eq!(run_tests::<A128<12>>(), 5);
    assert_eq!(run_tests::<A128<14>>(), 0);
    assert_eq!(run_tests::<A256<6>>(), 0);
    assert_eq!(run_tests::<A256<12>>(), 5);
    assert_eq!(run_tests::<A256<14>>(), 1);
    // Independently check every full tag from the appendix.
    run_tests::<A128<16>>();
    run_tests::<A256<16>>();
}

#[test]
fn exhausted_stream_returns_error_before_writing() {
    struct Limited(usize);
    impl ZeroizeOnDrop for Limited {}
    impl Generator for Limited {
        fn check_lengths(&self, _payload_len: usize, _ad_len: usize) -> Result<(), Error> {
            Ok(())
        }

        fn init(&self, _: &Nonce) -> impl Keystream {
            Limited(self.0)
        }
    }
    impl Keystream for Limited {
        fn apply(&mut self, mut buf: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
            self.0 = self.0.checked_sub(buf.len()).ok_or(Error)?;
            buf.get_out().fill(1);
            Ok(())
        }
    }
    for available in [47, 48, 49] {
        let mut data = [7; 2];
        let a = GcmSst::<_, 12>::new(Limited(available));
        assert_eq!(a.seal_in_place(&[0; 12], &mut data, &[]), Err(Error));
        assert_eq!(data, [7; 2]);
    }
    let a = GcmSst::<_, 12>::new(Limited(50));
    assert!(a.seal_in_place(&[0; 12], &mut [7; 2], &[]).is_ok());
}

#[test]
fn length_check_runs_before_generator_init() {
    struct StrictGen<'a> {
        max_payload: usize,
        max_ad: usize,
        init_calls: &'a Cell<usize>,
    }
    struct DummyKs;
    impl ZeroizeOnDrop for DummyKs {}
    impl Generator for StrictGen<'_> {
        fn check_lengths(&self, payload_len: usize, ad_len: usize) -> Result<(), Error> {
            if payload_len <= self.max_payload && ad_len <= self.max_ad {
                Ok(())
            } else {
                Err(Error)
            }
        }

        fn init(&self, _: &Nonce) -> impl Keystream {
            self.init_calls.set(self.init_calls.get().saturating_add(1));
            DummyKs
        }
    }
    impl Keystream for DummyKs {
        fn apply(&mut self, mut buf: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
            buf.get_out().fill(0);
            Ok(())
        }
    }

    let init_calls = Cell::new(0);
    let cipher = GcmSst::<_, 12>::new(StrictGen {
        max_payload: 4,
        max_ad: 3,
        init_calls: &init_calls,
    });
    let mut data = [0x55; 5];
    assert_eq!(cipher.seal_in_place(&[0; 12], &mut data, &[]), Err(Error));
    assert_eq!(data, [0x55; 5]);
    assert_eq!(
        cipher.open_in_place(&[0; 12], &mut data, &[0; 12], &[]),
        Err(Error)
    );
    assert_eq!(data, [0x55; 5]);
    assert_eq!(
        cipher.seal_in_place(&[0; 12], &mut [0; 4], &[0; 4]),
        Err(Error)
    );
    assert_eq!(
        cipher.open_in_place(&[0; 12], &mut [0; 4], &[0; 12], &[0; 4]),
        Err(Error)
    );
    assert_eq!(init_calls.get(), 0);
}

#[test]
fn debug_is_redacted_and_zeroize_on_drop_propagates() {
    #[derive(Debug)]
    struct SecretGen(#[allow(dead_code)] &'static str);
    impl Generator for SecretGen {
        fn check_lengths(&self, _: usize, _: usize) -> Result<(), Error> {
            Ok(())
        }
        fn init(&self, _: &Nonce) -> impl Keystream {
            struct Noop;
            impl ZeroizeOnDrop for Noop {}
            impl Keystream for Noop {
                fn apply(&mut self, _: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
                    Ok(())
                }
            }
            Noop
        }
    }

    let secret = SecretGen("TOP_SECRET_KEY");
    assert!(format!("{secret:?}").contains("TOP_SECRET_KEY"));
    let g = GcmSst::<_, 12>::new(secret);
    let dbg = format!("{g:?}");
    assert!(!dbg.contains("TOP_SECRET_KEY"));

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<CtrGen<Aes128Enc>>();
    assert_zeroize_on_drop::<CtrGen<Aes256Enc>>();
    assert_zeroize_on_drop::<GcmSst<CtrGen<Aes128Enc>, 12>>();
    assert_zeroize_on_drop::<GcmSst<CtrGen<Aes256Enc>, 12>>();
}

#[test]
fn all_zero_subkeys_round_trip() {
    struct ZeroGen;
    struct ZeroKs;
    impl ZeroizeOnDrop for ZeroKs {}
    impl Generator for ZeroGen {
        fn check_lengths(&self, _: usize, _: usize) -> Result<(), Error> {
            Ok(())
        }
        fn init(&self, _: &Nonce) -> impl Keystream {
            ZeroKs
        }
    }
    impl Keystream for ZeroKs {
        fn apply(&mut self, mut buf: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
            let zeros = vec![0u8; buf.len()];
            buf.xor_in2out(&zeros);
            Ok(())
        }
    }

    let aead = GcmSst::<_, 12>::new(ZeroGen);
    let mut data = *b"zero subkey test";
    let tag = aead.seal_in_place(&[0; 12], &mut data, b"aad").unwrap();
    // With H = H_2 = mask = 0, POLYVAL(0, x) = 0 and tag = 0 ^ 0 = 0.
    assert_eq!(tag, [0; 12]);
    assert_eq!(&data, b"zero subkey test");
    aead.open_in_place(&[0; 12], &mut data, &tag, b"aad")
        .unwrap();
    assert_eq!(&data, b"zero subkey test");
    let mut bad = tag;
    bad[11] ^= 1;
    assert_eq!(
        aead.open_in_place(&[0; 12], &mut data, &bad, b"aad"),
        Err(Error)
    );
}

#[test]
fn ctr_gen_32_byte_block_splits_subkey_prefix() {
    use cipher::{
        consts::{U1, U32},
        Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
        ParBlocksSizeUser,
    };
    use inout::InOut;

    // Toy 32-byte block permutation: XOR each byte with its position + 1.
    struct Block32;
    impl BlockSizeUser for Block32 {
        type BlockSize = U32;
    }
    impl ParBlocksSizeUser for Block32 {
        type ParBlocksSize = U1;
    }
    impl BlockCipherEncBackend for Block32 {
        fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
            let input = *block.get_in();
            let out = block.get_out();
            for (idx, (dst, src)) in out.iter_mut().zip(input.iter()).enumerate() {
                let offset = u8::try_from(idx.saturating_add(1)).unwrap();
                *dst = src ^ offset;
            }
        }
    }
    impl BlockCipherEncrypt for Block32 {
        fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U32>) {
            f.call(self);
        }
    }

    assert_eq!(CtrGen::<Block32>::MAX_PAYLOAD_LEN, (1u64 << 37) - 48);
    let aead = GcmSst::<_, 12>::new(CtrGen::new(Block32));
    let nonce = [0xA0; 12];
    let pt = [0u8; 20];
    let mut ct = pt;
    let tag = aead.seal_in_place(&nonce, &mut ct, b"ad").unwrap();

    // First 48 bytes consume block 0 (32 bytes) and bytes 0..16 of block 1.
    // Payload bytes 0..16 must come from bytes 16..32 of block 1 (counter = 1),
    // and payload bytes 16..20 from bytes 0..4 of block 2 (counter = 2).
    let mut block1 = [0u8; 32];
    *block1.first_chunk_mut::<12>().unwrap() = nonce;
    *block1.last_chunk_mut::<4>().unwrap() = 1u32.to_be_bytes();
    let mut block2 = [0u8; 32];
    *block2.first_chunk_mut::<12>().unwrap() = nonce;
    *block2.last_chunk_mut::<4>().unwrap() = 2u32.to_be_bytes();
    let mut expected_ks = [0u8; 20];
    let (ks_head, ks_tail) = expected_ks.split_at_mut(16);
    for (i, (dst, src)) in ks_head.iter_mut().zip(block1.iter().skip(16)).enumerate() {
        let pos = i.saturating_add(16);
        *dst = *src ^ u8::try_from(pos.saturating_add(1)).unwrap();
    }
    for (i, (dst, src)) in ks_tail.iter_mut().zip(block2.iter()).enumerate() {
        *dst = *src ^ u8::try_from(i.saturating_add(1)).unwrap();
    }
    assert_eq!(ct, expected_ks);

    aead.open_in_place(&nonce, &mut ct, &tag, b"ad").unwrap();
    assert_eq!(ct, pt);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn ctr_gen_enforces_capacity_in_check_lengths() {
    use cipher::KeyInit;
    let gen = <CtrGen<Aes128Enc> as KeyInit>::new(&Default::default());
    let max = usize::try_from(CtrGen::<Aes128Enc>::MAX_PAYLOAD_LEN).unwrap();
    assert!(gen.check_lengths(max, 0).is_ok());
    assert_eq!(
        gen.check_lengths(max.checked_add(1).unwrap(), 0),
        Err(Error)
    );
}
