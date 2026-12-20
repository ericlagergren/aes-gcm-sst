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
    struct SecretGen(&'static str);
    impl Generator for SecretGen {
        fn check_lengths(&self, _: usize, _: usize) -> Result<(), Error> {
            Ok(())
        }
        fn init(&self, _: &Nonce) -> impl Keystream {
            struct Noop;
            impl Keystream for Noop {
                fn apply(&mut self, _: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
                    Ok(())
                }
            }
            Noop
        }
    }

    let secret = SecretGen("TOP_SECRET_KEY");
    assert_eq!(secret.0, "TOP_SECRET_KEY");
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
fn ctr_gen_enforces_capacity_in_check_lengths() {
    use cipher::KeyInit;
    let gen = <CtrGen<Aes128Enc> as KeyInit>::new(&Default::default());
    #[cfg(target_pointer_width = "64")]
    {
        let max = usize::try_from(CtrGen::<Aes128Enc>::MAX_PAYLOAD_LEN).unwrap();
        assert!(gen.check_lengths(max, 0).is_ok());
        assert_eq!(
            gen.check_lengths(max.checked_add(1).unwrap(), 0),
            Err(Error)
        );
    }
    assert!(gen.check_lengths(0, 0).is_ok());
}
