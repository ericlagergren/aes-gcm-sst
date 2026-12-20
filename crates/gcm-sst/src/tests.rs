#![cfg(test)]
use crate::{rust_crypto::CtrGen, testing::run_tests, GcmSst};
use aes::{Aes128, Aes256};
use ctr::flavors::Ctr64BE;

#[test]
fn appendix_a() {
    type A128<const T: usize> = GcmSst<CtrGen<Aes128, Ctr64BE>, T>;
    type A256<const T: usize> = GcmSst<CtrGen<Aes256, Ctr64BE>, T>;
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
    use crate::{Error, Generator, Keystream, Nonce};
    use inout::InOutBuf;
    struct Limited(usize);
    impl Generator for Limited {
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
