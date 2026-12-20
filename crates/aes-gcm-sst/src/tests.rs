#![cfg(test)]
#![allow(clippy::indexing_slicing, reason = "tests use fixed lengths")]
use super::*;
use gcm_sst::testing::run_tests;

macro_rules! profile {
    ($name:ident, $aes:ident, $exact:literal, $p:expr, $a:expr) => {
        #[test]
        fn $name() {
            type A = $aes;
            assert_eq!(run_tests::<A>(), $exact);
            assert_eq!(A::P_MAX, $p);
            assert_eq!(A::A_MAX, $a);
            assert_eq!(A::C_MAX, $p + A::TAG_SIZE as u64);
            #[cfg(target_pointer_width = "64")]
            {
                let p = usize::try_from(A::P_MAX).unwrap();
                let a = usize::try_from(A::A_MAX).unwrap();
                assert!(A::check_lengths(p, a).is_ok());
                assert!(A::check_lengths(p.checked_add(1).unwrap(), 0).is_err());
                assert!(A::check_lengths(0, a.checked_add(1).unwrap()).is_err());
            }
            let key = [A::TAG_SIZE as u8; A::KEY_SIZE];
            let cipher = A::new(&key);
            for size in [0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 257, 4096] {
                for aad_len in [0, 1, 15, 16, 17] {
                    let mut nonce = [0u8; 12];
                    nonce[..4].copy_from_slice(&(size as u32).to_be_bytes());
                    nonce[4] = aad_len as u8;
                    let ad = vec![19; aad_len];
                    let pt = vec![42; size];
                    let mut ct = vec![0; size];
                    let tag = cipher.seal(&mut ct, &nonce, &pt, &ad).unwrap();
                    let mut dst = vec![5; size.checked_add(1).unwrap()];
                    let mut bad_tag = tag;
                    bad_tag[0] ^= 1;
                    assert!(cipher.open(&mut dst, &nonce, &ct, &bad_tag, &ad).is_err());
                    assert!(dst.iter().all(|b| *b == 5));
                    let mut original = ct.clone();
                    assert!(cipher
                        .open_in_place(&nonce, &mut original, &bad_tag, &ad)
                        .is_err());
                    assert_eq!(original, ct);
                    if size != 0 {
                        let short = &mut dst[..size.saturating_sub(1)];
                        assert!(cipher.open(short, &nonce, &ct, &tag, &ad).is_err());
                        assert!(cipher.seal(short, &nonce, &pt, &ad).is_err());
                    }
                    cipher.open(&mut dst, &nonce, &ct, &tag, &ad).unwrap();
                    assert_eq!(&dst[..size], &pt);
                    assert_eq!(dst[size], 5);
                    // Compare independent API paths on the same test vector.
                    let mut combined = pt.clone();
                    cipher
                        .encrypt_in_place((&nonce).into(), &ad, &mut combined)
                        .unwrap();
                    assert_eq!(&combined[..size], &ct);
                    assert_eq!(&combined[size..], &tag);
                    cipher
                        .decrypt_in_place((&nonce).into(), &ad, &mut combined)
                        .unwrap();
                    assert_eq!(combined, pt);
                }
            }
        }
    };
}
profile!(aes128_6, Aes128GcmSst6, 1, (1u64 << 36) - 48, 1u64 << 32);
profile!(aes128_12, Aes128GcmSst12, 5, 1u64 << 32, 1u64 << 28);
profile!(aes128_14, Aes128GcmSst14, 0, 1u64 << 16, 1u64 << 12);
profile!(aes256_6, Aes256GcmSst6, 0, (1u64 << 36) - 48, 1u64 << 32);
profile!(aes256_12, Aes256GcmSst12, 5, 1u64 << 32, 1u64 << 28);
profile!(aes256_14, Aes256GcmSst14, 1, 1u64 << 16, 1u64 << 12);

#[test]
fn counter_endpoints() {
    use aes::cipher::{
        consts::U16, BlockCipher, BlockEncrypt, KeyIvInit, StreamCipher, StreamCipherCoreWrapper,
        StreamCipherSeek,
    };
    use ctr::{flavors::CtrFlavor, CtrCore};

    // Infer both cipher and counter flavor from each production profile.
    // Checking an independently selected flavor would miss a regression
    // where only the profile's counter reserves the final block.
    fn check<C, F>(_: &GcmSst<CtrGen<C, F>, 6>)
    where
        C: BlockCipher<BlockSize = U16> + BlockEncrypt + KeyInit,
        F: CtrFlavor<U16>,
    {
        let key = Key::<C>::default();
        let mut iv = [0xffu8; 16];
        iv[12..].fill(0);
        let mut ctr = StreamCipherCoreWrapper::<CtrCore<C, F>>::new(&key, (&iv).into());
        let aes = C::new(&key);
        for i in [0u32, 1, 2, 3, u32::MAX] {
            let mut expected = iv;
            expected[12..].copy_from_slice(&i.to_be_bytes());
            aes.encrypt_block((&mut expected).into());
            ctr.try_seek(u64::from(i) << 4).unwrap();
            let mut got = [0; 16];
            ctr.try_apply_keystream(&mut got).unwrap();
            assert_eq!(got, expected);
        }
    }
    check(&Aes128GcmSst6::new(&[0; 16]).0);
    check(&Aes256GcmSst6::new(&[0; 32]).0);
}

#[test]
fn detached_limit_excludes_the_tag() {
    // The generic primitive can produce a valid detached test fixture one
    // byte past the AES profile's limit. Neither public open path accepts it.
    let key = [1; 16];
    let nonce = [2; 12];
    let generic = AesGcmSst::<Aes128, 14>::new(CtrGen::new(Aes128::new((&key).into())));
    let profile = Aes128GcmSst14::new(&key);
    let mut data = vec![0; 65537];
    let tag = generic.seal_in_place(&nonce, &mut data, &[]).unwrap();
    let mut dst = vec![0; data.len()];
    let original = data.clone();
    assert!(profile.open(&mut dst, &nonce, &data, &tag, &[]).is_err());
    assert!(profile.open_in_place(&nonce, &mut data, &tag, &[]).is_err());
    assert_eq!(data, original);
    assert!(profile.seal_in_place(&nonce, &mut data, &[]).is_err());
    assert!(profile.seal_in_place(&nonce, &mut [], &[0; 4097]).is_err());
}
