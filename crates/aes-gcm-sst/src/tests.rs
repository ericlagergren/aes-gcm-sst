#![cfg(test)]
#![allow(clippy::indexing_slicing, reason = "tests use fixed lengths")]
use super::*;
use gcm_sst::testing::run_tests;

macro_rules! profile {
    ($name:ident, $aes:ident, $exact:literal, $p:expr, $a:expr) => {
        #[test]
        fn $name() {
            type A = $aes;
            fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
            assert_zeroize_on_drop::<A>();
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
fn detached_limit_excludes_the_tag() {
    // The generic primitive can produce a valid detached test fixture one
    // byte past the AES profile's limit. Neither public open path accepts it.
    let key = [1; 16];
    let nonce = [2; 12];
    let generic = AesGcmSst::<Aes128Enc, 14>::new(CtrGen::new(Aes128Enc::new((&key).into())));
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

#[test]
fn tampering_and_combined_error_paths() {
    let key = [0x33; 16];
    let nonce = [0x44; 12];
    let ad = b"abc";
    let pt = b"defg";
    let cipher = Aes128GcmSst14::new(&key);

    let mut ct = *pt;
    let tag = cipher.seal_in_place(&nonce, &mut ct, ad).unwrap();

    // Ciphertext bit-flip fails and leaves buffer untouched.
    let mut flipped_ct = ct;
    flipped_ct[0] ^= 1;
    let saved = flipped_ct;
    assert!(cipher
        .open_in_place(&nonce, &mut flipped_ct, &tag, ad)
        .is_err());
    assert_eq!(flipped_ct, saved);

    // AAD bit-flip fails.
    let mut bad_ad = *ad;
    bad_ad[2] ^= 1;
    let mut copy = ct;
    assert!(cipher
        .open_in_place(&nonce, &mut copy, &tag, &bad_ad)
        .is_err());
    assert_eq!(copy, ct);

    // Nonce bit-flip fails.
    let mut bad_nonce = nonce;
    bad_nonce[11] ^= 1;
    assert!(cipher
        .open_in_place(&bad_nonce, &mut copy, &tag, ad)
        .is_err());
    assert_eq!(copy, ct);

    // Boundary shift with identical AAD || ciphertext bytes fails (length block binds split).
    let mut concat = Vec::with_capacity(ad.len() + ct.len());
    concat.extend_from_slice(ad);
    concat.extend_from_slice(&ct);
    let mut shifted_ct = concat[2..].to_vec();
    let saved_shifted = shifted_ct.clone();
    assert!(cipher
        .open_in_place(&nonce, &mut shifted_ct, &tag, &concat[..2])
        .is_err());
    assert_eq!(shifted_ct, saved_shifted);

    // Combined decrypt_in_place rejects bad tag, truncated (< TAG_SIZE), and oversized (> C_MAX).
    let mut combined = pt.to_vec();
    cipher
        .encrypt_in_place((&nonce).into(), ad, &mut combined)
        .unwrap();
    let mut bad_combined = combined.clone();
    *bad_combined.last_mut().unwrap() ^= 1;
    let saved_bad = bad_combined.clone();
    assert!(cipher
        .decrypt_in_place((&nonce).into(), ad, &mut bad_combined)
        .is_err());
    assert_eq!(bad_combined, saved_bad);

    let mut truncated = vec![0x99u8; Aes128GcmSst14::TAG_SIZE.saturating_sub(1)];
    let saved_trunc = truncated.clone();
    assert!(cipher
        .decrypt_in_place((&nonce).into(), ad, &mut truncated)
        .is_err());
    assert_eq!(truncated, saved_trunc);

    let over_len = usize::try_from(Aes128GcmSst14::C_MAX)
        .unwrap()
        .checked_add(1)
        .unwrap();
    let mut oversized = vec![0x77u8; over_len];
    assert!(cipher
        .decrypt_in_place((&nonce).into(), ad, &mut oversized)
        .is_err());
    assert_eq!(oversized.len(), over_len);
}
