//! Every library here does crypto-kmp's work: deterministic operations give crypto-kmp's bytes
//! (checked against the fingerprints crypto-kmp's own JVM test pins, `PostQuantumJvmTest`), and
//! randomized ones decapsulate, verify or open across libraries.

use crypto_kmp_benchmark_native::*;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_crypto::HpkeDefaultPrng;
use hpke_rs_libcrux::HpkeLibcrux;
use hpke_rs_rust_crypto::HpkeRustCrypto;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use sha3::Digest;
use shake::{ExtendableOutput, Update, XofReader};

// crypto-kmp's outputs for the shared inputs (SHA-256 fingerprints of the longer ones).
const SHA3_256: &str = "ece028cfd950f66f5ba91e7d3709db0067e75a3d34a155d5a089a2f936cf63dc";
const SHA3_512_FP: &str = "8926450509764dea5a2fc39829490860b7b283fedfb46ab1e27c7c65694ada7e";
const SHAKE128_32: &str = "f75121733b1865cb2ab414ebd17b01ee3b1e4ed68eeae949f9148d675bd403dc";
const SHAKE256_64_FP: &str = "a97397107ac7907ccb1af1450b2a7c5a218051fa961214e1415b17bc7192fd6b";
const ML_KEM_EK_FP: &str = "00add5ea76f7e7b5fdbe9e044b6015d9c6237683ac8b00b058fcd701acb57452";
const ML_DSA_PK_FP: &str = "da4624a59e8ad8b80aba772eaa72f3ecdadc26f7ca02227530807531632d2d64";
const ML_DSA_SIG_FP: &str = "79676868835ff4b36e0044a63b5a4c1b9f28a5c60379a4337f256d950bb1d76b";
const X_WING_PK_FP: &str = "43e4638095a318520250e18aa1c5a31494b8e0bbc552e860dd79088014678cd8";
const HPKE_X_WING_PK_FP: &str = "adf34d7403bc0aa6421f7d892cc6364639359bab8a58615cf97653d22b6daefd";

#[test]
fn sha3_and_shake() {
    let m = message1k();
    assert_eq!(hex::encode(libcrux_sha3::sha256(&m)), SHA3_256);
    assert_eq!(hex::encode(sha3::Sha3_256::digest(&m)), SHA3_256);
    assert_eq!(hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA3_256, &m)), SHA3_256);
    assert_eq!(fingerprint(&libcrux_sha3::sha512(&m)), SHA3_512_FP);
    assert_eq!(fingerprint(&sha3::Sha3_512::digest(&m)), SHA3_512_FP);
    assert_eq!(fingerprint(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA3_512, &m).as_ref()), SHA3_512_FP);
    assert_eq!(hex::encode(libcrux_sha3::shake128::<32>(&m)), SHAKE128_32);
    assert_eq!(fingerprint(&libcrux_sha3::shake256::<64>(&m)), SHAKE256_64_FP);
    let mut out = [0u8; 32];
    let mut h = shake::Shake128::default();
    h.update(&m);
    h.finalize_xof().read(&mut out);
    assert_eq!(hex::encode(out), SHAKE128_32);
}

#[test]
fn ml_kem() {
    use libcrux_ml_kem::mlkem768;
    let lc = mlkem768::generate_key_pair(ml_kem_seed());
    assert_eq!(fingerprint(lc.public_key().as_slice()), ML_KEM_EK_FP);
    let rc_dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(ml_kem_seed().into());
    assert_eq!(fingerprint(&rc_dk.encapsulation_key().to_bytes()), ML_KEM_EK_FP);
    let aws_dk = aws_lc_rs::kem::DecapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, lc.private_key().as_slice()).unwrap();
    let aws_ek = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, lc.public_key().as_slice()).unwrap();
    assert_eq!(fingerprint(aws_ek.key_bytes().unwrap().as_ref()), ML_KEM_EK_FP);

    // Deterministic encapsulation agrees; random ones decapsulate in the others.
    let m = [9u8; 32];
    let (lc_ct, lc_ss) = mlkem768::encapsulate(lc.public_key(), m);
    let (rc_ct, rc_ss) = rc_dk.encapsulation_key().encapsulate_deterministic(&m.into());
    assert_eq!(lc_ct.as_slice(), rc_ct.as_slice());
    assert_eq!(lc_ss.as_slice(), rc_ss.as_slice());
    let (aws_ct, aws_ss) = aws_ek.encapsulate().unwrap();
    let aws_ct_bytes: [u8; 1088] = aws_ct.as_ref().try_into().unwrap();
    assert_eq!(mlkem768::decapsulate(lc.private_key(), &aws_ct_bytes.into()).as_slice(), aws_ss.as_ref());
    assert_eq!(rc_dk.decapsulate(&aws_ct_bytes.into()).as_slice(), aws_ss.as_ref());
    let (rc_ct, rc_ss) = rc_dk.encapsulation_key().encapsulate();
    assert_eq!(aws_dk.decapsulate(rc_ct.as_slice().into()).unwrap().as_ref(), rc_ss.as_slice());
}

#[test]
fn ml_dsa() {
    use libcrux_ml_dsa::ml_dsa_44;
    use ml_dsa::signature::{Keypair, Verifier};
    let m = message1k();
    let lc = ml_dsa_44::generate_key_pair(ml_dsa_seed());
    assert_eq!(fingerprint(lc.verification_key.as_slice()), ML_DSA_PK_FP);
    let rc = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa_seed().into());
    assert_eq!(fingerprint(&rc.verifying_key().encode()), ML_DSA_PK_FP);
    let aws = aws_lc_rs::signature::PqdsaKeyPair::from_seed(&aws_lc_rs::signature::ML_DSA_44_SIGNING, &ml_dsa_seed()).unwrap();
    use aws_lc_rs::signature::KeyPair;
    assert_eq!(fingerprint(aws.public_key().as_ref()), ML_DSA_PK_FP);

    // Deterministic signatures (rnd all zero) are crypto-kmp's bytes.
    let det = ml_dsa_44::sign(&lc.signing_key, &m, b"", [0u8; 32]).unwrap();
    assert_eq!(fingerprint(det.as_slice()), ML_DSA_SIG_FP);
    assert_eq!(fingerprint(&rc.expanded_key().sign_deterministic(&m, b"").unwrap().encode()), ML_DSA_SIG_FP);

    // Hedged ones verify everywhere.
    let mut aws_sig = vec![0u8; 2420];
    aws.sign(&m, &mut aws_sig).unwrap();
    let sig = ml_dsa_44::MLDSA44Signature::new(aws_sig.clone().try_into().unwrap());
    ml_dsa_44::verify(&lc.verification_key, &m, b"", &sig).unwrap();
    let hedged = rc.expanded_key().sign_randomized(&m, b"", &mut rand10::rng()).unwrap();
    rc.verifying_key().verify(&m, &hedged).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_44, lc.verification_key.as_slice())
        .verify(&m, &hedged.encode())
        .unwrap();
}

#[test]
fn x_wing() {
    use libcrux_kem::{Algorithm, Ct};
    use x_wing::{Decapsulate as _, Decapsulator as _, Encapsulate as _, KeyExport as _};
    let seed = x_wing_seed();
    assert_eq!(fingerprint(&x_wing_public(&seed)), X_WING_PK_FP);
    let rc_dk = x_wing::DecapsulationKey::from(seed);
    assert_eq!(fingerprint(&rc_dk.encapsulation_key().to_bytes()), X_WING_PK_FP);

    let (lc_sk, lc_pk) = libcrux_kem::key_gen_derand(Algorithm::XWingKemDraft06, &seed).unwrap();
    let (rc_ct, rc_ss) = rc_dk.encapsulation_key().encapsulate();
    let ct = Ct::decode(Algorithm::XWingKemDraft06, rc_ct.as_slice()).unwrap();
    assert_eq!(ct.decapsulate(&lc_sk).unwrap().encode(), rc_ss.as_slice());
    let (lc_ss, lc_ct) = lc_pk.encapsulate(&mut rand10::rng()).unwrap();
    let ct: x_wing::Ciphertext = lc_ct.encode().as_slice().try_into().unwrap();
    assert_eq!(rc_dk.decapsulate(&ct).as_slice(), lc_ss.encode().as_slice());
}

fn hpke_x_wing_keys() -> (HpkePrivateKey, HpkePublicKey) {
    let sk = hpke_x_wing_private();
    assert_eq!(fingerprint(&x_wing_public(&sk)), HPKE_X_WING_PK_FP);
    (HpkePrivateKey::new(sk.to_vec()), HpkePublicKey::new(x_wing_public(&sk)))
}

fn open_each_other<A: HpkeDefaultPrng + 'static, B: HpkeDefaultPrng + 'static>(kem: KemAlgorithm) {
    let mut a = Hpke::<A>::new(Mode::Base, kem, KdfAlgorithm::HkdfSha256, AeadAlgorithm::Aes128Gcm);
    let b = Hpke::<B>::new(Mode::Base, kem, KdfAlgorithm::HkdfSha256, AeadAlgorithm::Aes128Gcm);
    let (sk, pk) = match kem {
        KemAlgorithm::XWingDraft06 => hpke_x_wing_keys(),
        _ => {
            a.derive_key_pair(&hpke_ikm()).unwrap().into_keys()
        }
    };
    let (enc, ct) = a.seal(&pk, &hpke_info(), &aad(), &hpke_message(), None, None, None).unwrap();
    let pt = b.open(&enc, &sk, &hpke_info(), &aad(), &ct, None, None, None).unwrap();
    assert_eq!(pt, hpke_message());
}

#[test]
fn hpke() {
    open_each_other::<HpkeRustCrypto, HpkeLibcrux>(KemAlgorithm::XWingDraft06);
    open_each_other::<HpkeLibcrux, HpkeRustCrypto>(KemAlgorithm::XWingDraft06);
    open_each_other::<HpkeRustCrypto, HpkeLibcrux>(KemAlgorithm::DhKem25519);
    open_each_other::<HpkeLibcrux, HpkeRustCrypto>(KemAlgorithm::DhKem25519);
}

/// Whether hpke-rs's X-Wing DeriveKeyPair is draft-ietf-hpke-pq's, as crypto-kmp's is.
#[test]
fn hpke_x_wing_derive_key_pair_matches_crypto_kmp() {
    let hpke = Hpke::<HpkeRustCrypto>::new(Mode::Base, KemAlgorithm::XWingDraft06, KdfAlgorithm::HkdfSha256, AeadAlgorithm::Aes128Gcm);
    let pair = hpke.derive_key_pair(&hpke_ikm()).unwrap();
    let (_, pk) = hpke_x_wing_keys();
    assert_eq!(pair.public_key().as_slice(), pk.as_slice());
}
