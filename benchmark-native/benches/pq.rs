//! Criterion benchmarks of the post-quantum operations crypto-kmp's `:benchmark` module measures,
//! with the same inputs and the same work per call: keys parsed once beforehand, fresh randomness
//! for every encapsulation and hedged signature. Groups are named as the Kotlin benchmarks are
//! (`mlKem768Encaps`, ...), and each function is one library.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use crypto_kmp_benchmark_native::*;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_crypto::{HpkeCrypto, HpkeDefaultPrng};
use hpke_rs_libcrux::HpkeLibcrux;
use hpke_rs_rust_crypto::HpkeRustCrypto;
use ml_kem::kem::{Decapsulate, Encapsulate};
use sha3::Digest;
use shake::{ExtendableOutput, Update, XofReader};

fn hashes(c: &mut Criterion) {
    let m = message1k();

    let mut g = c.benchmark_group("sha3256");
    g.bench_function("libcrux", |b| b.iter(|| libcrux_sha3::sha256(black_box(&m))));
    g.bench_function("RustCrypto", |b| b.iter(|| sha3::Sha3_256::digest(black_box(&m))));
    g.bench_function("aws-lc-rs", |b| {
        b.iter(|| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA3_256, black_box(&m)))
    });
    g.finish();

    let mut g = c.benchmark_group("sha3512");
    g.bench_function("libcrux", |b| b.iter(|| libcrux_sha3::sha512(black_box(&m))));
    g.bench_function("RustCrypto", |b| b.iter(|| sha3::Sha3_512::digest(black_box(&m))));
    g.bench_function("aws-lc-rs", |b| {
        b.iter(|| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA3_512, black_box(&m)))
    });
    g.finish();

    let mut g = c.benchmark_group("shake128");
    g.bench_function("libcrux", |b| b.iter(|| libcrux_sha3::shake128::<32>(black_box(&m))));
    g.bench_function("RustCrypto", |b| {
        b.iter(|| {
            let mut out = [0u8; 32];
            let mut h = shake::Shake128::default();
            h.update(black_box(&m));
            h.finalize_xof().read(&mut out);
            out
        })
    });
    g.finish();

    let mut g = c.benchmark_group("shake256");
    g.bench_function("libcrux", |b| b.iter(|| libcrux_sha3::shake256::<64>(black_box(&m))));
    g.bench_function("RustCrypto", |b| {
        b.iter(|| {
            let mut out = [0u8; 64];
            let mut h = shake::Shake256::default();
            h.update(black_box(&m));
            h.finalize_xof().read(&mut out);
            out
        })
    });
    g.finish();
}

fn ml_kem(c: &mut Criterion) {
    use libcrux_ml_kem::mlkem768;
    let seed = ml_kem_seed();

    // libcrux: keys as its typed byte arrays.
    let lc = mlkem768::generate_key_pair(seed);
    let (lc_ct, _) = mlkem768::encapsulate(lc.public_key(), [7u8; 32]);

    // RustCrypto: parsed keys (the encapsulation key holds t in NTT form and the expanded matrix A).
    let rc_dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed.into());
    let rc_ek = rc_dk.encapsulation_key().clone();
    let (rc_ct, _) = rc_ek.encapsulate();

    // aws-lc-rs: the expanded decapsulation key and the encapsulation key, each from its bytes
    // (crypto-kmp's and libcrux's are the same).
    let aws_dk = aws_lc_rs::kem::DecapsulationKey::new(
        &aws_lc_rs::kem::ML_KEM_768,
        lc.private_key().as_slice(),
    )
    .unwrap();
    let aws_ek = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, lc.public_key().as_slice()).unwrap();
    let (aws_ct, _) = aws_ek.encapsulate().unwrap();
    let aws_ct = aws_ct.as_ref().to_vec();

    let mut g = c.benchmark_group("mlKem768KeyGen");
    g.bench_function("libcrux", |b| b.iter(|| mlkem768::generate_key_pair(black_box(seed))));
    g.bench_function("RustCrypto", |b| {
        b.iter(|| ml_kem::ml_kem_768::DecapsulationKey::from_seed(black_box(seed).into()))
    });
    // aws-lc-rs takes no seed: a fresh pair from its DRBG.
    g.bench_function("aws-lc-rs", |b| {
        b.iter(|| aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_768).unwrap())
    });
    g.finish();

    let mut g = c.benchmark_group("mlKem768Encaps");
    g.bench_function("libcrux", |b| {
        b.iter(|| mlkem768::encapsulate(lc.public_key(), rand::random::<[u8; 32]>()))
    });
    g.bench_function("RustCrypto", |b| b.iter(|| rc_ek.encapsulate()));
    g.bench_function("aws-lc-rs", |b| b.iter(|| aws_ek.encapsulate().unwrap()));
    g.finish();

    let mut g = c.benchmark_group("mlKem768Decaps");
    g.bench_function("libcrux", |b| b.iter(|| mlkem768::decapsulate(lc.private_key(), &lc_ct)));
    g.bench_function("RustCrypto", |b| b.iter(|| rc_dk.decapsulate(&rc_ct)));
    g.bench_function("aws-lc-rs", |b| {
        b.iter(|| aws_dk.decapsulate(aws_ct.as_slice().into()).unwrap())
    });
    g.finish();
}

fn ml_dsa(c: &mut Criterion) {
    use libcrux_ml_dsa::ml_dsa_44;
    use ml_dsa::signature::{Keypair, Verifier};
    let seed = ml_dsa_seed();
    let m = message1k();

    let lc = ml_dsa_44::generate_key_pair(seed);
    let lc_sig = ml_dsa_44::sign(&lc.signing_key, &m, b"", [9u8; 32]).unwrap();

    let rc = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed.into());
    let rc_vk = rc.verifying_key();
    let rc_sig = rc.expanded_key().sign_deterministic(&m, b"").unwrap();

    let aws = aws_lc_rs::signature::PqdsaKeyPair::from_seed(
        &aws_lc_rs::signature::ML_DSA_44_SIGNING,
        &seed,
    )
    .unwrap();
    let mut aws_sig = vec![0u8; 2420];
    aws.sign(&m, &mut aws_sig).unwrap();
    let aws_pk = aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ML_DSA_44,
        lc.verification_key.as_slice().to_vec(),
    );

    let mut g = c.benchmark_group("mlDsa44KeyGen");
    g.bench_function("libcrux", |b| b.iter(|| ml_dsa_44::generate_key_pair(black_box(seed))));
    g.bench_function("RustCrypto", |b| {
        b.iter(|| ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&black_box(seed).into()))
    });
    g.bench_function("aws-lc-rs", |b| {
        b.iter(|| {
            aws_lc_rs::signature::PqdsaKeyPair::from_seed(
                &aws_lc_rs::signature::ML_DSA_44_SIGNING,
                black_box(&seed),
            )
            .unwrap()
        })
    });
    g.finish();

    // Hedged: 32 fresh random bytes per signature, FIPS 204's default.
    let mut g = c.benchmark_group("mlDsa44Sign");
    g.bench_function("libcrux", |b| {
        b.iter(|| ml_dsa_44::sign(&lc.signing_key, &m, b"", rand::random::<[u8; 32]>()).unwrap())
    });
    g.bench_function("RustCrypto", |b| {
        let mut rng = rand10::rng();
        b.iter(|| rc.expanded_key().sign_randomized(&m, b"", &mut rng).unwrap())
    });
    g.bench_function("aws-lc-rs", |b| {
        let mut sig = vec![0u8; aws_sig.len()];
        b.iter(|| aws.sign(&m, &mut sig).unwrap())
    });
    g.finish();

    let mut g = c.benchmark_group("mlDsa44Verify");
    g.bench_function("libcrux", |b| {
        b.iter(|| ml_dsa_44::verify(&lc.verification_key, &m, b"", &lc_sig).unwrap())
    });
    g.bench_function("RustCrypto", |b| b.iter(|| rc_vk.verify(&m, &rc_sig).unwrap()));
    g.bench_function("aws-lc-rs", |b| b.iter(|| aws_pk.verify(&m, &aws_sig).unwrap()));
    g.finish();
}

fn x_wing(c: &mut Criterion) {
    use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
    use x_wing::{Decapsulate as _, Decapsulator as _, Encapsulate as _};
    let seed = x_wing_seed();
    let mut rng10 = rand10::rng();

    let (lc_sk, lc_pk) = libcrux_kem::key_gen_derand(Algorithm::XWingKemDraft06, &seed).unwrap();
    let lc_pk = PublicKey::decode(Algorithm::XWingKemDraft06, &lc_pk.encode()).unwrap();
    let lc_sk = PrivateKey::decode(Algorithm::XWingKemDraft06, &lc_sk.encode()).unwrap();
    let (_, lc_ct) = lc_pk.encapsulate(&mut rng10).unwrap();
    let lc_ct = Ct::decode(Algorithm::XWingKemDraft06, &lc_ct.encode()).unwrap();

    let rc_dk = x_wing::DecapsulationKey::from(seed);
    let rc_ek = rc_dk.encapsulation_key().clone();
    let (rc_ct, _) = rc_ek.encapsulate();

    let mut g = c.benchmark_group("xWingKeyGen");
    g.bench_function("libcrux", |b| {
        b.iter(|| libcrux_kem::key_gen_derand(Algorithm::XWingKemDraft06, black_box(&seed)).unwrap())
    });
    g.bench_function("RustCrypto", |b| b.iter(|| x_wing::DecapsulationKey::from(black_box(seed))));
    g.finish();

    let mut g = c.benchmark_group("xWingEncaps");
    g.bench_function("libcrux", |b| b.iter(|| lc_pk.encapsulate(&mut rng10).unwrap()));
    g.bench_function("RustCrypto", |b| b.iter(|| rc_ek.encapsulate()));
    g.finish();

    // Both expand the 32-byte private seed on every call, as crypto-kmp does.
    let mut g = c.benchmark_group("xWingDecaps");
    g.bench_function("libcrux", |b| b.iter(|| lc_ct.decapsulate(&lc_sk).unwrap()));
    g.bench_function("RustCrypto", |b| b.iter(|| rc_dk.decapsulate(&rc_ct)));
    g.finish();
}

/// One HPKE suite in one hpke-rs backend, with crypto-kmp's keys and a message sealed once.
struct Suite<C: HpkeCrypto + 'static> {
    hpke: Hpke<C>,
    pk: HpkePublicKey,
    sk: HpkePrivateKey,
    enc: Vec<u8>,
    ct: Vec<u8>,
}

fn suite<C: HpkeDefaultPrng + 'static>(kem: KemAlgorithm) -> Suite<C> {
    let mut hpke = Hpke::<C>::new(Mode::Base, kem, KdfAlgorithm::HkdfSha256, AeadAlgorithm::Aes128Gcm);
    let (sk, pk) = match kem {
        KemAlgorithm::XWingDraft06 => {
            let sk = hpke_x_wing_private();
            (HpkePrivateKey::new(sk.to_vec()), HpkePublicKey::new(x_wing_public(&sk)))
        }
        _ => {
            hpke.derive_key_pair(&hpke_ikm()).unwrap().into_keys()
        }
    };
    let (enc, ct) = hpke
        .seal(&pk, &hpke_info(), &aad(), &hpke_message(), None, None, None)
        .unwrap();
    Suite { hpke, pk, sk, enc, ct }
}

fn hpke_bench<C: HpkeDefaultPrng + 'static>(c: &mut Criterion, name: &str) {
    let (info, aad, m) = (hpke_info(), aad(), hpke_message());
    for (kem, label) in [(KemAlgorithm::XWingDraft06, "XWing"), (KemAlgorithm::DhKem25519, "X25519")] {
        let mut s = suite::<C>(kem);
        if kem == KemAlgorithm::XWingDraft06 {
            c.benchmark_group("hpkeXWingDeriveKeyPair")
                .bench_function(name, |b| b.iter(|| s.hpke.derive_key_pair(&hpke_ikm()).unwrap()));
        }
        c.benchmark_group(format!("hpke{label}Seal")).bench_function(name, |b| {
            b.iter(|| s.hpke.seal(&s.pk, &info, &aad, &m, None, None, None).unwrap())
        });
        c.benchmark_group(format!("hpke{label}Open")).bench_function(name, |b| {
            b.iter(|| s.hpke.open(&s.enc, &s.sk, &info, &aad, &s.ct, None, None, None).unwrap())
        });
    }
}

fn hpke(c: &mut Criterion) {
    hpke_bench::<HpkeRustCrypto>(c, "hpke-rs (RustCrypto)");
    hpke_bench::<HpkeLibcrux>(c, "hpke-rs (libcrux)");
}

fn config() -> Criterion {
    // As the JMH runs: 3 s of warm-up, then 5 s of measurement.
    Criterion::default()
        .warm_up_time(std::time::Duration::from_secs(3))
        .measurement_time(std::time::Duration::from_secs(5))
}

criterion_group! {
    name = benches;
    config = config();
    targets = hashes, ml_kem, ml_dsa, x_wing, hpke
}
criterion_main!(benches);
