//! The inputs of crypto-kmp's `:benchmark` module (its `Inputs.kt`), byte for byte, and the keys
//! every library here is given: the ones crypto-kmp derives from the same seeds, so each
//! benchmark does the same work on the same data.

use shake::{ExtendableOutput, Update, XofReader};

/// 1 KiB: byte i is i * 7.
pub fn message1k() -> Vec<u8> {
    (0..1024).map(|i| (i * 7) as u8).collect()
}

/// 16 bytes of AAD: 0xA0, 0xA1, ...
pub fn aad() -> Vec<u8> {
    (0..16).map(|i| (0xA0 + i) as u8).collect()
}

/// ML-KEM's 64-byte seed d || z.
pub fn ml_kem_seed() -> [u8; 64] {
    core::array::from_fn(|i| (i + 4) as u8)
}

pub fn ml_dsa_seed() -> [u8; 32] {
    core::array::from_fn(|i| (i + 5) as u8)
}

pub fn x_wing_seed() -> [u8; 32] {
    core::array::from_fn(|i| (i + 6) as u8)
}

pub fn hpke_ikm() -> Vec<u8> {
    (0..32).map(|i| (i + 7) as u8).collect()
}

/// HPKE's 64-byte message.
pub fn hpke_message() -> Vec<u8> {
    (0..64).map(|i| (i * 3) as u8).collect()
}

pub fn hpke_info() -> Vec<u8> {
    (0..16).map(|i| (0xB0 + i) as u8).collect()
}

/// The X-Wing private key crypto-kmp's `Hpke.deriveKeyPair` gives for [hpke_ikm]:
/// draft-ietf-hpke-pq's `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` under suite id
/// "KEM" || I2OSP(0x647a, 2).
pub fn hpke_x_wing_private() -> [u8; 32] {
    let mut shake = shake::Shake256::default();
    shake.update(&hpke_ikm());
    shake.update(b"HPKE-v1");
    shake.update(b"KEM");
    shake.update(&[0x64, 0x7a]);
    shake.update(&[0, 13]);
    shake.update(b"DeriveKeyPair");
    shake.update(&[0, 32]);
    let mut sk = [0u8; 32];
    shake.finalize_xof().read(&mut sk);
    sk
}

/// The X-Wing public key of a 32-byte private seed, through libcrux.
pub fn x_wing_public(seed: &[u8; 32]) -> Vec<u8> {
    let (_, pk) =
        libcrux_kem::key_gen_derand(libcrux_kem::Algorithm::XWingKemDraft06, seed).unwrap();
    pk.encode()
}

/// The SHA-256 of some bytes, in hex: how the tests compare long outputs with crypto-kmp's.
pub fn fingerprint(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}
