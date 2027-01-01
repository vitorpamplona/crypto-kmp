# crypto-kmp

[![GitHub downloads](https://img.shields.io/github/downloads/vitorpamplona/crypto-kmp/total?label=Downloads&labelColor=27303D&color=0D1117&logo=github&logoColor=FFFFFF&style=flat)](https://github.com/vitorpamplona/crypto-kmp/releases)
[![Last Version](https://img.shields.io/github/release/vitorpamplona/crypto-kmp.svg?maxAge=3600&label=Stable&labelColor=06599d&color=043b69)](https://github.com/vitorpamplona/crypto-kmp/releases/latest)
[![Maven Central](https://img.shields.io/maven-central/v/com.vitorpamplona.crypto/crypto?label=Maven%20Central&labelColor=27303D&color=0877d2)](https://central.sonatype.com/artifact/com.vitorpamplona.crypto/crypto)
[![Magpie](https://img.shields.io/github/v/release/vitorpamplona/crypto-kmp?label=Magpie%20%28Nostr%20%2B%20Blossom%29&labelColor=27303D&color=7a4fd6)](#install)
[![JitPack snapshots](https://img.shields.io/badge/snapshots-JitPack-27303D?labelColor=27303D&color=0877d2)](https://jitpack.io/#vitorpamplona/crypto-kmp)
[![CI](https://img.shields.io/github/actions/workflow/status/vitorpamplona/crypto-kmp/build.yml?labelColor=27303D)](https://github.com/vitorpamplona/crypto-kmp/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/github/license/vitorpamplona/crypto-kmp?labelColor=27303D&color=0877d2)](LICENSE)

Cryptographic primitives for Kotlin Multiplatform: JVM, Android, iOS, macOS, Linux, JavaScript
and Wasm. The library depends on nothing but the Kotlin stdlib. It uses the platform's implementation where
one is fast and available (JCA on the JVM and Android, CommonCrypto on Apple) and pure Kotlin
everywhere else. The AES and GHASH cores are constant-time.

It is the crypto layer of [Quartz](https://github.com/vitorpamplona/quartz) (the Nostr library
behind Amethyst), [mls-kmp](https://github.com/vitorpamplona/mls-kmp) (the MLS engine under
[marmot-kmp](https://github.com/vitorpamplona/marmot-kmp) and
[cordn-kmp](https://github.com/vitorpamplona/cordn-kmp)) and
[quic-kmp](https://github.com/vitorpamplona/quic-kmp).

## Install

Releases are published on Maven Central and on Nostr + Blossom, with the same files on both.
From Maven Central, nothing to set up:

```kotlin
dependencies {
    implementation("com.vitorpamplona.crypto:crypto:2.2.0")
}
```

Or from Nostr with [Magpie](https://github.com/vitorpamplona/magpie), whose settings plugin serves
the releases to Gradle as a Maven repository and accepts only the ones signed by the key that
`vitorpamplona.com/.well-known/nostr.json` names as `releases`, read from the relays that file
lists for it: no relay to configure. In `settings.gradle.kts`:

```kotlin
plugins {
    id("com.vitorpamplona.magpie") version "0.2.3"
}

magpie {
    group("com.vitorpamplona.crypto")
}
```

Magpie checks signatures inside the Gradle daemon, so Gradle has to run on Java 21 or newer
(your project can still target older Java with a toolchain).

The first resolution pins the release key and each version's manifest in `gradle/magpie.lock`;
commit it. Version 2.1.1 is on Nostr only; Maven Central has up to 2.1.0 and every release from
2.1.2 on. JitPack builds any commit:
[jitpack.io/#vitorpamplona/crypto-kmp](https://jitpack.io/#vitorpamplona/crypto-kmp).

| Requirement | |
|---|---|
| JVM | Java 17 |
| Android | minSdk 26 |
| Apple | iosArm64, iosSimulatorArm64, macosArm64 |
| Linux | linuxX64 |
| Web | js and wasmJs, in browsers and Node.js: any runtime with Web Crypto's `crypto.getRandomValues` (Node.js 19+, Deno and Bun too) |

## What's inside

| Primitive | Package | JVM / Android | Apple | Linux | JS / Wasm |
|---|---|---|---|---|---|
| SHA-256 one-shot (`sha256`, `sha256Into`) | `sha2` | JCA (pooled) | CommonCrypto | Kotlin | Kotlin |
| SHA-384 one-shot (`sha384`) | `sha2` | on `DigestInstance` | on `DigestInstance` | on `DigestInstance` | on `DigestInstance` |
| `DigestInstance` (SHA-1, SHA-256, SHA-384, SHA-512, RIPEMD-160), streaming, with `copy()` snapshots | `digest` | JCA (SHA), Kotlin (RIPEMD-160) | CommonCrypto (SHA), Kotlin (RIPEMD-160) | Kotlin | Kotlin |
| RIPEMD-160 (`RIPEMD160Digest`), Keccak (`KeccakDigest`) | `digest` | Kotlin | Kotlin | Kotlin | Kotlin |
| HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA384 / HMAC-SHA512 (`MacInstance`) | `mac` | JCA | CommonCrypto | Kotlin | Kotlin |
| HKDF (RFC 5869) and TLS 1.3 `expandLabel` | `kdf` | on `MacInstance` | on `MacInstance` | on `MacInstance` | on `MacInstance` |
| Argon2id (RFC 9106, `Argon2id`) | `kdf` | Kotlin | Kotlin | Kotlin | Kotlin |
| AES-GCM (any nonce length, 128-bit tag) | `aes` | JCA | CommonCrypto AES-CTR, Kotlin GHASH (constant-time) | Kotlin, constant-time | Kotlin, constant-time |
| AES-CBC with PKCS#7 | `aes` | JCA | CommonCrypto | Kotlin, constant-time | Kotlin, constant-time |
| ChaCha20, Poly1305 | `chacha` | Kotlin | Kotlin | Kotlin | Kotlin |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | `chacha` | JCA where it is native or vectorised, else Kotlin | Kotlin | Kotlin | Kotlin |
| X25519, Ed25519 | `curve25519` | Kotlin (Ed25519 hashes with JCA); X25519 on Android's Conscrypt where it has it | Kotlin | Kotlin | Kotlin |
| P-256 (secp256r1) ECDH (`P256`) | `ec` | Kotlin | Kotlin | Kotlin | Kotlin |
| P-384 (secp384r1) ECDH (`P384`) | `ec` | Kotlin | Kotlin | Kotlin | Kotlin |
| SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202; `Shake` for incremental use) | `sha3` | Kotlin | Kotlin | Kotlin | Kotlin |
| ML-KEM-768 (FIPS 203, `MlKem768`) | `mlkem` | JCA on Java 21+ (encapsulate, decapsulate), else Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time |
| ML-KEM-1024 (FIPS 203, `MlKem1024`) | `mlkem` | JCA on Java 21+ (encapsulate, decapsulate; with a byte-array key, as a parsed key is as fast on Kotlin), else Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time |
| ML-DSA-44 (FIPS 204, pure, hedged or deterministic, `MlDsa44`) | `mldsa` | JCA on Java 21+ (sign; verify of a byte-array key, as a parsed key verifies faster on Kotlin; empty context), Android's Conscrypt (verify), else Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time |
| ML-DSA-87 (FIPS 204, pure, hedged or deterministic, `MlDsa87`) | `mldsa` | as ML-DSA-44 | Kotlin, constant-time | Kotlin, constant-time | Kotlin, constant-time |
| X-Wing (draft-connolly-cfrg-xwing-kem-06, `XWing`) | `xwing` | on the ML-KEM and X25519 above | Kotlin | Kotlin | Kotlin |
| MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems, `MlKem1024P384`) | `hybrid` | Kotlin | Kotlin | Kotlin | Kotlin |
| HPKE base mode (RFC 9180; DHKEM(X25519), X-Wing, ML-KEM-1024 or MLKEM1024-P384, HKDF-SHA256/384/512, AES-GCM, ChaCha20-Poly1305, export-only) | `hpke` | on the above | on the above | on the above | on the above |
| Secure random (`RandomInstance`) | `random` | `java.security.SecureRandom` | `SecRandomCopyBytes` | `getrandom(2)` | `crypto.getRandomValues` |

Packages are under `com.vitorpamplona.crypto`.

On the JVM and Android, ChaCha20-Poly1305 (and XChaCha20-Poly1305, which runs on it) calls JCA
only where JCA is faster: Android's BoringSSL on API 28+, a bundled Conscrypt, or SunJCE when
HotSpot compiles both ChaCha20 and Poly1305 to vector instructions (JDK 20+ on a CPU with them).
Java 17's SunJCE is pure Java and slower than the Kotlin code, so there the Kotlin code runs.
The provider is picked by name and checked against the Kotlin output once, at first use.

ML-KEM and ML-DSA do the same with OpenJDK's own (SunJCE and SUN, in JDK 24+ and the
21.0.13 backport), up to 2x as fast as the Kotlin code from Java 21, for more memory (BENCHMARKS.md); key
generation, an ML-DSA context string and Java 17 (whose 17.0.21 backport is slower) keep the
Kotlin code, and so do ML-KEM-1024 with a parsed key and MLKEM1024-P384.
X-Wing's ML-KEM half, and through it HPKE's X-Wing suite, runs on the same. X25519 calls Android's
Conscrypt (BoringSSL) where the device has it, never OpenJDK's, which is slower than the Kotlin
ladder. Each operation is checked once, at first use, against the Kotlin code's output for fixed
inputs (stored, so the check runs no Kotlin ML-KEM or ML-DSA), and any call the provider throws
on runs the Kotlin code, so the bytes and exceptions are the same everywhere.

X-Wing, MLKEM1024-P384, and HPKE with either of them or with ML-KEM-1024, follow IETF drafts
(draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems and draft-ietf-hpke-pq), not
finished standards. If a draft changes, a later release may give other bytes, and what was encrypted
with an earlier one may not open.

On the web everything but the random numbers is Kotlin: Web Crypto's digests and ciphers are
async-only (they return a `Promise`), so they can't sit behind this synchronous API. Kotlin/JS has
no 64-bit integers and emulates `Long`, which makes the 64-bit arithmetic of SHA-512, GHASH,
Poly1305 and Curve25519 slower there than anywhere else: an X25519 or Ed25519 operation takes tens
of milliseconds in Node.js. SHA-3, SHAKE and the ML-KEM and ML-DSA arithmetic avoid `Long` there:
Kotlin/JS gets a 32-bit Keccak-f[1600] and Montgomery products built from `Math.imul`, and Argon2id
a 32-bit core of its own. Kotlin/Wasm runs 64-bit arithmetic natively, so prefer `wasmJs` where the
others are on a hot path. The emulated `Long` multiply also branches on its operands, so every
product of secrets here goes through a branch-free multiply on Kotlin/JS instead.

## Usage

```kotlin
import com.vitorpamplona.crypto.aes.AESGCM
import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.digest.DigestInstance
import com.vitorpamplona.crypto.ec.P256
import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.kdf.Argon2id
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.mac.MacInstance
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.xwing.XWing

val digest = sha256("hello".encodeToByteArray())

val macKey = RandomInstance.bytes(32)
val mac = MacInstance("HmacSHA256", macKey)
mac.update(message)
val tag = mac.doFinal()

// A running transcript hash, snapshotted without finishing it, as TLS 1.3 does.
val transcript = DigestInstance("SHA-384")
transcript.update(clientHello)
val helloHash = transcript.copy().digest() // transcript carries on

val hkdf = Hkdf() // HMAC-SHA256
val okm = hkdf.expand(hkdf.extract(ikm, salt), info, 42)

// A key from a password: slow, and 64 MiB of memory, on purpose. Keep the salt and the parameters
// with whatever the key protects; the same ones give the same key.
val salted = RandomInstance.bytes(16)
val passwordKey = Argon2id.derive(password.encodeToByteArray(), salted, memoryKiB = 65536, iterations = 3, parallelism = 4)

// One key per algorithm, and a fresh nonce for every message: never encrypt twice
// under the same key and nonce.
val aesKey = RandomInstance.bytes(32)
val aesNonce = RandomInstance.bytes(12)
val sealed = AESGCM(aesKey, aesNonce).encrypt(plaintext, aad) // ciphertext || 16-byte tag
val opened = AESGCM(aesKey, aesNonce).decryptOrNull(sealed, aad) // null when the tag doesn't verify

val chachaKey = RandomInstance.bytes(32)
val chachaNonce = RandomInstance.bytes(12)
val boxed = ChaCha20Poly1305.encrypt(plaintext, aad, chachaNonce, chachaKey)
val unboxed = ChaCha20Poly1305.decryptOrNull(boxed, aad, chachaNonce, chachaKey)

val alice = X25519.generateKeyPair()
val bob = X25519.generateKeyPair()
val shared = X25519.dh(alice.privateKey, bob.publicKey)

val signer = Ed25519.generateKeyPair()
val signature = Ed25519.sign(message, signer.privateKey)
check(Ed25519.verify(message, signature, signer.publicKey))

// P-256 ECDH with TLS 1.3's encodings: a 65-byte uncompressed public key, a 32-byte x-coordinate.
val ours = P256.generateKeyPair()
val theirs = P256.generateKeyPair()
val p256Shared = P256.dh(ours.privateKey, theirs.publicKey) // throws on an invalid peer point

// Post-quantum keys are byte arrays too. A key used more than once can be parsed once: the
// parsed form keeps the decoded key and its expanded matrix, which is most of each call's work.
val kem = MlKem768.generateKeyPair()
val encapsulationKey = MlKem768.EncapsulationKey.fromBytes(kem.encapsulationKey) // runs FIPS 203's key check
val sent = MlKem768.encapsulate(encapsulationKey)
MlKem768.DecapsulationKey.fromBytes(kem.decapsulationKey).use { dk -> // use { } wipes it
    check(MlKem768.decapsulate(dk, sent.ciphertext).contentEquals(sent.sharedSecret))
}
val xWing = XWing.PrivateKey.fromBytes(XWing.generateKeyPair().privateKey) // expanded once
val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
val box = hpke.seal(xWing.publicKey, info, aad, plaintext)
val letter = hpke.open(box.enc, xWing, info, aad, box.ciphertext)
val dsa = MlDsa44.PrivateKey.fromBytes(MlDsa44.generateKeyPair().privateKey)
val pqSignature = MlDsa44.sign(dsa, message)
// Parsed public keys are equal when their encodings are (usable as map keys); secret ones only
// to themselves.
check(encapsulationKey == MlKem768.EncapsulationKey.fromBytes(kem.encapsulationKey))
```

Every platform accepts and rejects the same inputs, with the same exceptions:

- A wrong key, nonce or IV size throws `IllegalArgumentException`, from the constructor or call
  that receives it.
- `decrypt` throws `IllegalArgumentException` when a tag doesn't verify, padding is bad or the
  input is too short (on the JVM, JCA's exception is its `cause`). `decryptOrNull` returns `null`
  for exactly those cases and logs nothing.
- `DigestInstance` and `MacInstance` take the algorithms in the table above, by their JCA names
  (case-insensitive), and throw `IllegalArgumentException` for any other.

`Argon2id.derive` takes any password, the empty one included, and uses its bytes as they are; it
throws `IllegalArgumentException` for parameters outside RFC 9106's limits, a salt under 8 bytes or
memory over `MAX_MEMORY_KIB`: 8 GiB, but 1 GiB on Wasm, where an array can't be larger. Memory the
device can't provide fails with the platform's own error, so choose
parameters its slowest device can afford, and never take them from someone you don't trust. Its
lanes run one after the other, so `parallelism` changes the result, not the time. From the second
half of its first pass on, Argon2id reads memory at addresses that depend on the password: RFC 9106
defines it that way, and it is the one primitive here whose memory accesses are not constant-time.

An `AESGCM` instance holds one key and one nonce, so it encrypts once: a second `encrypt` throws
`IllegalStateException` instead of reusing the nonce. Decrypt with it as often as needed. That
guard only sees one instance: two instances built from the same key and nonce still reuse it, so
draw a fresh random nonce (or a counter that never repeats under the key) for every message. The
default nonce is 16 random bytes. AES-CBC is not authenticated: pair it with a MAC
(encrypt-then-MAC), or its padding errors become a padding oracle.

`Ed25519.verify` follows RFC 8032 and additionally rejects non-canonical and small-order public
keys and `R` values, as libsodium does. `Ed25519.sign` derives the public key from the seed half
of the 64-byte private key and never trusts the stored half.

## Testing

Every primitive has known-answer vectors in `commonTest`, run on every platform: FIPS 180-4,
FIPS 197, NIST SP 800-38A (CBC) and the GCM specification's test cases, RFC 2202, RFC 4231,
RFC 5869, RFC 7748, RFC 8032, RFC 8439 (including the Poly1305 edge cases of Appendix A.3),
RFC 9001 (`expandLabel`), draft-irtf-cfrg-xchacha, the RIPEMD-160 and Keccak reference vectors.
On top of those, every platform runs Project Wycheproof's 2,931 vectors for AES-GCM, AES-CBC,
ChaCha20-Poly1305, XChaCha20-Poly1305, X25519, Ed25519, HMAC and HKDF: the counter wraps, odd
nonce sizes, modified tags, bad padding, low-order and non-canonical points and malleable
signatures that spec vectors miss (`scripts/wycheproof/generate.py` regenerates them). The web
targets run all of it in Node.js and in headless Chrome.
P-256 and P-384 ECDH each run NIST CAVP's 25 KAS ECC CDH primitive vectors, RFC 5903 §8.1 and
§8.2, and Wycheproof's 355 `ecdh_secp256r1_ecpoint` and 790 `ecdh_secp384r1_ecpoint` vectors,
every invalid-curve and badly encoded point among them rejected, and the JVM checks them against
JCA's ECDH on random keys.
ML-KEM-768, ML-KEM-1024, ML-DSA-44 and ML-DSA-87 run a subset of NIST's ACVP vectors (key generation, deterministic
encapsulation, decapsulation with implicit rejection, both key checks; key generation, signing
through the external, internal and external-mu interfaces, deterministic and hedged, and
verification) and of Wycheproof's `mlkem_768_*`, `mlkem_1024_*`, `mldsa_44_*` and `mldsa_87_*` sets (modulus overflows,
malleable ciphertexts, invalid hint encodings, infinity-norm violations, malformed keys);
`scripts/pq/generate.py` picks the subset and replaces large expected outputs by their SHA-256.
X-Wing runs the vectors of draft-connolly-cfrg-xwing-kem-06, MLKEM1024-P384 those of
draft-irtf-cfrg-concrete-hybrid-kems with the negative ones, HPKE the RFC 9180 base-mode
DHKEM(X25519) vectors for every KDF and AEAD pair and draft-ietf-hpke-pq's for X-Wing,
ML-KEM-1024 and MLKEM1024-P384, and SHA-3 the FIPS 202 examples. The
compression and decomposition helpers are checked against the FIPS formulas across `Z_q`.
Argon2id runs RFC 9106 §5.3, with the memory after each pass, and the published vectors of the
reference implementation, golang.org/x/crypto and libsodium; `scripts/argon2/derive.py` adds what
those leave out (the least memory, short and long outputs, empty, blank, long and non-ASCII
passwords), each answer computed with the reference C code and with OpenSSL. BLAKE2b, which Argon2
is built on and which is internal, runs RFC 7693 Appendix A and its authors' known answers, and the
JVM compares Argon2id with Bouncy Castle on random inputs.
Each primitive also has negative tests (tampered tags, bad padding, wrong sizes, low-order and
non-canonical points), and JVM tests compare AES, ChaCha20-Poly1305, X25519, Ed25519, SHA and
HMAC with JCA on random inputs.

The full official sets for SHA-3, SHAKE, ML-KEM-768, ML-KEM-1024, ML-DSA-44, ML-DSA-87, X-Wing, MLKEM1024-P384, HPKE and HKDF are too
large for `commonTest`, so a separate JVM task runs them from a downloaded corpus: every
ML-KEM-768, ML-KEM-1024, ML-DSA-44 and ML-DSA-87 ACVP group (including the `-tr1` revisions), all their Wycheproof
cases, NIST CAVP and ACVP SHA-3/SHAKE (Monte Carlo, variable output, large-data tests), the
Keccak team's KATs, C2SP CCTV (sequence hashes, modulus, strcmp, unlucky sampling, the ML-DSA
accumulated vectors), Go's accumulated ML-KEM test, the X-Wing draft, RFC 9180 and hpke-pq
vectors, and Wycheproof's `hpke_x25519_*` and `hkdf_*` files. A group the library does not
implement is reported as not applicable, with the reason.

```bash
python3 -I scripts/pq/fetch.py /path/to/pq-vectors      # pinned commits, checked against scripts/pq/vectors.sha256
./gradlew :crypto:fullVectorsTest -PpqVectorsDir=/path/to/pq-vectors   # or PQ_VECTORS_DIR; -PpqVectorsLong=true adds the 1M-test runs
```

The summary table lands in `crypto/build/reports/fullVectorsTest/summary.txt`.

## Performance

[BENCHMARKS.md](BENCHMARKS.md) compares crypto-kmp with JCA and Bouncy Castle on the JVM, and with
noble, TweetNaCl and node:crypto on Node.js. In short: on the JVM it matches JCA where it wraps it
and beats Bouncy Castle on everything but Curve25519; Kotlin/Wasm beats noble on most operations;
Kotlin/JS is several times slower than noble, so prefer `wasmJs` on the web.

## Developer Setup

```bash
./gradlew installGitHook            # pre-commit (spotless) and pre-push (tests) hooks
./gradlew spotlessApply
./gradlew :crypto:jvmTest :crypto:testAndroidHostTest :crypto:linuxX64Test
./gradlew :crypto:jsTest :crypto:wasmJsTest        # Node.js and headless Chrome (jsNodeTest, wasmJsNodeTest for Node only)
./gradlew :crypto:compileAppleMainKotlinMetadata   # Apple code, compiled on any host
./gradlew :crypto:checkKotlinAbi    # public API matches crypto/api; updateKotlinAbi to accept a change
./gradlew :crypto:iosSimulatorArm64Test :crypto:macosArm64Test   # macOS only
./gradlew :crypto:connectedAndroidDeviceTest   # the shared tests on a connected Android device or emulator
```

## Versioning

Releases follow [semantic versioning](https://semver.org/): a breaking change to the public API
bumps the major version. Each release is tagged `v<version>` and listed on the
[releases page](https://github.com/vitorpamplona/crypto-kmp/releases). The public API is recorded
in `crypto/api/` and checked by `checkKotlinAbi`, so a change to it shows up in review.

## License

MIT, see [LICENSE](LICENSE). Ported code keeps its attribution in the source:

- The constant-time AES (`aes/AesBitsliced.kt`) and GHASH (`aes/Ghash.kt`) are ports of
  BearSSL's `aes_ct64` and `ghash_ctmul64`, Copyright (c) 2016 Thomas Pornin, MIT.
- `GeneralDigest`, `RIPEMD160Digest`, `KeccakDigest` and `Digest` are ports of Bouncy Castle's,
  Copyright (c) 2000-2024 The Legion of the Bouncy Castle Inc., MIT.
- Poly1305 follows Andrew Moon's poly1305-donna-32 (public domain / MIT).
- ML-KEM and ML-DSA follow the pq-crystals Kyber and Dilithium reference implementations
  (public domain / CC0).
- The Argon2id test vectors in `crypto/src/commonTest/.../kdf/` and `crypto/src/jvmTest/.../kdf/` are
  RFC 9106's, the Argon2 reference implementation's (CC0 / Apache License 2.0), golang.org/x/crypto's
  (Copyright 2009 The Go Authors, BSD 3-clause) and libsodium's (Copyright (c) 2013-2026 Frank Denis,
  ISC); the BLAKE2b ones in `.../blake2/` are the BLAKE2 authors' (CC0).
- The test vectors in `crypto/src/commonTest/.../pqvectors/` are NIST ACVP's (a work of the US
  government), Project Wycheproof's (Apache License 2.0), draft-connolly-cfrg-xwing-kem-06's and
  RFC 9180's.
- The test vectors in `crypto/src/commonTest/.../wycheproof/` are Project Wycheproof's,
  Copyright Google LLC, Apache License 2.0 (its `LICENSE` is next to them).
- The Curve25519 field and point arithmetic follow TweetNaCl and ref10 (both public domain).
- P-256's and P-384's point arithmetic follows the complete formulas of Renes, Costello and Batina,
  "Complete addition formulas for prime order elliptic curves" (EUROCRYPT 2016), Algorithms 4
  and 6. Its CDH test vectors are NIST CAVP's (a work of the US government).
