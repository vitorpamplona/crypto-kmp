# crypto-kmp

The cryptographic primitives behind [Quartz](https://github.com/vitorpamplona/quartz),
[mls-kmp](https://github.com/vitorpamplona/mls-kmp) (and through it marmot-kmp and cordn-kmp) and
[quic-kmp](https://github.com/vitorpamplona/quic-kmp), as a small Kotlin Multiplatform library with
no dependencies beyond the Kotlin stdlib. Published as `com.vitorpamplona.crypto:crypto` on Maven
Central and on Nostr + Blossom through [Magpie](https://github.com/vitorpamplona/magpie), the same
files on both (2.1.1 is on Nostr only). It has no Nostr in it, so Maven Central keeps it usable by
projects that don't use Magpie, and so are mls-kmp and quic-kmp, which depend on it. The code started in Quartz and moved here so a QUIC client (or
anything else) can hash, MAC and encrypt without pulling in a Nostr library.

## Layout

- `crypto/` — the library, in `com.vitorpamplona.crypto.*`: `sha2` (SHA-1/256/512, `sha256()`,
  `Sha256Midstate`, the JVM `Sha256Pool`), `digest` (`DigestInstance`, RIPEMD-160, Keccak), `mac`
  (`MacInstance`, HMAC), `kdf` (`Hkdf`, `Argon2id`: `Argon2idFill` over the `expect class
  Argon2Memory`, `Argon2Memory64` on a `LongArray` everywhere but Kotlin/JS, `Argon2Memory32` in
  `portableMain` on an `IntArray` there), `blake2` (`Blake2b`, internal: Argon2's hash), `aes`
  (`AESGCM`, `AESCBC`), `chacha` (ChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305),
  `curve25519` (X25519, Ed25519), `ec` (P-256
  and P-384 ECDH: `P256` and `P384`, over `EcCurve`, the group law both share, and `P256Field` and
  `P384Field`, room for ECDSA later; `P384Field28` on 28-bit limbs everywhere but Kotlin/JS,
  `P384Field13` in `portableMain` on 13-bit `Int` limbs there), `sha3`
  (SHA3-256/512, SHAKE128/256 over an unrolled Keccak-f[1600], the `expect class Keccak`:
  `Keccak64` on 25 `Long` lanes everywhere but Kotlin/JS, `Keccak32` in `portableMain` on 50
  bit-interleaved `Int` words there; `digest`'s `KeccakDigest` is the original-padding Bouncy
  Castle port), `mlkem` (`MlKem768`, `MlKem1024`, both thin objects over the internal
  `MlKemCore`), `mldsa` (`MlDsa44`, `MlDsa87`, both thin objects over the internal
  `MlDsaCore`), `xwing`
  (`XWing`), `hybrid` (`MlKem1024P384`), `hpke` (`Hpke`, RFC 9180 base mode), `random`
  (`RandomInstance`, `SecureRandom`), plus `SymmetricCipher` and `equalsConstantTime` at the root.
  The post-quantum objects take keys as bytes and also as prepared keys parsed once
  (`MlKem768.EncapsulationKey` / `DecapsulationKey`, `MlDsa44.PublicKey` / `PrivateKey`,
  `XWing.PublicKey` / `PrivateKey`, which `Hpke` takes too, as it does ML-KEM-1024's and
  MLKEM1024-P384's): each keeps the decoded key and its
  expanded matrix, the byte calls parse one and run the same Kotlin code where no platform
  backend took the bytes first, and the secret ones have
  `wipe()` (`AutoCloseable`); the public ones are equal when their encodings are, the secret
  ones only to themselves. The ML-KEM and ML-DSA ones (and X-Wing's X25519 half) keep a
  backend's parsed key in a `PlatformKeySlot`, made on first use and dropped and destroyed by
  `wipe()`, so a prepared call on JCA does not import the key again; a byte-array call destroys
  the provider key it made once done (`useOnce`).
- Source sets: `jvmAndroid` (JCA, shared by JVM and Android, including `JcaMlKem768`,
  `JcaMlKem1024`, `JcaMlDsa44`, `JcaMlDsa87` and `JcaX25519`: the actuals of the internal
  `platformMlKem768`, `platformMlKem1024`, `platformMlDsa44`, `platformMlDsa87`
  and `platformX25519` seams that the ML-KEM and ML-DSA objects, `X25519` and, through `XWingPlatform`,
  `XWing` call first, each over a parsed `PlatformKey`, and `JcaCheckVectors`, the Kotlin code's
  answers their first-use checks compare against, so no Kotlin ML-KEM or ML-DSA runs in a
  check; `JcaCheckVectorsTest` recomputes them); `nonJvmMain` (`AESGCM` over the
  platform's `gcmKey`, SHA-512 for Ed25519 and `SecureRandom` every other target uses) above
  `appleMain` (CommonCrypto where it has the algorithm, including AES-CTR under `CtrGcmKey` for
  GCM) and `portableMain` (the Kotlin digests, HMAC, AES-CBC and bitsliced `AesGcmKey` for the
  targets with no platform library). `portableMain` is above `linuxMain` (`getrandom`), `jsMain`
  and `wasmJsMain` (`crypto.getRandomValues`); those three bring only their entropy source,
  `mul64`, `mulHi` and `montgomeryMul`, their `Keccak` and `Argon2Memory` typealiases
  (`Keccak32` and `Argon2Memory32` on JS, `Keccak64` and `Argon2Memory64` elsewhere) and their `p384Field`.
- `benchmark/` — not published: kotlinx-benchmark against JCA and Bouncy Castle (JVM) and noble,
  TweetNaCl and node:crypto (JS), plus Wasm; results and the improvement list in `BENCHMARKS.md`.
  Its dependencies stay in that module; its tests check every library gives the same bytes.
- `benchmark-android/` — not published either: Jetpack Microbenchmark on a device, crypto-kmp
  against Android's JCA (AndroidOpenSSL) and Bouncy Castle, with the same operations and a
  same-bytes test. It needs a physical device for numbers; CI dry-runs it on an emulator.
- `scripts/wycheproof/generate.py` — turns Wycheproof's JSON into `commonTest` data; never edit
  the generated `Wycheproof*.kt` by hand. `scripts/cavp/generate_ecdh.py` does the same for NIST
  CAVP's P-256 and P-384 CDH vectors (`CavpP256Vectors.kt`, `CavpP384Vectors.kt`), and
  `scripts/pq/generate.py` for the ML-KEM, ML-DSA, X-Wing, MLKEM1024-P384 and HPKE vectors (`pqvectors/`).
  `scripts/argon2/generate.py` downloads and pins the
  published Argon2id and BLAKE2b vectors, and `scripts/argon2/derive.py` computes the cases they leave
  out with two other implementations that have to agree.
- `scripts/pq/fetch.py` — downloads the full official corpus (ACVP, CAVP, Wycheproof, CCTV,
  XKCP, the X-Wing, hybrid KEM and HPKE drafts) at pinned commits and checks every file against
  `scripts/pq/vectors.sha256`; `./gradlew :crypto:fullVectorsTest -PpqVectorsDir=<dir>` (JVM,
  package `fullvectors`, left out of `jvmTest`) runs all of it and fails when `<dir>` is missing.

## Rules

- **No dependencies** beyond the Kotlin stdlib (and, for tests, `kotlin-test`, plus AndroidX
  Test's runner and JUnit extension for the Android device tests). That is the point
  of the library: depending on it never brings anything else onto a classpath. A new dependency
  needs its license checked against its actual `LICENSE` file first, and a very good reason.
- **No Nostr, no app concerns.** No protocol names, no NIP references, no logging: a primitive
  can't tell an expected failure from an alarming one, so `decryptOrNull` returns `null` and the
  caller decides whether to log.
- **Constant time** for anything that touches secrets: no table lookups or branches indexed by
  key or data (see `AesBitsliced`, `Ghash`), and compare MACs and tags with `equalsConstantTime`.
  The one exception is which memory block Argon2id reads from the second half of its first pass on:
  RFC 9106 §3.4.1.3 derives it from the password, so no correct implementation avoids it. The
  arithmetic on the blocks keeps to the rule, and `Argon2id`'s KDoc and the README say so.
  Multiply secret `Long`s with `mul64`, not `*`: Kotlin/JS emulates `Long`, and its `*` branches
  on the values (zero, sign, size). Its add, subtract, bitwise ops and constant shifts are
  branch-free; `shr` by 32 or more tests the sign, so prefer `ushr` there. Widening tests the
  sign too: write `w.toUnsignedLong()` for a secret `Int` and `(b.toInt() and 0xFF).toLong()`
  for a secret `Byte` (`b.toUnsignedLong()`), never `toLong() and mask`; a JVM test greps for it.
  Multiply by a constant with few set bits (4, 5, 19) with shifts and adds (`times5`,
  `times19`), which cost far less than `mul64` on JS. Code that only needs the high half of an
  `Int` product takes `mulHi` (ML-KEM's compression), and a Montgomery product of `Int`s
  `montgomeryMul` (ML-DSA): the native 64-bit form off JS; on JS two `Math.imul`s and six
  float64 operations. That JS actual is the one exception to "no floating point on secrets":
  it is exact for every `Int` pair with a modulus below 2^23, and constant time because every
  double in it stays normal (never subnormal) and its result stays in `Int` range; its KDoc has
  both proofs, and `MlDsaMontgomeryTest` holds it to the 64-bit expression. Anything else
  that puts a secret through a `Double` needs the same proof and the maintainer's approval.
  (`montgomeryMul32`, eight `Math.imul`s, stays as the integer form the tests compare with.)
  A hot loop on JS keeps to `Int` (Keccak's 32-bit lanes, the bit packers' accumulators):
  every emulated `Long` operation allocates there. On Node.js an `IntArray` or `ByteArray`
  over 64 bytes costs 1-2 µs to allocate (its backing store lives outside V8's heap), so a
  hot operation allocates its polynomials and buffers once per call, not once per use
  (`Keccak32` keeps its state in arrays of at most 16 `Int`s). Check Wasm too when you reshape
  one: a second caller of a small helper can stop Binaryen inlining it, as one did to ML-KEM's
  base multiply (10-30% on Wasm).
- **Prefer the platform's implementation** where it is fast and present (JCA, CommonCrypto), and
  keep a pure-Kotlin one for the targets without it. "Fast" is measured, not assumed: Java 17's
  SunJCE ChaCha20-Poly1305 is slower than the Kotlin one, so `JcaChaCha20Poly1305` takes a named
  provider only when it wins (BoringSSL, or SunJCE with HotSpot's intrinsics) and checks its
  output against Kotlin's first. The post-quantum backends follow it per operation: OpenJDK's
  ML-KEM (SunJCE) and ML-DSA (SUN) from Java 21, 1.2-2x as fast as the Kotlin code, but not on
  17.0.21, where its backport is slower, nor for ML-KEM-1024 with a parsed key (`takesParsedKeys`)
  or inside MLKEM1024-P384, where it gains nothing and allocates more; Android's Conscrypt for X25519 and ML-DSA
  verification; never SunEC's X25519, which is slower than the Kotlin ladder. Keys go in as their
  RFC 9935, RFC 9881 and RFC 8410 encodings (X25519 as Conscrypt's "raw" keys where it takes
  them) and ML-KEM's m and ML-DSA's rnd through `GivenBytes`; the DER built for them is wiped,
  but only our copy: the `EncodedKeySpec` keeps one of its own that no API clears;
  what JCA can't do (an ML-DSA context, a key pair with its expanded private key) stays on Kotlin,
  and so does any call JCA throws on. An ML-KEM provider whose first-use check shows it refuses
  a bad ek and dk (`checksKeys`) gets the byte-array keys without the duplicate Kotlin key
  checks; Conscrypt's verification takes parsed ML-DSA keys only as AndroidOpenSSL (on HotSpot
  it is slower than the Kotlin code). `KotlinOnly.run` turns them off for a block: the checks and
  `PlatformBackendsTest`, which runs every shared post-quantum vector set both ways, use it.
  Every primitive gets known-answer vectors in
  `commonTest`, so each platform is held to the same bytes, plus a JVM test against JCA where JCA
  has the algorithm.
- `commonMain` and `commonTest` stay free of JVM-only APIs: the Linux, Apple and web targets
  compile them as common code. For `@Volatile` import `kotlin.concurrent.Volatile`; in tests use
  `assertTrue`, not `assert`.
- Apple code compiles on Linux as metadata (`:crypto:compileAppleMainKotlinMetadata`) but runs
  only on macOS: CI's `test-apple` job is where the CommonCrypto actuals execute.
- Android's own providers (AndroidOpenSSL) run only on a device: the host tests use the desktop
  JDK's. `androidDeviceTest` compiles commonTest (its tree is "test") plus a few Android-only
  checks, and CI's `test-android` job runs it on emulators at API 26 (minSdk) and 34.
- Code ported from elsewhere keeps its attribution (the AES and GHASH cores are BearSSL's, MIT).
- JVM target is 17: Quartz targets 17, and a dependency can't need a newer JVM than its user. CI,
  releases and Claude Code's web sessions build and test on JDK 25 (Temurin on Linux, Microsoft's on
  macOS, JetBrains' in web sessions, as in Quartz). The JVM target's main code compiles with
  `-Xjdk-release=17`, so a call to an API newer than Java 17 fails the build instead of a consumer's JVM; keep it.
- Before pushing: `./gradlew spotlessApply`, then
  `./gradlew :crypto:checkKotlinAbi :crypto:jvmTest :crypto:testAndroidHostTest :crypto:linuxX64Test :crypto:jsNodeTest :crypto:wasmJsNodeTest :crypto:compileAppleMainKotlinMetadata :benchmark:jvmTest :benchmark:jsNodeTest`
  (the pre-push hook runs these; `./gradlew installGitHook` installs it). CI also runs the JS and
  Wasm tests in headless Chrome (`:crypto:jsTest :crypto:wasmJsTest`).
- Compiler warnings are errors in every compilation (`warningsAsErrors`, on by default and
  forced on by the pre-push hook); pass `-PwarningsAsErrors=false` to turn it off while iterating.
- The web targets use no DOM: `kotlin.js.stdlib.dom.api.included=false` keeps
  `kotlin-dom-api-compat` out of the JS dependencies, and Wasm interop is `js("…")`, not
  `kotlinx-browser`. Kotlin/JS is slow on the Curve25519 tests (minutes, not seconds), hence
  the long Mocha timeout in `crypto/build.gradle.kts` and in `crypto/karma.config.d/`.
- **Explicit API mode** is on: every public declaration says `public`, and `crypto/api/` records
  the public ABI. A deliberate API change runs `./gradlew :crypto:updateKotlinAbi` and commits the
  new dump; anything that should not be API is `internal`.
- **Same behaviour on every platform** behind an `expect`: the same inputs accepted, the same
  exceptions. Wrong sizes and failed authentication throw `IllegalArgumentException` (wrap JCA's
  `GeneralSecurityException`), and `decryptOrNull` returns `null` for exactly the latter. Wipe
  secret temporaries (`fill(0)`) once done with them.
- Releases follow semantic versioning: a breaking change to the public API bumps the major
  version. Quartz, mls-kmp, quic-kmp, marmot-kmp, cordn-kmp and Amethyst pin a version and are
built to agree on it, so a breaking change needs matching releases there.
- Commits: conventional commits (`feat:`, `fix:`, …). Never `--no-verify`.

## Remotes and pull requests

The repo is on GitHub, `github.com/vitorpamplona/crypto-kmp`, which holds the canonical `main`, and
on nostr as a NIP-34 repository,
`nostr://npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/crypto-kmp`:
a push to that remote goes to its GRASP git servers and to GitHub. A PR can go out either way: a
GitHub PR (`gh`), or a nostr proposal (`ngit`, a `pr/…` branch, reviewed on
[gitworkshop.dev](https://gitworkshop.dev/npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/crypto-kmp)).
Remote names vary per clone, so identify them by URL. Open a PR only when the human you work for
asks, and before opening, revising or merging one by either path, use the `ngit-pr` skill.

## Releasing

Bump `VERSION_NAME` in `gradle.properties`, then push a `v<version>` tag. The
`create-release.yml` workflow runs the Apple tests on macOS, then two jobs that don't wait for each
other: `central` tests and publishes to Maven Central with vanniktech's plugin
(`publishAllPublicationsToMavenCentral`, signed with `SIGNING_PRIVATE_KEY`/`SIGNING_PASSWORD`,
uploaded with `SONATYPE_USERNAME`/`SONATYPE_PASSWORD`), and `nostr` tests, publishes to Nostr +
Blossom and opens the GitHub release. When one channel fails (Central's monthly upload limit, an
unanswered signer), re-run only that job. Both build the same sources, so their files are
byte-identical. Nostr publishing is Magpie's `publishToNostr` (the `com.vitorpamplona.magpie.publish`
plugin from the Gradle Plugin Portal, its version in `libs.versions.toml`). It uploads every
publication to the signer's Blossom servers (its kind 10063) and signs one release event (kind 3071)
for all of them, sent to the key's own relays (the ones `nostr.json` lists for it and its NIP-65
write relays); `magpie.indexRelays` is only where its relay list is looked up (`gradle.properties`).
It needs the `MAGPIE_BUNKER` secret, a NIP-46 `bunker://` URI for the release key, and refuses to
sign unless `vitorpamplona.com/.well-known/nostr.json` lists that key as `releases`. A release is
immutable: a tag that already has a release fails, so a bad release is fixed by a new version. To
try it locally: `./gradlew :crypto:publishToNostr --check-only` (everything but the upload and the
signatures) with `MAGPIE_BUNKER` or `MAGPIE_NSEC` set.
