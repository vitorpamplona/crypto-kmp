# benchmark-native

Native implementations of the post-quantum primitives crypto-kmp added (SHA-3, SHAKE, ML-KEM-768,
ML-DSA-44, X-Wing, HPKE with X-Wing and DHKEM(X25519)), measured with Criterion, to compare with
crypto-kmp's own `linuxX64` build (`./gradlew :benchmark:linuxX64PqBenchmark`). It is a plain Cargo
crate, outside the Gradle build, and nothing here is published. Results are in
[`BENCHMARKS.md`](../BENCHMARKS.md), "Post-quantum".

| Library | Crates | What it is | License |
|---|---|---|---|
| libcrux | `libcrux-ml-kem` 0.0.11, `libcrux-ml-dsa` 0.0.12, `libcrux-sha3` 0.0.12, `libcrux-kem` 0.0.10 | Cryspen's formally verified Rust, the versions MDK (Marmot's reference implementation) pins | Apache-2.0 |
| hpke-rs | `hpke-rs` 0.8.0 with `hpke-rs-rust-crypto` (MDK's backend) and `hpke-rs-libcrux` | RFC 9180 over a pluggable crypto backend | MPL-2.0 |
| RustCrypto | `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `sha3` 0.12.0, `shake` 0.1.0, `x-wing` 0.1.1 | pure Rust | Apache-2.0 OR MIT |
| AWS-LC | `aws-lc-rs` 1.20.0 (`aws-lc-sys` 0.48.0) | BoringSSL-derived C with assembly | ISC AND (Apache-2.0 OR ISC) |
| Criterion | `criterion` 0.8.2 (dev) | the harness | Apache-2.0 OR MIT |

Each Criterion group is named after the Kotlin benchmark it matches (`mlKem768Decaps`,
`hpkeXWingSeal`, ...) and does the same work per call: the same inputs as
`benchmark/src/commonMain/.../Inputs.kt`, keys parsed or expanded once outside the loop where the
library allows it, ML-DSA signing hedged, HPKE seal and open of the 64-byte message with a 16-byte
info and 16-byte AAD (HKDF-SHA256, AES-128-GCM). `tests/same_output.rs` checks that every library
derives the same keys, hashes and deterministic signature as crypto-kmp (fingerprints shared with
`benchmark/src/jvmTest/.../PostQuantumJvmTest.kt`) and that each one opens or decapsulates what
another produced.

Not here: OpenSSL. The system OpenSSL on Ubuntu 24.04 is 3.0.13, which has SHA-3 but no ML-KEM,
ML-DSA or HPKE (those came in OpenSSL 3.5), so it would only add a SHA-3 row; AWS-LC stands in for
a C implementation.

## Running

```bash
cargo test --release                      # same-output checks
cargo bench                               # libcrux with AVX2, as MDK's build gets it on x86_64
LIBCRUX_DISABLE_SIMD256=1 cargo bench     # libcrux's portable code (not in BENCHMARKS.md)
cargo bench -- mlKem768                   # one group
```

Criterion warms up for 3 s and measures for 5 s per benchmark; the HTML report lands in
`target/criterion/`. On a shared machine, build under the same lock as the Gradle builds and take
numbers only when the load is low, as `BENCHMARKS.md` describes.
