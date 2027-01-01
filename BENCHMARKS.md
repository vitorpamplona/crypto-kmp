# Benchmarks

How crypto-kmp compares with the libraries a JVM or JavaScript developer would otherwise use.
The `:benchmark` module runs them (it is not published, so none of these libraries reach the
library's users):

```bash
./gradlew :benchmark:jvmBenchmark      # JMH: crypto-kmp, JCA, Bouncy Castle
./gradlew :benchmark:jsBenchmark       # benchmark.js on Node: crypto-kmp, noble, TweetNaCl, node:crypto
./gradlew :benchmark:wasmJsBenchmark   # crypto-kmp on Kotlin/Wasm
./gradlew :benchmark:jvmSmokeBenchmark # one short iteration of each, to check they run
```

Every library does the same work per call: a fresh nonce for every AEAD message, keys parsed
once beforehand, the 1 KiB or 16 KiB message from `Inputs`. The module's tests
(`./gradlew :benchmark:jvmTest :benchmark:jsNodeTest`, run in CI) check that each library's
benchmark returns the bytes crypto-kmp's does.

## Results

Average microseconds per operation, lower is faster: 3 warm-up and 5 measured one-second
iterations. Run on 2026-10-25 on a shared 4-vCPU Intel Xeon at 2.1 GHz (a cloud VM, so allow
10-20% noise; JMH's error bars are in the raw output), OpenJDK 21.0.12 and Node.js 26.2.

### JVM

In parentheses: the time over crypto-kmp's, so above 1× is slower than crypto-kmp.

| Operation | crypto-kmp | JCA (JDK 21) | Bouncy Castle 1.83 |
|---|---:|---:|---:|
| SHA-256, 1 KiB | 0.74 | 0.78 (1.1×) | 6.62 (8.9×) |
| SHA-512, 1 KiB | 2.20 | 2.01 (0.91×) | 4.55 (2.1×) |
| HMAC-SHA256, 1 KiB | 1.22 | 1.20 (0.98×) | 8.23 (6.7×) |
| HKDF-SHA256, 32 B out | 1.11 | — | 3.80 (3.4×) |
| AES-256-GCM encrypt, 1 KiB | 2.12 | 2.28 (1.1×) | 18.5 (8.7×) |
| AES-256-GCM encrypt, 16 KiB | 7.73 | 6.02 (0.78×) | 168 (21.8×) |
| ChaCha20-Poly1305 encrypt, 1 KiB | 3.86 | 2.19 (0.57×) | 8.12 (2.1×) |
| ChaCha20-Poly1305 encrypt, 16 KiB | 59.7 | 11.5 (0.19×) | 115 (1.9×) |
| XChaCha20-Poly1305 encrypt, 1 KiB | 4.05 | — | — |
| X25519 public key | 39.5 | — | 30.0 (0.76×) |
| X25519 shared secret | 110 | 142 (1.3×) | 77.2 (0.70×) |
| Ed25519 sign, 1 KiB | 87.9 | 690 (7.8×) | 41.9 (0.48×) |
| Ed25519 verify, 1 KiB | 135 | 663 (4.9×) | 94.5 (0.70×) |

### JavaScript and Wasm (Node.js)

In parentheses: the time over noble's, the reference pure-JavaScript implementation, so above 1×
is slower than noble. node:crypto is OpenSSL in C and exists only on servers; a browser has
noble-style JavaScript, Wasm, or Web Crypto's async-only API.

| Operation | crypto-kmp, Kotlin/JS | crypto-kmp, Kotlin/Wasm | noble 2.4 | TweetNaCl 1.0.3 | node:crypto |
|---|---:|---:|---:|---:|---:|
| SHA-256, 1 KiB | 15.4 (2.2×) | 10.5 (1.5×) | 7.07 | — | 2.48 (0.4×) |
| SHA-512, 1 KiB | 256 (17×) | 9.80 (0.7×) | 14.9 | 22.9 (1.5×) | 3.73 (0.2×) |
| HMAC-SHA256, 1 KiB | 31.5 (2.8×) | 15.1 (1.4×) | 11.1 | — | 2.84 (0.3×) |
| HKDF-SHA256, 32 B out | 61.8 (5.8×) | 9.36 (0.9×) | 10.7 | — | 7.34 (0.7×) |
| AES-256-GCM encrypt, 1 KiB | 2077 (35×) | 33.8 (0.6×) | 58.8 | — | 7.58 (0.1×) |
| AES-256-GCM encrypt, 16 KiB | 33248 (78×) | 458 (1.1×) | 428 | — | 13.1 (0.03×) |
| ChaCha20-Poly1305 encrypt, 1 KiB | 242 (9.4×) | 7.67 (0.3×) | 25.8 | — | 9.76 (0.4×) |
| ChaCha20-Poly1305 encrypt, 16 KiB | 3593 (30×) | 97.7 (0.8×) | 120 | — | 18.4 (0.2×) |
| XChaCha20-Poly1305 encrypt, 1 KiB | 247 (8.9×) | 8.56 (0.3×) | 27.9 | — | — |
| X25519 public key | 8667 (26×) | 67.3 (0.2×) | 340 | 674 (2.0×) | — |
| X25519 shared secret | 25099 (21×) | 164 (0.1×) | 1186 | 666 (0.6×) | 39.0 (0.03×) |
| Ed25519 sign, 1 KiB | 17742 (30×) | 188 (0.3×) | 597 | 14969 (25×) | 40.0 (0.07×) |
| Ed25519 verify, 1 KiB | 32802 (26×) | 192 (0.2×) | 1268 | 30764 (24×) | 112 (0.09×) |

### Android

`:benchmark-android` runs the same operations with Jetpack Microbenchmark against Android's own
JCA (AndroidOpenSSL, which is BoringSSL in C) and Bouncy Castle. Microbenchmark wants a physical
device, plugged in and unlocked, and refuses an emulator:

```bash
./gradlew :benchmark-android:connectedReleaseAndroidTest
```

The results land in `benchmark-android/build/outputs/connected_android_test_additional_output/`.
CI runs it on emulators in dry-run mode only, to check every benchmark runs and that the
libraries agree on the bytes; the only Android numbers here yet are Argon2id's, below.

### P-256 ECDH

The curve code is faster now: see "Level 5 and the NIST curves: less time and less garbage".

Measured separately, after the rest (same machine and settings), as P-256 arrived later: µs per
operation for a shared secret and for a public key, against JCA (SunEC), Bouncy Castle 1.83 (its
specialised `secp256r1`), noble 2.4 and node:crypto. Every library returns the same bytes.

| | crypto-kmp | JCA | Bouncy Castle | noble | node:crypto |
|---|---:|---:|---:|---:|---:|
| JVM, shared secret | 470 | 1000 | 162 | — | — |
| JVM, public key | 194 | — | 140 | — | — |
| Kotlin/JS, shared secret | 70,967 | — | — | 2,866 | 74 |
| Kotlin/JS, public key | 30,670 | — | — | 471 | 24 |
| Kotlin/Wasm, shared secret | 621 | — | — | — | — |
| Kotlin/Wasm, public key | 290 | — | — | — | — |

The field multiply is straight-line over locals, with no scratch arrays (1.4× on the JVM and
2.4× on Wasm over the loop it replaced), and public keys use a four-tooth comb over a table of
16 multiples of G built on first use: 64 doublings instead of 256 (3.2× on the JVM, 6× on Wasm).
So on the JVM crypto-kmp is ahead of SunEC, which is why it doesn't route P-256 to JCA, and
within 1.4× of Bouncy Castle on public keys and 3× on shared secrets, where Bouncy Castle's
Jacobian doubling costs fewer multiplies than the complete formulas. Kotlin/JS is 25× behind
noble on the shared secret, for the reason the other curves are: eight 32-bit limbs held in
emulated `Long`s. Wasm is ahead of noble on both.

### P-384 ECDH

The curve code is faster now: see "Level 5 and the NIST curves: less time and less garbage".

Measured separately, on another machine (Apple M4, macOS; JetBrains Runtime 25.0.4.1), so its times
don't compare with the tables above: µs per operation, 3 warm-up and 5 measured half-second
iterations, against JCA (SunEC), Bouncy Castle 1.87, noble 2.4 and node:crypto. Every library
returns the same bytes.

| | crypto-kmp | JCA | Bouncy Castle | noble | node:crypto |
|---|---:|---:|---:|---:|---:|
| JVM, shared secret | 570 | 931 | 381 | — | — |
| JVM, public key | 260 | — | 266 | — | — |
| Android phone, shared secret | 2,278 | 595 | 1,875 | — | — |
| Android phone, public key | 1,108 | — | 1,335 | — | — |
| Kotlin/JS, shared secret | 101,850 | — | — | 2,916 | 393 |
| Kotlin/JS, public key | 46,493 | — | — | 446 | 382 |
| Kotlin/Wasm, shared secret | 918 | — | — | — | — |
| Kotlin/Wasm, public key | 420 | — | — | — | — |

On the JVM the picture is P-256's: ahead of SunEC, so it isn't routed to JCA, level with Bouncy
Castle on public keys and 1.5× behind on shared secrets. Wasm is ahead of noble on both, and
Kotlin/JS is 35× and 104× behind it, on limbs held in emulated `Long`s: use Wasm there.

The phone is a Xiaomi 23122PCD1G (Snapdragon 7s Gen 2, Android 16): medians of `:benchmark-android`
after Microbenchmark's warm-up. JCA is Conscrypt (BoringSSL) there. Its row takes keys that are
already parsed; importing the private key costs it another 1,100 µs, so a `P384.dh` over it took
1,741 µs, 1.3× faster than the Kotlin code. P-384 stays on Kotlin there too.

P-256 shares its point arithmetic with P-384 now, and pays a little for it. Before and after, in µs
on this machine:

| P-256 | Before | Now | Now / before |
|---|---:|---:|---:|
| JVM, shared secret | 185 | 192 | 1.04× |
| JVM, public key | 83.4 | 86.8 | 1.04× |
| Android phone, shared secret | 788 | 798 | 1.01× |
| Android phone, public key | 351 | 347 | 0.99× |
| Kotlin/JS, shared secret | 36,027 | 37,925 | 1.05× |
| Kotlin/JS, public key | 15,972 | 17,542 | 1.10× |
| Kotlin/Wasm, shared secret | 343 | 345 | 1.01× |
| Kotlin/Wasm, public key | 157 | 157 | 1.00× |

On the JVM that is with both curves in use: the point formulas call one of two fields then, and
with P-256 alone the cost was about 1%.

### Argon2id

Measured separately, on another machine (Apple M4, macOS; JetBrains Runtime 25.0.4.1), so its times
don't compare with the tables above: **milliseconds** per operation for 19 MiB, two iterations and
one lane, 3 warm-up and 5 measured one-second iterations, against Bouncy Castle 1.87, noble 2.4 and
node:crypto. Every library returns the same bytes.

| | crypto-kmp | Bouncy Castle | noble | node:crypto |
|---|---:|---:|---:|---:|
| JVM | 17.0 | 16.8 | — | — |
| Android phone | 55.3 | 67.4 | — | — |
| Kotlin/JS | 94.6 | — | 90.2 | 14.8 |
| Kotlin/Wasm | 43.6 | — | — | — |

On the JVM it is level with Bouncy Castle (its error bar was ±3.0 ms), and on Kotlin/JS within 5% of
noble: the memory is an `IntArray` there and the 64-bit arithmetic is built from `Math.imul`, with no
emulated `Long` in the loop. The phone is a Xiaomi 23122PCD1G (Snapdragon 7s Gen 2, Android 16), its row
the median of 50 runs of `:benchmark-android` after Microbenchmark's warm-up. Linux and Apple are not
measured yet.

## What the numbers say

- **JVM, hashes, HMAC and AES-GCM: as fast as JCA**, because they are JCA (AES-NI, CLMUL and
  SHA intrinsics), and 2-22× faster than Bouncy Castle's table-based pure Java.
- **JVM, ChaCha20-Poly1305: now JCA's wherever JCA is faster.** In the run above the Kotlin
  code was 2× faster than Bouncy Castle but 1.8× (1 KiB) to 5× (16 KiB) slower than JCA, whose
  ChaCha20 and Poly1305 HotSpot compiles to vector instructions. With JCA, crypto-kmp measured
  2.6 µs (1 KiB) and 11.9 µs (16 KiB), level with JCA. Without those intrinsics (Java 17, or a
  CPU without them), SunJCE is pure Java and slower than the Kotlin code: 6.9 and 86 µs with
  both turned off, against Kotlin's 3.9 and 60. So the library only takes SunJCE when both are on.
- **JVM, Curve25519: 1.3× (X25519 public key) to 2.1× (Ed25519 sign) behind Bouncy Castle**, and well
  ahead of JCA's SunEC (4.9-7.8× on Ed25519).
- **Kotlin/Wasm is the fast web target**: faster than noble on everything but SHA-256, HMAC
  and 16 KiB AES-GCM (all within 1.5×), and 3-7× faster on the curves. The benchmark keeps the
  data in Wasm memory; a web app passing bytes in from JavaScript also pays a copy.
- **Kotlin/JS is 2-78× slower than noble.** Kotlin/JS has no 64-bit integers, and every
  primitive here leans on `Long`: SHA-512, the bitsliced AES and GHASH, Poly1305's limb
  products and the Curve25519 field. Only SHA-256, which is all 32-bit, stays within 2.2×.

## Where to improve, by payoff

1. **Kotlin/JS: 32-bit cores behind an internal `expect`**, each held to the same vectors
   (KATs and Wycheproof) as the current ones. In payoff order:
   - AES-GCM (35-78×): BearSSL's 32-bit `aes_ct` and `ghash_ctmul32`, siblings of the
     `aes_ct64` and `ghash_ctmul64` ported now.
   - Curve25519 (21-30×): a field over `Double` limbs, as TweetNaCl-js does (16 limbs of 16
     bits, products exact in a double's 53 bits). JS engines run those as native floats.
   - Poly1305 (most of ChaCha20-Poly1305's 9-30×): 13- or 16-bit limbs whose products fit an
     `Int` and `Math.imul`, as poly1305-donna-16 and noble do.
   - SHA-512 (17×): rounds on (hi, lo) `Int` pairs, as noble does.
2. ~~JVM ChaCha20-Poly1305: use JCA where it is faster.~~ Done: Android's BoringSSL (API 28+),
   a bundled Conscrypt, or SunJCE with both HotSpot intrinsics on; the Kotlin code everywhere
   else, including Java 17. Up to 5× at 16 KiB.
3. **JVM Curve25519: close the 1.3-2.1× gap to Bouncy Castle.** Ed25519 signing is the widest:
   Bouncy Castle's fixed-base multiplication is a precomputed comb, ours a ref10-style
   table; profile before choosing.
4. **P-256:** on Kotlin/JS, a field over `Int` limbs rather than `Long`, as `P384Field13` has: that
   made P-384 76 times faster there. Jacobian doubling is done. On Android, measure BoringSSL's ECDH (AndroidOpenSSL) with
   `:benchmark-android` before deciding whether to route to it, as ChaCha20-Poly1305 does.
5. **Web guidance:** prefer `wasmJs` for anything on a hot path, which the README now says.

## Post-quantum

SHA-3, SHAKE, ML-KEM-768, ML-DSA-44, X-Wing and HPKE against the libraries and native code a
developer would otherwise reach for on each platform. Every library does the same work per call:
the same seeds, keys in the form its API takes (see "Prepared keys" for which parse them once,
and crypto-kmp's own rows with parsed keys), a fresh random value for each encapsulation and
hedged signature, the 1 KiB `Inputs.message1k` for hashes and signatures, a 64-byte message with
a 16-byte info and AAD for HPKE (HKDF-SHA256, AES-128-GCM). The tests
(`:benchmark:jvmTest`, `:benchmark:jsNodeTest`, `cargo test` in `benchmark-native/`) check that
each library derives the same keys, hashes and deterministic signature as crypto-kmp, and opens or
decapsulates what the others produce.

```bash
./gradlew :benchmark:jvmPqBenchmark :benchmark:jsPqBenchmark :benchmark:wasmJsPqBenchmark :benchmark:linuxX64PqBenchmark
./gradlew :benchmark:jvmPqKmpBenchmark   # crypto-kmp's rows alone, *Prepared included (also js, wasmJs, linuxX64)
(cd benchmark-native && cargo bench)   # libcrux, hpke-rs, RustCrypto, aws-lc-rs (its README)
```

Average µs per operation, lower is faster; in parentheses the time over crypto-kmp at 931d665
(the post-quantum code after the audit's fixes), so above 1× is slower than crypto-kmp. The
70f1335 column is the same code before them. Kotlin: 3 warm-up and 5 measured one-second
iterations (JMH on the JVM); Rust: Criterion, 3 s warm-up and 5 s of samples. Run on 2026-12-17
from 00:53 to 01:49 UTC on a 4-vCPU Intel Xeon at 2.1 GHz (AVX2, AVX-512) with the build lock
held, one library after another, the 1-minute load between 0.9 and 2.0 throughout (a run that
passed 2 would have been discarded). JVM: JetBrains Runtime 25.0.4. Node.js 24.16.0 (OpenSSL
3.5.6), the one the Gradle build downloads. Rust 1.97. Errors are in the raw output; JMH's 99.9%
intervals were mostly within 20% on the JVM and 5% elsewhere.

Key generation: crypto-kmp, Bouncy Castle, noble, libcrux and RustCrypto derive the pair from the
seed; JCA, node:crypto and aws-lc-rs take no seed here and generate a fresh pair. X-Wing
decapsulation takes the 32-byte private seed, so crypto-kmp, noble, libcrux and RustCrypto expand
it on every call, while Bouncy Castle keeps the expanded keys. RustCrypto's ML-KEM encapsulation
key also caches the expanded matrix A, which is most of encapsulation's work.

### JVM

| Operation | crypto-kmp 931d665 | crypto-kmp 70f1335 | JCA (JBR 25) | Bouncy Castle 1.87 |
|---|---:|---:|---:|---:|
| SHA3-256, 1 KiB | 3.03 | 3.04 (1.0×) | 2.69 (0.89×) | 3.20 (1.1×) |
| SHA3-512, 1 KiB | 5.60 | 5.52 (0.99×) | 4.87 (0.87×) | 5.57 (1.00×) |
| SHAKE128, 1 KiB to 32 B | 2.89 | 2.77 (0.96×) | 2.26 (0.78×) | 2.74 (0.95×) |
| SHAKE256, 1 KiB to 64 B | 3.09 | 3.20 (1.0×) | 2.63 (0.85×) | 3.11 (1.0×) |
| ML-KEM-768 key pair from seed | 47.1 | 51.5 (1.1×) | 32.1 (0.68×) | 45.8 (0.97×) |
| ML-KEM-768 encapsulate | 56.7 | 60.7 (1.1×) | 28.2 (0.50×) | 47.2 (0.83×) |
| ML-KEM-768 decapsulate | 73.7 | 74.9 (1.0×) | 36.5 (0.49×) | 59.2 (0.80×) |
| ML-DSA-44 key pair from seed | 90.0 | 130 (1.4×) | 75.8 (0.84×) | 82.6 (0.92×) |
| ML-DSA-44 sign 1 KiB (hedged) | 365 | 593 (1.6×) | 182 (0.50×) | 333 (0.91×) |
| ML-DSA-44 verify 1 KiB | 104 | 154 (1.5×) | 70.7 (0.68×) | 97.3 (0.94×) |
| X-Wing public key from seed | 92.7 | 95.6 (1.0×) | — | 75.0 (0.81×) |
| X-Wing encapsulate | 216 | 226 (1.0×) | — | 151 (0.70×) |
| X-Wing decapsulate (32-byte seed key) | 255 | 291 (1.1×) | — | 139 (0.54×) |
| HPKE X-Wing DeriveKeyPair | 93.5 | 95.7 (1.0×) | — | 77.0 (0.82×) |
| HPKE X-Wing seal, 64 B | 229 | 234 (1.0×) | — | 176 (0.77×) |
| HPKE X-Wing open, 64 B | 274 | 300 (1.1×) | — | 158 (0.58×) |
| HPKE DHKEM(X25519) seal, 64 B | 158 | 153 (0.97×) | — | 125 (0.79×) |
| HPKE DHKEM(X25519) open, 64 B | 159 | 153 (0.96×) | — | 99.1 (0.62×) |

JCA has no X-Wing or HPKE (JDK 25 has no HPKE `Cipher`). ML-KEM and ML-DSA are in SunJCE and
SUN from JDK 24, and were backported to OpenJDK 21.0.13 and 17.0.21 (`ML_KEM_Impls.java` and
`ML_DSA_Impls.java` appear at those tags; the Ubuntu 21.0.13 here has both), so on an older
update the JCA column is empty. Bouncy Castle is 1.87 (MIT), the latest, whose HPKE has X-Wing.

### JVM: ML-KEM and ML-DSA on OpenJDK's code

The table above is crypto-kmp's own Kotlin code. From Java 21, crypto-kmp now hands ML-KEM-768
encapsulation and decapsulation and ML-DSA-44 signing and verification (empty context) to
OpenJDK's SunJCE and SUN, through `JcaMlKem768` and `JcaMlDsa44` (ML-KEM-1024 and ML-DSA-87 followed later), and X-Wing's ML-KEM half with
them (AGENTS.md, "Prefer the platform's implementation"). The same `jvmPqBenchmark`, at 712d866
(before) and on this branch (after), run on 2026-12-17 from 14:42 to 19:05 UTC on the same
machine, one run at a time with the build lock held. The 1-minute load at the start and end of
each run: JBR 25.0.4 before 1.47 and 1.24, after 1.40 and 1.18; OpenJDK 21.0.13 (Ubuntu) before
1.41 and 1.24, after 1.36 and 1.21. Other work was running beside the JBR 25 runs, whose 99.9%
intervals reach ±50%; the JDK 21 runs are within ±15%. Key generation and the Curve25519 rows are
not on JCA and did not change.

| Operation | JBR 25 before | JBR 25 after | JDK 21 before | JDK 21 after | JCA (JDK 21) |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 encapsulate | 71.7 | 37.0 (0.52×) | 60.0 | 33.9 (0.57×) | 28.9 |
| ML-KEM-768 decapsulate | 102 | 50.3 (0.49×) | 77.7 | 46.7 (0.60×) | 38.3 |
| ML-DSA-44 sign 1 KiB (hedged) | 474 | 237 (0.50×) | 338 | 201 (0.60×) | 215 |
| ML-DSA-44 verify 1 KiB | 163 | 104 (0.64×) | 103 | 80.6 (0.78×) | 77.2 |
| X-Wing public key from seed | 134 | 88.6 (0.66×) | 102 | 74.1 (0.73×) | — |
| X-Wing encapsulate | 247 | 263 (1.1×) | 237 | 214 (0.90×) | — |
| X-Wing decapsulate (32-byte seed key) | 301 | 312 (1.0×) | 276 | 245 (0.89×) | — |
| HPKE X-Wing seal, 64 B | 319 | 271 (0.85×) | 242 | 211 (0.87×) | — |
| HPKE X-Wing open, 64 B | 313 | 313 (1.0×) | 287 | 244 (0.85×) | — |

The JBR 25 X-Wing rows are inside their noise, so the same operations were also timed
interleaved in one JVM, each with the backends on and then off (`KotlinOnly`), nine rounds of
3,000 calls, medians in µs, load 1.1-1.4 (scratch harness, not in the repo; ML-DSA signs
deterministically, so every round does the same rejection-sampling work):

| Operation | JBR 25 Kotlin | JBR 25 JCA | JDK 21 Kotlin | JDK 21 JCA |
|---|---:|---:|---:|---:|
| ML-KEM-768 encapsulate | 58.8 | 36.3 (0.62×) | 56.3 | 33.7 (0.60×) |
| ML-KEM-768 decapsulate | 81.7 | 49.1 (0.60×) | 73.4 | 45.7 (0.62×) |
| ML-DSA-44 sign 1 KiB (deterministic) | 189 | 119 (0.63×) | 162 | 113 (0.70×) |
| ML-DSA-44 verify 1 KiB | 114 | 84.1 (0.74×) | 99.8 | 81.5 (0.82×) |
| X-Wing public key from seed | 102 | 80.4 (0.79×) | 93.3 | 72.2 (0.77×) |
| X-Wing encapsulate | 237 | 217 (0.92×) | 222 | 203 (0.91×) |
| X-Wing decapsulate (32-byte seed key) | 295 | 248 (0.84×) | 263 | 235 (0.89×) |

What is left between crypto-kmp and bare JCA (28.9 against 33.9 µs on encapsulation, 38.3 against
46.7 on decapsulation) is the key import on every call: the byte API parses the RFC 9935 encoding
each time. X-Wing gains less because its X25519 half and SHAKE256 expansion stay on Kotlin.

**Java 17 keeps the Kotlin code.** OpenJDK 17.0.21 (Temurin 17.0.21.1+2) has the same ML-KEM and
ML-DSA backport and gives the same bytes, but it is slower than the Kotlin code (JMH at 712d866,
load 1.34 at the start and 1.15 at the end): encapsulation 73.3 µs against 63.7, decapsulation
101 against 77.9, signing 517 against 412, verification 134 against 116. So the backends start
at Java 21. Android and Apple were not measured (no device); on Android, Conscrypt has ML-DSA
verification and X25519, which crypto-kmp now uses where they match, and ML-KEM only through a
`KEM` API that `android.jar` 37 lacks.

### JavaScript and Wasm (Node.js)

Here the baseline is crypto-kmp on Wasm, the web target to use. noble is @noble/post-quantum 0.8.0
and @noble/hashes 2.4.0; hpke-js is @hpke/core 1.10.1 with @hpke/hybridkem-x-wing 0.7.1 (Web
Crypto for X25519, HKDF and AES-GCM; X-Wing over the `mlkem` package and noble's X25519). Its
X-Wing DeriveKeyPair is SHAKE256 of the ikm, not draft-ietf-hpke-pq's LabeledDerive, so it derives
other keys; HPKE seal and open interoperate. node:crypto has SHA-3 and, on Node 24's OpenSSL 3.5,
ML-KEM and ML-DSA; Node 22 (OpenSSL 3.5 too, but no `ml-kem` key type) would leave those empty.

| Operation | crypto-kmp Wasm 931d665 | crypto-kmp Wasm 70f1335 | crypto-kmp JS 931d665 | crypto-kmp JS 70f1335 | noble | node:crypto | hpke-js |
|---|---:|---:|---:|---:|---:|---:|---:|
| SHA3-256, 1 KiB | 5.13 | 5.21 (1.0×) | 343 (67×) | 336 (65×) | 33.2 (6.5×) | 4.55 (0.89×) | — |
| SHA3-512, 1 KiB | 7.92 | 7.30 (0.92×) | 602 (76×) | 587 (74×) | 61.1 (7.7×) | 6.69 (0.85×) | — |
| SHAKE128, 1 KiB to 32 B | 4.60 | 4.74 (1.0×) | 308 (67×) | 292 (63×) | 28.9 (6.3×) | 4.26 (0.93×) | — |
| SHAKE256, 1 KiB to 64 B | 5.20 | 5.22 (1.0×) | 349 (67×) | 325 (63×) | 33.4 (6.4×) | 4.61 (0.89×) | — |
| ML-KEM-768 key pair from seed | 80.3 | 103 (1.3×) | 1,919 (24×) | 1,963 (24×) | 87.1 (1.1×) | 42.8 (0.53×) | — |
| ML-KEM-768 encapsulate | 99.4 | 128 (1.3×) | 2,107 (21×) | 2,145 (22×) | 104 (1.0×) | 28.8 (0.29×) | — |
| ML-KEM-768 decapsulate | 129 | 155 (1.2×) | 2,576 (20×) | 2,450 (19×) | 126 (0.98×) | 34.5 (0.27×) | — |
| ML-DSA-44 key pair from seed | 170 | 214 (1.3×) | 12,615 (74×) | 12,309 (73×) | 192 (1.1×) | 111 (0.65×) | — |
| ML-DSA-44 sign 1 KiB (hedged) | 653 | 934 (1.4×) | 73,493 (113×) | 80,958 (124×) | 550 (0.84×) | 522 (0.80×) | — |
| ML-DSA-44 verify 1 KiB | 171 | 227 (1.3×) | 15,986 (94×) | 16,473 (97×) | 185 (1.1×) | 111 (0.65×) | — |
| X-Wing public key from seed | 161 | 180 (1.1×) | 9,629 (60×) | 9,565 (59×) | 440 (2.7×) | — | — |
| X-Wing encapsulate | 368 | 405 (1.1×) | 32,916 (89×) | 31,197 (85×) | 1,821 (4.9×) | — | — |
| X-Wing decapsulate (32-byte seed key) | 437 | 531 (1.2×) | 33,828 (77×) | 34,576 (79×) | 1,678 (3.8×) | — | — |
| HPKE X-Wing DeriveKeyPair | 157 | 181 (1.2×) | 9,737 (62×) | 9,438 (60×) | — | — | 1,421 (9.0×) |
| HPKE X-Wing seal, 64 B | 409 | 429 (1.0×) | 34,381 (84×) | 32,377 (79×) | — | — | 3,726 (9.1×) |
| HPKE X-Wing open, 64 B | 481 | 565 (1.2×) | 34,865 (73×) | 34,707 (72×) | — | — | 4,118 (8.6×) |
| HPKE DHKEM(X25519) seal, 64 B | 331 | 336 (1.0×) | 31,404 (95×) | 29,708 (90×) | — | — | 1,055 (3.2×) |
| HPKE DHKEM(X25519) open, 64 B | 320 | 329 (1.0×) | 31,635 (99×) | 28,131 (88×) | — | — | 968 (3.0×) |

### Kotlin/JS on 32-bit arithmetic

Kotlin/JS now runs SHA-3 and SHAKE on `Keccak32`, 50 `Int` words in bit-interleaved form, and
ML-DSA's Montgomery products and ML-KEM's compression on `Math.imul` pieces (`montgomeryMul32`,
`mulHi32`); before, both ran on emulated `Long`s, which allocate on every operation. Every other
target keeps the 64-bit code. Measured on 2026-12-17 from 17:48 to 17:57 UTC on the same machine
as above, in a busier session (noble took 1.3-1.8× its time in the table above), with the
crypto lane and the build lock held: crypto-kmp at 712d866, then this change with every library
in the same run, the 1-minute load at most 1.8. Same settings as above (3 warm-up, 5 one-second
iterations, Node.js 24.16.0); the 99.9% intervals were within 15% for crypto-kmp and 21% for
the others. In parentheses, the time over crypto-kmp JS after this change, so below 1× is faster
than it.

| Operation | crypto-kmp JS 712d866 | crypto-kmp JS 32-bit | Speed-up | noble | node:crypto | hpke-js |
|---|---:|---:|---:|---:|---:|---:|
| SHA3-256, 1 KiB | 259 | 22.1 | 12× | 42.2 (1.9×) | 6.5 (0.29×) | — |
| SHA3-512, 1 KiB | 460 | 29.2 | 16× | 90.4 (3.1×) | 8.1 (0.28×) | — |
| SHAKE128, 1 KiB to 32 B | 267 | 14.1 | 19× | 45.6 (3.2×) | 5.4 (0.38×) | — |
| SHAKE256, 1 KiB to 64 B | 385 | 18.8 | 20× | 47.2 (2.5×) | 5.6 (0.30×) | — |
| ML-KEM-768 key pair from seed | 2,265 | 287 | 7.9× | 119 (0.41×) | 57.7 (0.20×) | — |
| ML-KEM-768 encapsulate | 2,547 | 352 | 7.2× | 155 (0.44×) | 35.7 (0.10×) | — |
| ML-KEM-768 decapsulate | 3,079 | 365 | 8.4× | 196 (0.54×) | 42.5 (0.12×) | — |
| ML-DSA-44 key pair from seed | 16,847 | 554 | 30× | 310 (0.56×) | 146 (0.26×) | — |
| ML-DSA-44 sign 1 KiB (hedged) | 110,932 | 1,848 | 60× | 985 (0.53×) | 643 (0.35×) | — |
| ML-DSA-44 verify 1 KiB | 23,023 | 563 | 41× | 303 (0.54×) | 150 (0.27×) | — |
| X-Wing public key from seed | 12,161 | 10,517 | 1.2× | 705 (0.07×) | — | — |
| X-Wing encapsulate | 43,605 | 45,958 | 0.95× | 3,353 (0.07×) | — | — |
| X-Wing decapsulate (32-byte seed key) | 41,057 | 43,081 | 0.95× | 3,285 (0.08×) | — | — |
| HPKE X-Wing DeriveKeyPair | 11,383 | 9,976 | 1.1× | — | — | 1,742 (0.17×) |
| HPKE X-Wing seal, 64 B | 40,439 | 42,041 | 0.96× | — | — | 4,371 (0.10×) |
| HPKE X-Wing open, 64 B | 42,717 | 45,976 | 0.93× | — | — | 5,009 (0.11×) |
| HPKE DHKEM(X25519) seal, 64 B | 43,121 | 55,345 | 0.78× | — | — | 1,223 (0.02×) |
| HPKE DHKEM(X25519) open, 64 B | 40,796 | 51,936 | 0.79× | — | — | 1,257 (0.02×) |

An earlier back-to-back pair (15:49 to 15:55 UTC, the same JavaScript arithmetic) gave 16-23× on
SHA-3, 7-10× on ML-KEM and 32-72× on ML-DSA. X-Wing and HPKE spend their time in X25519, whose
Curve25519 field still runs on emulated `Long`s; the DHKEM(X25519) rows run no code this change
touched, and across the two pairs they moved between 0.78× and 1.06×, which is the run-to-run
spread of these Long-heavy rows. In a development build, one Keccak-f[1600] took
1.3 µs bit-interleaved, 1.9 µs on plain high and low halves and 28 µs on `Long` lanes (Node.js 24,
three runs, the 1-minute load 3.3-3.5 left over from a build, so indicative only).

The other targets keep `Keccak64`, and `montgomeryMul` and `mulHi` as the reference's 64-bit
expressions, so their arithmetic is the one they had; their only other change is an `Int`
accumulator in ML-DSA's bit packers. Their `pq` runs before and after (two pairs on the JVM and
linuxX64, three on Wasm, one of them in reverse order) stayed within the run-to-run spread of
this session, where unchanged rows (X25519, and SHA-3 on the JVM and Linux) moved by up to 1.6×
between runs. ML-DSA key generation and signing on Wasm came out 0.68-0.91× of before in all
three pairs (verification 0.90-1.12×), which that spread does not let us call a gain. Kotlin/Wasm with `Keccak32` instead was 1.6-2× slower on SHA-3, so
Wasm keeps `Keccak64`. An ML-DSA NTT timed old against new in one process, with the Montgomery
product as `mulHi(a, b) - mulHi(t, q)` on every target: 0.98× of the old time on the JVM, 0.95× on
linuxX64 (a debug test binary), 1.07× on Wasm and 0.017× (58× faster) on JS (development builds on the web);
hence the reference's form off JS.

### Linux native (linuxX64)

crypto-kmp's Kotlin/Native release build against `benchmark-native/`: libcrux (ML-KEM 0.0.11,
ML-DSA 0.0.12, SHA-3 0.0.12, X-Wing through libcrux-kem 0.0.10, the versions MDK pins), hpke-rs
0.8.0 over its RustCrypto backend (MDK's) and its libcrux backend, RustCrypto (ml-kem 0.3.8,
ml-dsa 0.1.3, sha3 0.12.0, shake 0.1.0, x-wing 0.1.1) and aws-lc-rs 1.20.0 (AWS-LC, C and
assembly). libcrux's build scripts compile its AVX2 code into every x86_64 build, MDK's included,
and pick it at run time; a second run with its `simd256` features named explicitly gave the same numbers.
OpenSSL is not here: Ubuntu 24.04's is 3.0.13, which has SHA-3 but no ML-KEM, ML-DSA or HPKE
(those arrived in 3.5).

| Operation | crypto-kmp 931d665 | crypto-kmp 70f1335 | libcrux | RustCrypto | aws-lc-rs | hpke-rs (RustCrypto) | hpke-rs (libcrux) |
|---|---:|---:|---:|---:|---:|---:|---:|
| SHA3-256, 1 KiB | 3.33 | 3.33 (1.0×) | 2.66 (0.80×) | 2.15 (0.65×) | 2.45 (0.74×) | — | — |
| SHA3-512, 1 KiB | 5.41 | 5.51 (1.0×) | 5.39 (1.00×) | 3.94 (0.73×) | 4.38 (0.81×) | — | — |
| SHAKE128, 1 KiB to 32 B | 3.21 | 2.97 (0.93×) | 2.46 (0.77×) | 1.85 (0.58×) | — | — | — |
| SHAKE256, 1 KiB to 64 B | 3.46 | 3.38 (0.98×) | 2.84 (0.82×) | 2.15 (0.62×) | — | — | — |
| ML-KEM-768 key pair from seed | 49.3 | 53.7 (1.1×) | 21.3 (0.43×) | 11.4 (0.23×) | 12.6 (0.26×) | — | — |
| ML-KEM-768 encapsulate | 59.4 | 67.1 (1.1×) | 22.4 (0.38×) | 5.57 (0.09×) | 13.4 (0.23×) | — | — |
| ML-KEM-768 decapsulate | 75.2 | 82.0 (1.1×) | 22.3 (0.30×) | 9.56 (0.13×) | 16.4 (0.22×) | — | — |
| ML-DSA-44 key pair from seed | 102 | 120 (1.2×) | 43.2 (0.43×) | 88.1 (0.87×) | 25.9 (0.26×) | — | — |
| ML-DSA-44 sign 1 KiB (hedged) | 393 | 476 (1.2×) | 115 (0.29×) | 303 (0.77×) | 82.7 (0.21×) | — | — |
| ML-DSA-44 verify 1 KiB | 101 | 133 (1.3×) | 48.0 (0.48×) | 37.4 (0.37×) | 30.7 (0.30×) | — | — |
| X-Wing public key from seed | 101 | 102 (1.0×) | 55.2 (0.55×) | 26.8 (0.27×) | — | — | — |
| X-Wing encapsulate | 214 | 223 (1.0×) | 94.2 (0.44×) | 65.3 (0.31×) | — | — | — |
| X-Wing decapsulate (32-byte seed key) | 266 | 293 (1.1×) | 117 (0.44×) | 80.7 (0.30×) | — | — | — |
| HPKE X-Wing DeriveKeyPair | 94.3 | 101 (1.1×) | — | — | — | 28.3 (0.30×) | 57.3 (0.61×) |
| HPKE X-Wing seal, 64 B | 225 | 243 (1.1×) | — | — | — | 76.3 (0.34×) | 107 (0.47×) |
| HPKE X-Wing open, 64 B | 278 | 310 (1.1×) | — | — | — | 113 (0.41×) | 123 (0.44×) |
| HPKE DHKEM(X25519) seal, 64 B | 178 | 175 (0.99×) | — | — | — | 61.3 (0.34×) | 85.1 (0.48×) |
| HPKE DHKEM(X25519) open, 64 B | 170 | 174 (1.0×) | — | — | — | 53.8 (0.32×) | 81.6 (0.48×) |

### Prepared keys

The crypto-kmp rows above take keys as bytes, which it parses on every call. ML-KEM decodes
t-hat, runs FIPS 203's key checks, hashes ek and expands the matrix A (nine SHAKE128 streams).
ML-DSA decodes the key, moves s1, s2 and t0 (or t1) to the NTT domain and expands A (16
polynomials). X-Wing also expands its 32-byte private seed: SHAKE256, ML-KEM key generation and
an X25519 public key. A prepared key does that work once: `MlKem768.EncapsulationKey` /
`DecapsulationKey`, `MlDsa44.PublicKey` / `PrivateKey`, `XWing.PublicKey` / `PrivateKey`, and
the `Hpke` overloads that take the X-Wing keys (README, "Usage"). The `*Prepared` rows of
`CryptoKmp` use them; `pqKmp` runs crypto-kmp's rows alone.

How the other libraries above take their keys:

- **Parsed once:** Bouncy Castle and JCA (key objects; Bouncy Castle's X-Wing private key holds
  its expanded keys), node:crypto (`KeyObject`s), hpke-js (keys deserialized once), RustCrypto
  (parsed keys; its ML-KEM encapsulation key holds t-hat and A) and aws-lc-rs (key objects made
  from the bytes once). Compare these with crypto-kmp's prepared rows.
- **Bytes on every call:** noble, libcrux (typed byte arrays) and hpke-rs. Compare these with
  crypto-kmp's byte rows.
- **X-Wing seed on every decapsulation:** libcrux and RustCrypto expand it on every call.

On the JVM (from Java 21) the platform backends ("JVM: ML-KEM and ML-DSA on OpenJDK's code")
decide which code runs each row:

- **Byte rows:** ML-KEM, ML-DSA and X-Wing's ML-KEM half run on JCA, which imports the key on
  every call.
- **Prepared ML-KEM, ML-DSA signing and X-Wing's ML-KEM half:** they run on JCA with the
  provider's key object, made on the first call and kept in the key.
- **Prepared ML-DSA verification:** it runs on the Kotlin code. OpenJDK expands A on every
  verification, so the Kotlin code, which keeps A, takes half the time.
- **X25519, SHAKE256 and the HPKE key schedule:** Kotlin everywhere.

Measured on 2026-12-17, with the prepared keys, the JavaScript work and the JCA work merged:
the JVM at fcac99d, the other targets at 4e8e9cc (fcac99d changed only the JVM's prepared
verification). Same 4-vCPU Xeon as above. `pqKmp` (`jvmPqKmpBenchmark` and its JS, Wasm and
linuxX64 twins) ran with the crypto lane and the build lock held and the same JMH settings. Runs: JVM
(JBR 25.0.4) two runs from 20:24 to 20:32 UTC; Kotlin/JS (32-bit arithmetic, Node.js 24.16.0)
two runs, 19:45 and 20:02; Wasm and linuxX64 one run each, 19:49 and 19:54. The 1-minute load
was 0.86-1.35 at each start and at most 1.77. Any run that passed 2 was discarded and repeated,
and the medians are given. This session ran 1.15-1.3× slower than the 00:53 one above (712d866
against 931d665), so compare within this table, not with the tables above. In parentheses, the
prepared time over the byte time.

| Operation | JVM bytes | JVM prepared | Wasm bytes | Wasm prepared | JS bytes | JS prepared | linuxX64 bytes | linuxX64 prepared |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 encapsulate | 34.6 | 30.8 (0.89×) | 114 | 74.8 (0.66×) | 220 | 102 (0.46×) | 68.0 | 41.6 (0.61×) |
| ML-KEM-768 decapsulate | 46.8 | 38.8 (0.83×) | 143 | 103 (0.72×) | 273 | 139 (0.51×) | 87.9 | 58.8 (0.67×) |
| ML-DSA-44 sign 1 KiB (hedged) | 208 | 202 (0.97×) | 700 | 570 (0.81×) | 1,343 | 1,008 (0.75×) | 440 | 345 (0.78×) |
| ML-DSA-44 verify 1 KiB | 80.7 | 41.3 (0.51×) | 183 | 74.4 (0.41×) | 412 | 145 (0.35×) | 118 | 50.1 (0.42×) |
| X-Wing encapsulate | 236 | 222 (0.94×) | 419 | 400 (0.95×) | 38,575 | 40,100 (1.0×) | 247 | 218 (0.88×) |
| X-Wing decapsulate (32-byte seed key) | 256 | 184 (0.72×) | 492 | 331 (0.67×) | 40,245 | 30,012 (0.75×) | 296 | 184 (0.62×) |
| HPKE X-Wing seal, 64 B | 221 | 222 (1.0×) | 483 | 435 (0.90×) | 38,629 | 37,369 (0.97×) | 291 | 260 (0.89×) |
| HPKE X-Wing open, 64 B | 258 | 173 (0.67×) | 547 | 365 (0.67×) | 38,422 | 28,253 (0.74×) | 331 | 211 (0.64×) |

On the Kotlin code alone, the JVM path that Java 17 runs, the prepared keys before the merge
were compared with 712d866. Two runs each, 16:36 to 18:44 UTC, the load at most 1.73:

| Operation | 712d866, bytes | prepared-keys branch, bytes | prepared-keys branch, prepared |
|---|---:|---:|---:|
| ML-KEM-768 encapsulate | 70.9 | 64.3 (0.91×) | 36.0 (0.51×, 0.56× of bytes) |
| ML-KEM-768 decapsulate | 80.0 | 93.4 (1.2×) | 59.8 (0.75×, 0.64× of bytes) |
| ML-DSA-44 sign 1 KiB (hedged) | 393 | 437 (1.1×) | 297 (0.76×, 0.68× of bytes) |
| ML-DSA-44 verify 1 KiB | 120 | 122 (1.0×) | 45.0 (0.37×, 0.37× of bytes) |
| X-Wing encapsulate | 253 | 259 (1.0×) | 233 (0.92×, 0.90× of bytes) |
| X-Wing decapsulate (32-byte seed key) | 299 | 296 (0.99×) | 183 (0.61×, 0.62× of bytes) |
| HPKE X-Wing seal, 64 B | 311 | 274 (0.88×) | 240 (0.77×, 0.88× of bytes) |
| HPKE X-Wing open, 64 B | 323 | 354 (1.1×) | 223 (0.69×, 0.63× of bytes) |

On the Kotlin code the byte rows parse into the same types and run the same code, so they cost
what they did. ML-KEM decapsulation's 1.2× under JMH was 1.0× when the two builds were timed
interleaved in one JVM (eight rounds, medians 84 µs each), so it is a JIT difference between
forks. On Wasm and linuxX64, before the merge, the byte rows came out at 0.72-0.98× of 712d866.

Timed interleaved in one JVM, on the merged code before fcac99d, prepared keys on JCA against
the same keys on the Kotlin code. A scratch harness, not in the repo; medians in µs of seven
rounds (nine for signing and the OpenJDK 21 verification row), 20:05 to 20:37 UTC, the load at
most 1.2:

| Operation | JBR 25 JCA | JBR 25 Kotlin | OpenJDK 21 JCA | OpenJDK 21 Kotlin |
|---|---:|---:|---:|---:|
| ML-KEM-768 encapsulate | 31.2 | 35.1 | 29.1 | 35.0 |
| ML-KEM-768 decapsulate | 40.4 | 53.3 | 39.1 | 49.7 |
| ML-DSA-44 sign 1 KiB (hedged) | 195 | 270 | 205 | 272 |
| ML-DSA-44 sign 1 KiB (deterministic) | 106 | 85.8 | 112 | 85.9 |
| ML-DSA-44 verify 1 KiB | 76.3 | 43.3 | 78.6 | 37.2 |

The Kotlin code wins deterministic signing of this message but loses hedged signing, the default.
That points to cheaper rejection rounds on JCA, which this message needs few of. So signing stays
on JCA and only verification of a parsed key moved to the Kotlin code.

### Platform keys after the audit of #26

The audit's fixes (destroying the imported JCA keys, one key per slot, the cached
`KEM.Decapsulator`, lazily parsed ML-DSA keys, Conscrypt's raw X25519 keys, startup checks
against stored answers) were timed against caae51a in one JVM, the two builds loaded side by
side and interleaved: medians of nine rounds, in µs. A scratch harness, not in the repo; run on
2026-12-17 from 22:51 to 22:57 UTC with the crypto lane held, the 1-minute load 1.1-1.3 at every
start and end. Only the rows that moved are shown: encapsulation, signing and verification with
a valid signature stayed within 0.98-1.03×.

| Operation | JBR 25 before | JBR 25 after | OpenJDK 21 before | OpenJDK 21 after |
|---|---:|---:|---:|---:|
| ML-KEM-768 decapsulate, bytes (JCA) | 44.9 | 41.5 (0.93×) | 44.7 | 41.0 (0.92×) |
| ML-KEM-768 decapsulate, prepared (JCA) | 38.4 | 34.1 (0.89×) | 37.2 | 34.6 (0.93×) |

| Operation | JBR 25 before | JBR 25 after | Temurin 17 before | Temurin 17 after |
|---|---:|---:|---:|---:|
| ML-DSA-44 verify, bytes, signature of the wrong size | 64.6 | 0.05 | 65.2 | 0.05 |
| ML-DSA-44 verify, bytes, malformed hints | 74.4 | 30.8 (0.41×) | 67.6 | 19.6 (0.29×) |
| `MlDsa44.PublicKey.fromBytes` | 64.1 | 0.32 | 66.6 | 0.33 |
| `MlDsa44.PrivateKey.fromBytes` | 85.0 | 3.35 | 81.0 | 3.58 |

The ML-DSA key parses are cheap now because the work moved to the first Kotlin call on the
key; a key the platform serves never does it, and a signature rejected before the matrix is
needed (bad hints) no longer pays for expanding A. With Conscrypt 2.10.0 (the OpenJDK uber jar)
registered on JBR 25, X25519 takes raw keys and X-Wing keeps a parsed X25519 key:

| Operation | Before | After |
|---|---:|---:|
| X25519 (Conscrypt selected) | 49.2 | 35.4 (0.72×) |
| X-Wing decapsulate, prepared (Conscrypt X25519) | 92.3 | 71.2 (0.77×) |
| ML-DSA-44 verify, prepared (was Conscrypt, now Kotlin off Android) | 46.9 | 34.6 (0.74×) |

The first use of each primitive in a fresh JVM checks its provider. Median of five JVMs, in ms,
Conscrypt registered (ML-KEM on Java 17 finds no backend, so its time is the provider scan):

| First use | JBR 25 before | JBR 25 after | OpenJDK 21 before | OpenJDK 21 after | Temurin 17 before | Temurin 17 after |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 | 91.9 | 76.9 | 103 | 89.5 | 35.6 | 36.4 |
| ML-DSA-44 | 40.1 | 25.3 | 35.8 | 22.0 | 31.7 | 8.6 |
| X25519 | 16.9 | 5.9 | 17.2 | 6.1 | 17.3 | 6.8 |

Android and Apple were not measured.

### Kotlin/JS: fewer allocations and a float64 Montgomery product

On Node.js an `IntArray` or `ByteArray` over 64 bytes keeps its backing store outside V8's heap
and costs 1-2 µs to allocate in a loop of them (64 bytes and under: about 0.05 µs). `Keccak32`
kept its state in one `IntArray(50)`, so every new sponge paid for it, and an ML-KEM
encapsulation made twelve polynomials, seven sponges and seven PRF and XOF buffers. Now
`Keccak32` keeps its state in four arrays of at most 16 words, ML-KEM allocates its polynomials
and buffers once per operation, ML-DSA shares one sponge and buffer across ExpandA, ExpandS
and ExpandMask, and on Kotlin/JS ML-DSA's `montgomeryMul` is two `Math.imul`s and six float64
operations (exact for every `Int` pair, the proof in its KDoc) instead of eight `Math.imul`s.
Production benchmark builds, timed with the crypto lane held on 2026-12-18 from 00:37 to 00:53
UTC, caae51a and this change interleaved, two rounds of 3 warm-up and 5 one-second iterations
each (Node.js 24.16.0), the 1-minute load 1.01-1.09; medians in µs, noble and node:crypto from
the same session:

| Operation | crypto-kmp JS caae51a | crypto-kmp JS now | Now / before | noble | node:crypto |
|---|---:|---:|---:|---:|---:|
| SHA3-256, 1 KiB | 14.1 | 13.5 | 0.96× | 35.8 | 4.70 |
| SHA3-512, 1 KiB | 23.1 | 22.8 | 0.98× | 65.8 | 7.29 |
| SHAKE128, 1 KiB to 32 B | 12.5 | 12.2 | 0.97× | 33.4 | 4.47 |
| SHAKE256, 1 KiB to 64 B | 14.5 | 13.6 | 0.94× | 36.2 | 4.76 |
| ML-KEM-768 key pair from seed | 206 | 161 | 0.78× | 95.4 | 46.5 |
| ML-KEM-768 encapsulate | 206 | 167 | 0.81× | 109 | 29.5 |
| ML-KEM-768 decapsulate | 243 | 202 | 0.83× | 135 | 38.7 |
| ML-KEM-768 encapsulate, prepared | 97.0 | 78.8 | 0.81× | — | — |
| ML-KEM-768 decapsulate, prepared | 132 | 113 | 0.86× | — | — |
| ML-DSA-44 key pair from seed | 395 | 326 | 0.83× | 195 | 126 |
| ML-DSA-44 sign 1 KiB (hedged) | 1,273 | 983 | 0.77× | 612 | 590 |
| ML-DSA-44 verify 1 KiB | 391 | 319 | 0.82× | 213 | 122 |
| ML-DSA-44 sign, prepared | 1,008 | 713 | 0.71× | — | — |
| ML-DSA-44 verify, prepared | 149 | 104 | 0.70× | — | — |
| X-Wing encapsulate | 35,945 | 33,938 | 0.94× | 2,137 | — |
| X-Wing decapsulate (32-byte seed key) | 35,228 | 35,543 | 1.01× | 1,886 | — |

The SHA-3 rows moved within this session's spread (a one-hash benchmark makes one sponge, and
other runs put them at 0.90-1.13×); X-Wing and HPKE (all within 0.91-1.01×) stay X25519's.
Where the gain came from, in an earlier run of the same session with a first version of the
ML-KEM changes (3 rounds, the 1-minute load 1.0-2.3): `Keccak32` alone took ML-KEM to
0.88-0.94× and left ML-DSA at 0.94-1.06×; the buffer changes took ML-KEM the rest of the way and
left ML-DSA within that run's spread; the float64 Montgomery product took ML-DSA from there to
0.72-0.88× (signing 0.73×). In a CPU profile of an
encapsulation with a prepared key, `crypto.getRandomValues` (`randomFillSync`) was 8.8% of the
time, about 6.6 µs for 32 bytes.

The other targets: Kotlin/Wasm (interleaved, 3 rounds of 5 half-second iterations, the 1-minute
load 0.92-1.3) came out at 0.85-0.97× on ML-KEM and 0.87-1.12× on ML-DSA (verification 1.12× and
1.02× in two runs, key generation 0.95× and 0.92×); linuxX64 (two interleaved Gradle `pqKmp`
runs per build, load 1.03-1.17) at 0.84-1.06×, where the unchanged SHA-3 rows moved 0.87-0.98×.
On the JVM (both jars in one process, seven or nine rounds, load 0.87-1.04) Temurin 17.0.21, which runs
the Kotlin code, gave 0.97-0.99× on every ML-KEM and ML-DSA row and 1.01× on the unchanged
`sha3256`; JBR 25 and OpenJDK 21, where JCA serves most rows, moved 0.84-1.12× across three
runs, but for one 1.36× on ML-DSA key generation (1.00× and 1.07× in the others). None of that
is a change beyond the spread. A first version that called ML-KEM's base multiply-add from
decapsulation as well as from `vecBaseMulAcc` was 10-30% slower on Wasm: Binaryen no longer
inlined it into `vecBaseMulAcc`, and the profile showed its array reads as calls. Decapsulation
goes through `vecBaseMulAcc` again.

### ML-KEM-1024

Measured separately, on another machine (Apple M4, macOS; JetBrains Runtime 25.0.4.1), so its times
don't compare with the tables above: µs per operation, 3 warm-up and 5 measured half-second
iterations, against Bouncy Castle 1.87, JCA (SunJCE), noble 0.8 and node:crypto. As above, JCA and
node:crypto generate a fresh key pair, and the others derive it from the seed. "Prepared" takes a
parsed `EncapsulationKey` or `DecapsulationKey`.

| | crypto-kmp | Bouncy Castle | JCA | noble | node:crypto |
|---|---:|---:|---:|---:|---:|
| JVM, key pair from seed | 29.1 | 31.1 | 19.8 | — | — |
| JVM, encapsulate | 31.8 | 33.2 | 15.3 | — | — |
| JVM, decapsulate | 40.1 | 39.9 | 20.4 | — | — |
| JVM, encapsulate, prepared | 16.9 | — | — | — | — |
| JVM, decapsulate, prepared | 24.7 | — | — | — | — |
| Android phone, key pair from seed | 132 | 190 | — | — | — |
| Android phone, encapsulate | 133 | 196 | — | — | — |
| Android phone, decapsulate | 166 | 236 | — | — | — |
| Kotlin/JS, key pair from seed | 94.7 | — | — | 52.2 | 26.5 |
| Kotlin/JS, encapsulate | 102 | — | — | 56.2 | 14.6 |
| Kotlin/JS, decapsulate | 122 | — | — | 68.1 | 20.5 |
| Kotlin/JS, encapsulate, prepared | 40.1 | — | — | — | — |
| Kotlin/JS, decapsulate, prepared | 59.3 | — | — | — | — |
| Kotlin/Wasm, key pair from seed | 56.6 | — | — | — | — |
| Kotlin/Wasm, encapsulate | 59.9 | — | — | — | — |
| Kotlin/Wasm, decapsulate | 76.5 | — | — | — | — |
| Kotlin/Wasm, encapsulate, prepared | 34.4 | — | — | — | — |
| Kotlin/Wasm, decapsulate, prepared | 49.3 | — | — | — | — |

These are the Kotlin code's times; OpenJDK's now takes the byte-array calls ("Level 5 and the NIST
curves: less time and less garbage"). On the JVM the Kotlin code is level with
Bouncy Castle and 1.5-2.1× behind SunJCE. Kotlin/JS is 1.8× behind noble, and Wasm within 1.12× of it.
ML-KEM-768 runs on the same core now. Before and after that change, on the Kotlin code (JCA off),
it measured 0.99-1.01× on the JVM, 0.96-1.03× on Kotlin/JS and Wasm, and 0.99-1.00× on the phone.

The phone is a Xiaomi 23122PCD1G (Snapdragon 7s Gen 2, Android 16): medians of `:benchmark-android`
after Microbenchmark's warm-up. There it takes 0.68-0.70× of Bouncy Castle's time; the
provider has no ML-KEM that the benchmark can call.

### ML-DSA-87

Measured separately, on another machine (Apple M4, macOS; JetBrains Runtime 25.0.4.1), so its times
don't compare with the tables above: µs per operation on a 1 KiB message (hedged signing),
3 warm-up and 5 measured half-second iterations, against Bouncy Castle 1.87, JCA (SUN), noble 0.8
and node:crypto. As above, JCA and node:crypto generate a fresh key pair, and the others derive it
from the seed. "Prepared" takes a parsed `PrivateKey` or `PublicKey`.

| | crypto-kmp | Bouncy Castle | JCA | noble | node:crypto |
|---|---:|---:|---:|---:|---:|
| JVM, key pair from seed | 110 | 103 | 69.1 | — | — |
| JVM, sign | 325 | 340 | 154 | — | — |
| JVM, verify | 120 | 116 | 61.7 | — | — |
| JVM, sign, prepared | 225 | — | — | — | — |
| JVM, verify, prepared | 33.8 | — | — | — | — |
| Android phone, key pair from seed | 409 | 493 | — | — | — |
| Android phone, sign | 1,019 | 1,286 | — | — | — |
| Android phone, verify | 404 | 518 | — | — | — |
| Kotlin/JS, key pair from seed | 368 | — | — | 209 | 117 |
| Kotlin/JS, sign | 805 | — | — | 454 | 480 |
| Kotlin/JS, verify | 364 | — | — | 209 | 119 |
| Kotlin/JS, sign, prepared | 457 | — | — | — | — |
| Kotlin/JS, verify, prepared | 64.9 | — | — | — | — |
| Kotlin/Wasm, key pair from seed | 194 | — | — | — | — |
| Kotlin/Wasm, sign | 590 | — | — | — | — |
| Kotlin/Wasm, verify | 194 | — | — | — | — |
| Kotlin/Wasm, sign, prepared | 407 | — | — | — | — |
| Kotlin/Wasm, verify, prepared | 57.2 | — | — | — | — |

These are the Kotlin code's times; OpenJDK's now signs, and verifies with a byte-array key ("Level 5
and the NIST curves: less time and less garbage"). On the JVM the Kotlin code is within 1.07× of
Bouncy Castle and 1.6-2.1× behind SUN. Kotlin/JS is 1.7-1.8× behind noble; Wasm is 1.3× behind it
on signing and takes 0.93× its time on the rest. A parsed public key saves most of a verification,
which is expanding the matrix A. The signing rows are the noisiest (up to ±9% on the JVM): how often
a signature restarts is random.
ML-DSA-44 runs on the same core now. Before and after that change, on the Kotlin code (JCA off), it
measured 0.99-1.01× on the JVM, 0.99-1.02× on Kotlin/JS and on the phone, and 0.92-0.97× on Wasm.

The phone is a Xiaomi 23122PCD1G (Snapdragon 7s Gen 2, Android 16): medians of `:benchmark-android`
after Microbenchmark's warm-up. There it takes 0.78-0.83× of Bouncy Castle's time; the
provider has no ML-DSA-87.

### HPKE with ML-KEM-1024

Measured with ML-KEM-1024, on the same machine and settings: µs per operation for a 64-byte message
with HKDF-SHA256 and AES-128-GCM, against Bouncy Castle 1.87.

| | crypto-kmp | Bouncy Castle |
|---|---:|---:|
| JVM, DeriveKeyPair | 29.4 | 31.7 |
| JVM, seal | 37.1 | 43.5 |
| JVM, open | 58.7 | 49.8 |
| Android phone, DeriveKeyPair | 131 | 193 |
| Android phone, seal | 190 | 247 |
| Android phone, open | 281 | 282 |
| Kotlin/JS, DeriveKeyPair | 95.3 | — |
| Kotlin/JS, seal | 656 | — |
| Kotlin/JS, open | 706 | — |
| Kotlin/Wasm, DeriveKeyPair | 55.9 | — |
| Kotlin/Wasm, seal | 85.4 | — |
| Kotlin/Wasm, open | 130 | — |

Open takes HPKE's 64-byte private key and expands it on every call, while Bouncy Castle keeps the
expanded keys; the overload that takes an `MlKem1024.DecapsulationKey` skips that too (not measured
here).

### HPKE with MLKEM1024-P384

Measured with ML-KEM-1024, on the same machine and settings: µs per operation for a 64-byte message
with HKDF-SHA256 and AES-128-GCM, against Bouncy Castle 1.87.

| | crypto-kmp | Bouncy Castle |
|---|---:|---:|
| JVM, DeriveKeyPair | 291 | 303 |
| JVM, seal | 873 | 735 |
| JVM, open | 893 | 434 |
| Android phone, DeriveKeyPair | 1,169 | 1,571 |
| Android phone, seal | 3,622 | 3,578 |
| Android phone, open | 3,683 | 2,238 |
| Kotlin/JS, DeriveKeyPair | 46,279 | — |
| Kotlin/JS, seal | 148,056 | — |
| Kotlin/JS, open | 147,213 | — |
| Kotlin/Wasm, DeriveKeyPair | 475 | — |
| Kotlin/Wasm, seal | 1,433 | — |
| Kotlin/Wasm, open | 1,480 | — |

P-384 is most of the time on every platform. Open takes the 32-byte seed and derives both key pairs
from it on every call, while Bouncy Castle keeps the expanded keys; the overload that takes an
`MlKem1024P384.PrivateKey` skips that too (not measured here). These times are from before the P-384 work of "Level 5 and the NIST curves: less time and less
garbage", which halves them on the JVM and takes Kotlin/JS's 0.15 s to a few milliseconds.

### Level 5 and the NIST curves: less time and less garbage

What P-384, P-256, ML-KEM-1024, ML-DSA-87 and the HPKE suites on them gained after the sections
above were written, whose crypto-kmp columns are from before it. Run on 2027-01-01 on a shared
4-vCPU Intel Xeon at 2.8 GHz, OpenJDK 21.0.13 and Node.js 22.24, so the times compare with each
other and not with the tables above. Before is bebacd2. Times are µs per operation and bytes are
what JMH's `-prof gc` counts allocated per operation, in short runs (half-second iterations): allow
10% on a time, more on the HPKE with MLKEM1024-P384 rows. Bytes barely vary.

| JVM | Before, µs | After, µs | Before, bytes | After, bytes |
|---|---:|---:|---:|---:|
| P-384 shared secret | 1,336 | 576 | 494,749 | 5,433 |
| P-384 public key | 602 | 249 | 195,345 | 2,147 |
| P-256 shared secret | 505 | 356 | 218,096 | 5,605 |
| P-256 public key | 225 | 154 | 84,092 | 1,850 |
| ML-KEM-1024 key pair from seed | 79.9 | 77.3 | 47,249 | 28,777 |
| ML-KEM-1024 encapsulate | 84.0 | 60.2 (JCA) | 38,434 | 63,673 |
| ML-KEM-1024 decapsulate | 108 | 77.4 (JCA) | 48,218 | 63,121 |
| ML-KEM-1024 encapsulate, prepared | 43.2 | 43.9 | 10,983 | 8,945 |
| ML-KEM-1024 decapsulate, prepared | 63.9 | 64.2 | 16,481 | 10,225 |
| ML-DSA-87 key pair from seed | 266 | 255 | 109,900 | 29,164 |
| ML-DSA-87 sign | 825 | 493 (JCA) | 140,133 | 285,821 |
| ML-DSA-87 verify | 275 | 232 (JCA) | 90,340 | 179,031 |
| ML-DSA-87 sign, prepared | 475 | 477 (JCA) | 50,707 | 254,747 |
| ML-DSA-87 verify, prepared | 68.3 | 69.1 | 19,777 | 12,497 |
| HPKE ML-KEM-1024 DeriveKeyPair | 84 | 52.2 (JCA) | 44,793 | 43,409 |
| HPKE ML-KEM-1024 seal | 100 | 83.2 (JCA) | 52,282 | 77,562 |
| HPKE ML-KEM-1024 open | 157 | 142 (JCA) | 72,866 | 82,522 |
| HPKE MLKEM1024-P384 DeriveKeyPair | 693 | 329 | 242,394 | 30,437 |
| HPKE MLKEM1024-P384 seal | 2,108 | 1,020 | 748,429 | 45,948 |
| HPKE MLKEM1024-P384 open | 2,150 | 1,039 | 766,651 | 71,363 |

- **The curves.** Doublings run in Jacobian coordinates (8 products, where the complete formula
  takes 13), scalars in signed digits, and public keys on a wider comb. P-384's field has 14 limbs
  of 28 bits with the additions left uncarried, and one set of field elements serves a whole scalar
  multiplication, which is where the garbage went.
- **OpenJDK's ML-KEM-1024 and ML-DSA-87** (`JcaMlKem1024`, `JcaMlDsa87`) take the byte-array calls
  and ML-DSA-87's prepared signing, as they do for the smaller sets. They trade memory for time:
  OpenJDK allocates 2-8 times what the Kotlin code would. With a parsed key, its ML-KEM-1024
  expands the 16 polynomials of A on every call, so it is no faster than the Kotlin code at
  decapsulating (63.1 to 64.0 µs on JDK 21, 65.3 to 63.2 on JDK 25) and slower at encapsulating
  (53.6 to 43.5, 55.0 to 42.8), for four times the allocation: parsed keys stay on Kotlin. Its
  prepared ML-DSA-87 signing is level here; on the Apple M4 of "ML-DSA-87" above, JCA signed in 154 µs
  to the prepared Kotlin code's 225.
- **The Kotlin code**, which the other targets, Java 17 and everything OpenJDK refuses run, no longer
  holds A for a key used once: it samples a row at a time. At the same speed it allocates 19,754 bytes
  to encapsulate with ML-KEM-1024 (38,434 before), 25,345 to decapsulate (48,218) and 23,316 to verify
  with ML-DSA-87 (90,340); signing, which needs A for every attempt, went only to 132,651 (140,133).
- **MLKEM1024-P384 stays on the Kotlin ML-KEM.** OpenJDK's was 25 µs faster alone, but next to P-384
  the pair measured 1,002 µs to encapsulate against 908: P-384 itself ran a tenth slower in a process
  that used OpenJDK's AVX-512 ML-KEM, and not with `-XX:UseAVX=2`.

The other targets, in µs, as the best of eight 0.2 s runs on the web and the mean of three 0.7 s
iterations on Linux:

| | Kotlin/JS before | after | Kotlin/Wasm before | after | linuxX64 before | after |
|---|---:|---:|---:|---:|---:|---:|
| P-384 shared secret | 193,701 | 2,550 | 5,854 | 1,426 | 1,561 | 559 |
| P-384 public key | 89,398 | 1,140 | 2,608 | 604 | 712 | 242 |
| P-256 shared secret | 74,794 | 72,318 | 1,724 | 1,122 | 577 | 383 |
| ML-KEM-1024 key pair | 259 | 235 | 304 | 300 | 94.3 | 92.6 |
| ML-KEM-1024 encapsulate | 267 | 246 | 345 | 340 | 101 | 98.2 |
| ML-KEM-1024 decapsulate | 317 | 301 | 448 | 447 | 129 | 124 |
| ML-DSA-87 key pair | 919 | 886 | 893 | 879 | 313 | 300 |
| ML-DSA-87 sign | 1,765 | 1,766 | 2,680 | 2,679 | 922 | 925 |
| ML-DSA-87 verify | 891 | 866 | 925 | 932 | 322 | 310 |
| MLKEM1024-P384 encapsulate | 289,887 | 3,997 | 8,875 | 2,405 | — | — |

On Kotlin/JS P-384 is 76-78 times faster, on a field of 30 limbs of 13 bits whose products fit an
`Int` (`P384Field13`), with no emulated `Long`. P-256 there still has `Long` limbs, and is now 28
times slower than P-384. Argon2id did not change: loading and storing each quarter-round's four words
in memory rather than holding 16 locals took about a tenth off on the JVM, but added 24% on Wasm and
nothing on Linux, so it was left out. Android and Apple were not measured.

### Android and Apple: not measured

There is no device here, and Microbenchmark refuses an emulator. `:benchmark-android` has every
case above (`CryptoBenchmarks`, checked by `PostQuantumSameOutputTest`) against Bouncy Castle 1.87
and the platform provider; it compiles. What the platform offers, from Conscrypt's sources
(`OpenSSLProvider`) and the SDK's API database:

- **Android (Conscrypt / AndroidOpenSSL):** ML-DSA-44/65/87 (`KeyPairGenerator`, `KeyFactory`,
  `Signature`), ML-KEM and X-Wing key pairs and key factories (seed-form PKCS#8, X.509, raw),
  and HPKE through `android.crypto.hpke.Hpke` from API 37 (DHKEM(X25519), ML-KEM-768/1024 and
  X-Wing, with HKDF-SHA256 and AES-GCM or ChaCha20-Poly1305). No SHA-3 or SHAKE `MessageDigest`,
  and the `KEM` API for ML-KEM only where the platform sets its KEM flag (`android.jar` 37 has no
  `javax.crypto.KEM`). The rows run only where the device's provider has them.
- **Apple (CryptoKit, iOS and macOS 26):** `MLKEM768`, `MLKEM1024`, `MLDSA65`, `MLDSA87` (no
  ML-DSA-44), `XWingMLKEM768X25519`, `SHA3_256/384/512` (no SHAKE), and HPKE with
  `XWingMLKEM768X25519_SHA256_AES_GCM_256` (from Apple's CryptoKit documentation). Measuring
  them needs a Mac; crypto-kmp's Apple targets were not run either.

### What the post-quantum numbers say

- **JVM: SHA-3 level with Bouncy Castle and within 1.25× of JCA. ML-KEM and ML-DSA now run on
  OpenJDK's code from Java 21: 1.6-2× faster than the Kotlin code on ML-KEM, 1.4-1.7× on ML-DSA
  signing and 1.2-1.5× on verification, within 1.25× of bare JCA and ahead of Bouncy Castle.**
  The Kotlin code, which Java 17 and the other targets run, is 1.1-1.3× behind Bouncy Castle on
  ML-KEM and 1.1× on ML-DSA; the audit's fixes took ML-DSA from 1.6-1.8× to within 1.1× of it.
  OpenJDK's 17.0.21 backport is slower than the Kotlin code, so it is not used.
  X-Wing decapsulation and HPKE X-Wing open trail Bouncy Castle most (1.35× with the backends on
  JDK 21, 1.6-1.8× on the Kotlin code): it keeps the expanded X-Wing key, and its X25519 is
  faster, as the Curve25519 rows above show.
- **Wasm is the fast web target: 6-8× faster than noble on SHA-3, level with it on ML-KEM and
  ML-DSA (0.85-1.15×), 2.7-5× faster on X-Wing and 3-9× faster than hpke-js on HPKE.**
  node:crypto (OpenSSL in C, servers only) is 1.1-1.2× ahead on SHA-3, 1.9-3.7× on ML-KEM and
  1.25-1.55× on ML-DSA.
- **Kotlin/JS, on 32-bit arithmetic and fewer allocations now: 2.6-2.9× faster than noble on
  SHA-3, 1.5-1.7× behind it on ML-KEM and on ML-DSA** ("Kotlin/JS: fewer allocations and a
  float64 Montgomery product"; it was 1.9-2.4× and 1.8-1.9× behind before that, in another
  session, "Kotlin/JS on 32-bit arithmetic"). It was 10-130×
  behind, with Keccak on a `LongArray` and ML-DSA's Montgomery reduction on `Long` products,
  which Kotlin/JS emulates: 12-23× faster on SHA-3, 7-10× on ML-KEM and 30-72× on ML-DSA. X-Wing
  and HPKE stay 6-45× behind noble and hpke-js, held back by X25519 on emulated `Long`s (the
  Curve25519 item under "Where to improve"). node:crypto, on Node only, is 2.7-3.1× ahead on
  SHA-3, 3.5-5.7× on ML-KEM and 1.7-2.6× on ML-DSA; Kotlin/Wasm stays 1.3-1.8× faster than
  Kotlin/JS on ML-KEM and ML-DSA (from the two sections' runs) and is still the web target to use.
- **Linux native: 1.4-1.7× behind RustCrypto on SHA-3, 2-3.5× behind libcrux and 3.3-4.8× behind
  AWS-LC on ML-KEM and ML-DSA, 1.6-3.3× behind hpke-rs on HPKE.** Those use AVX2 or assembly, or
  cache the expanded matrix (RustCrypto's ML-KEM, 8-11× ahead on encapsulate and decapsulate);
  crypto-kmp's byte rows parse each key on every call, and it has no SIMD.
- **Prepared keys take 0.46-0.72× of the byte call's time on ML-KEM off the JVM (0.83-0.89× on
  JCA, which parses less), 0.35-0.51× on ML-DSA verification, 0.75-0.97× on signing, and
  0.62-0.75× on X-Wing decapsulation and HPKE X-Wing open** ("Prepared keys", ratios within one
  run). X-Wing encapsulation and HPKE seal gain least (0.88-1.0×): X25519 is most of their
  time. Those ratios applied to the 00:53 tables above would only be estimates, since this
  session ran slower.
