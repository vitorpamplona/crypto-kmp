/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.crypto.mldsa

import com.vitorpamplona.crypto.PlatformKeySlot
import com.vitorpamplona.crypto.mldsa.MlDsaPoly.D
import com.vitorpamplona.crypto.mldsa.MlDsaPoly.N
import com.vitorpamplona.crypto.mldsa.MlDsaPoly.Q
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.Shake
import kotlin.concurrent.Volatile

/**
 * FIPS 204 ML-DSA-44 (k = 4, l = 4, eta = 2, tau = 39, gamma1 = 2^17, gamma2 = (q-1)/88,
 * omega = 80): a 1,312-byte public key, a 2,560-byte private key, a 2,420-byte signature, and
 * the 32-byte seed xi that FIPS 204 recommends storing in place of the private key.
 *
 * [sign] and [verify] are the pure (not HashML-DSA) external interface of FIPS 204 §5.2 and
 * §5.3, with a context string of at most 255 bytes. Signing is hedged by default (32 fresh
 * random bytes, FIPS 204 §3.4); pass [deterministic] for the deterministic variant.
 * Verification enforces the canonical signature decoding of Algorithm 21 (hint indices
 * strictly increasing per polynomial, at most omega in all, the unused bytes zero).
 *
 * Signing takes no branch and makes no table lookup on secret values beyond the rejection
 * loop FIPS 204 prescribes, whose restarts leak nothing about the key (§3.4, §6.2).
 *
 * To sign or verify many times with one key, parse it once: [PrivateKey.fromBytes] and
 * [PublicKey.fromBytes] keep the key, decoded and with its matrix A expanded on the first call
 * that needs them, and the [sign] and [verify] overloads that take them skip that work on every
 * later call. The byte-array calls parse a key and run the same code. Where the platform's
 * ML-DSA runs instead (OpenJDK from Java 21, an Android provider; an empty context only), the
 * byte-array calls hand it the bytes, and a parsed key keeps the provider's own key object, made
 * on its first call, so it is not imported again. A parsed public key verifies on the Kotlin code
 * except on Android's own provider: OpenJDK's ML-DSA expands A on every call and so takes about
 * twice as long.
 */
public object MlDsa44 {
    public const val SEED_SIZE: Int = 32
    public const val PUBLIC_KEY_SIZE: Int = 1312
    public const val PRIVATE_KEY_SIZE: Int = 2560
    public const val SIGNATURE_SIZE: Int = 2420
    public const val MAX_CONTEXT_SIZE: Int = 255

    private const val K = 4
    private const val L = 4
    private const val ETA = 2
    private const val TAU = 39
    private const val BETA = TAU * ETA
    private const val GAMMA1 = 1 shl 17
    private const val GAMMA2 = (Q - 1) / 88
    private const val OMEGA = 80
    private const val CTILDE_BYTES = 32
    private const val T1_BYTES = 320
    private const val T0_BYTES = 416
    private const val ETA_BYTES = 96
    private const val Z_BYTES = 576
    private const val W1_BYTES = 192

    /** A new key pair from 32 fresh random bytes. */
    public fun generateKeyPair(): MlDsaKeyPair = keyPairFromSeed(RandomInstance.bytes(SEED_SIZE))

    /** ML-DSA.KeyGen_internal(xi) for the 32-byte [seed] xi. */
    public fun keyPairFromSeed(seed: ByteArray): MlDsaKeyPair {
        require(seed.size == SEED_SIZE) { "ML-DSA seed must be 32 bytes" }
        // (rho, rho', K) = H(xi || k || l); the sponge held xi, so it is wiped.
        val h = Shake.shake256()
        val expanded =
            try {
                h
                    .update(seed)
                    .update(K)
                    .update(L)
                    .squeeze(128)
            } finally {
                h.reset()
            }
        val rho = expanded.copyOfRange(0, 32)
        val rhoPrime = expanded.copyOfRange(32, 96)
        val key = expanded.copyOfRange(96, 128)
        expanded.fill(0)

        val a = expandA(rho)
        // One SHAKE256 and block buffer for the eight secret polynomials, wiped after.
        val xof = Shake.shake256()
        val block = ByteArray(MlDsaPoly.SHAKE256_BLOCK_BYTES)
        val s1 = Array(L) { IntArray(N).also { p -> MlDsaPoly.uniformEta2(p, rhoPrime, it, xof, block) } }
        val s2 = Array(K) { IntArray(N).also { p -> MlDsaPoly.uniformEta2(p, rhoPrime, L + it, xof, block) } }
        xof.reset()
        block.fill(0)
        val s1Hat = Array(L) { s1[it].copyOf().also(MlDsaPoly::ntt) }

        val t1 = Array(K) { IntArray(N) }
        val t0 = Array(K) { IntArray(N) }
        val t = IntArray(N)
        for (i in 0 until K) {
            MlDsaPoly.pointwiseAcc(t, a[i], s1Hat)
            MlDsaPoly.reduce(t)
            MlDsaPoly.invNttToMont(t)
            MlDsaPoly.add(t, t, s2[i])
            MlDsaPoly.caddq(t)
            MlDsaPoly.power2round(t1[i], t0[i], t)
        }

        val pk = ByteArray(PUBLIC_KEY_SIZE)
        rho.copyInto(pk, 0)
        for (i in 0 until K) MlDsaPoly.packBits(pk, 32 + i * T1_BYTES, t1[i], 10)
        val tr = Shake.shake256().update(pk).squeeze(64)

        val sk = ByteArray(PRIVATE_KEY_SIZE)
        rho.copyInto(sk, 0)
        key.copyInto(sk, 32)
        tr.copyInto(sk, 64)
        // One scratch polynomial for the shifted s1, s2 and t0, wiped with the rest.
        val packed = IntArray(N)
        var off = 128
        for (i in 0 until L) {
            for (j in 0 until N) packed[j] = ETA - s1[i][j]
            MlDsaPoly.packBits(sk, off, packed, 3)
            off += ETA_BYTES
        }
        for (i in 0 until K) {
            for (j in 0 until N) packed[j] = ETA - s2[i][j]
            MlDsaPoly.packBits(sk, off, packed, 3)
            off += ETA_BYTES
        }
        for (i in 0 until K) {
            for (j in 0 until N) packed[j] = (1 shl (D - 1)) - t0[i][j]
            MlDsaPoly.packBits(sk, off, packed, 13)
            off += T0_BYTES
        }

        packed.fill(0)
        rhoPrime.fill(0)
        key.fill(0)
        t.fill(0)
        for (p in s1) p.fill(0)
        for (p in s2) p.fill(0)
        for (p in s1Hat) p.fill(0)
        for (p in t0) p.fill(0)
        return MlDsaKeyPair(pk, sk, seed.copyOf())
    }

    /**
     * ML-DSA.Sign(sk, M, ctx): a pure FIPS 204 signature of [message] under [context].
     * Hedged unless [deterministic]. Throws [IllegalArgumentException] for a malformed key or a
     * context over 255 bytes.
     */
    public fun sign(
        privateKey: ByteArray,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        deterministic: Boolean = false,
    ): ByteArray {
        require(context.size <= MAX_CONTEXT_SIZE) { "ML-DSA context must be at most 255 bytes" }
        val rnd = if (deterministic) ByteArray(32) else RandomInstance.bytes(32)
        try {
            if (context.isEmpty() && privateKey.size == PRIVATE_KEY_SIZE) {
                platformMlDsa44?.sign(privateKey, message, rnd)?.let { return it }
            }
            // The Kotlin code, without asking the backend (and importing the key) again.
            val key = PrivateKey.fromBytes(privateKey)
            try {
                return signMu(key, mu(key.liveTr(), 0, message, context), rnd)
            } finally {
                key.wipe()
            }
        } finally {
            rnd.fill(0)
        }
    }

    /**
     * ML-DSA.Sign(sk, M, ctx) with a parsed [privateKey]: the same signature as the byte-array
     * [sign], without decoding the key, moving s1, s2 and t0 to the NTT domain or expanding A
     * again. Throws [IllegalArgumentException] for a context over 255 bytes and
     * [IllegalStateException] once the key is wiped.
     */
    public fun sign(
        privateKey: PrivateKey,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        deterministic: Boolean = false,
    ): ByteArray {
        require(context.size <= MAX_CONTEXT_SIZE) { "ML-DSA context must be at most 255 bytes" }
        val tr = privateKey.liveTr()
        val rnd = if (deterministic) ByteArray(32) else RandomInstance.bytes(32)
        try {
            if (context.isEmpty()) {
                platformMlDsa44?.let { backend ->
                    val handle = privateKey.platform.get(backend) { backend.privateKey(privateKey.encoded) }
                    if (handle != null) backend.sign(handle, message, rnd)?.let { return it }
                }
            }
            return signMu(privateKey, mu(tr, 0, message, context), rnd)
        } finally {
            rnd.fill(0)
        }
    }

    /** ML-DSA.Verify(pk, M, sigma, ctx) for a pure FIPS 204 signature. */
    public fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean {
        // A signature of the wrong size is rejected before the key is parsed.
        if (context.size > MAX_CONTEXT_SIZE || publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) return false
        if (context.isEmpty()) platformMlDsa44?.verify(publicKey, message, signature)?.let { return it }
        return verifyKotlin(PublicKey.fromBytes(publicKey), message, signature, context)
    }

    /**
     * ML-DSA.Verify(pk, M, sigma, ctx) with a parsed [publicKey]: the same answer as the
     * byte-array [verify], without hashing the key, decoding t1 or expanding A again.
     */
    public fun verify(
        publicKey: PublicKey,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean {
        if (context.size > MAX_CONTEXT_SIZE || signature.size != SIGNATURE_SIZE) return false
        if (context.isEmpty()) {
            platformMlDsa44?.takeIf { it.verifiesParsedKeys }?.let { backend ->
                val handle = publicKey.platform.get(backend) { backend.publicKey(publicKey.encoded) }
                if (handle != null) backend.verify(handle, message, signature)?.let { return it }
            }
        }
        return verifyKotlin(publicKey, message, signature, context)
    }

    /** [verify] on the Kotlin code, for a [context] of at most 255 bytes. */
    private fun verifyKotlin(
        publicKey: PublicKey,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean = verifyMu(publicKey, mu(publicKey.tr, 0, message, context), signature)

    /**
     * mu = H(tr || M', 64) with M' = 0 || |ctx| || ctx || M (FIPS 204 Algorithms 2, 3 and 7),
     * for the 64-byte tr at [trOffset] of [tr]; absorbed in pieces, so M' is never built.
     */
    private fun mu(
        tr: ByteArray,
        trOffset: Int,
        message: ByteArray,
        context: ByteArray,
    ): ByteArray =
        Shake
            .shake256()
            .update(tr, trOffset, 64)
            .update(0)
            .update(context.size)
            .update(context)
            .update(message)
            .squeeze(64)

    /** ML-DSA.Sign_internal(sk, M', rnd). */
    internal fun signInternal(
        privateKey: ByteArray,
        messagePrime: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        val key = PrivateKey.fromBytes(privateKey)
        try {
            return signInternal(key, messagePrime, rnd)
        } finally {
            key.wipe()
        }
    }

    /** ML-DSA.Sign_internal(sk, M', rnd) with a parsed [privateKey]. */
    internal fun signInternal(
        privateKey: PrivateKey,
        messagePrime: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        val mu =
            Shake
                .shake256()
                .update(privateKey.liveTr())
                .update(messagePrime)
                .squeeze(64)
        return signMu(privateKey, mu, rnd)
    }

    /** Sign_internal from mu = H(tr || M', 64) (the "external mu" form). */
    internal fun signMu(
        privateKey: ByteArray,
        mu: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        require(privateKey.size == PRIVATE_KEY_SIZE) { "ML-DSA-44 private key must be 2560 bytes" }
        require(mu.size == 64 && rnd.size == 32)
        val key = PrivateKey.fromBytes(privateKey)
        try {
            return signMu(key, mu, rnd)
        } finally {
            key.wipe()
        }
    }

    /** Sign_internal from mu with a parsed [privateKey]: s1, s2, t0 and A already in the NTT domain. */
    internal fun signMu(
        privateKey: PrivateKey,
        mu: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        require(mu.size == 64 && rnd.size == 32)
        val s1 = privateKey.liveS1()
        val s2 = privateKey.s2Hat
        val t0 = privateKey.t0Hat
        val a = privateKey.aHat
        val rhoPrime = ByteArray(64)
        val y = Array(L) { IntArray(N) }
        val z = Array(L) { IntArray(N) }
        val w1 = Array(K) { IntArray(N) }
        val w0 = Array(K) { IntArray(N) }
        val h = Array(K) { IntArray(N) }
        val cp = IntArray(N)
        val w1Packed = ByteArray(K * W1_BYTES)
        // ExpandMask's sponge and output, made once for every restart.
        val maskXof = Shake.shake256()
        val maskBytes = ByteArray(Z_BYTES)
        try {
            // rho'' = H(K || rnd || mu, 64); the sponge held K, so it is wiped.
            val hp = Shake.shake256()
            try {
                hp
                    .update(privateKey.key)
                    .update(rnd)
                    .update(mu)
                    .squeeze(rhoPrime)
            } finally {
                hp.reset()
            }

            val sig = ByteArray(SIGNATURE_SIZE)
            var nonce = 0
            while (true) {
                for (i in 0 until L) expandMask(y[i], rhoPrime, L * nonce + i, maskXof, maskBytes)
                nonce++
                for (i in 0 until L) {
                    y[i].copyInto(z[i])
                    MlDsaPoly.ntt(z[i])
                }
                for (i in 0 until K) {
                    MlDsaPoly.pointwiseAcc(w1[i], a[i], z)
                    MlDsaPoly.reduce(w1[i])
                    MlDsaPoly.invNttToMont(w1[i])
                    MlDsaPoly.caddq(w1[i])
                    MlDsaPoly.decompose88(w1[i], w0[i], w1[i])
                    MlDsaPoly.pack6(w1Packed, i * W1_BYTES, w1[i])
                }
                val cTilde =
                    Shake
                        .shake256()
                        .update(mu)
                        .update(w1Packed)
                        .squeeze(CTILDE_BYTES)
                MlDsaPoly.challenge(cp, cTilde, TAU)
                MlDsaPoly.ntt(cp)

                var reject = false
                for (i in 0 until L) {
                    MlDsaPoly.pointwise(z[i], cp, s1[i])
                    MlDsaPoly.invNttToMont(z[i])
                    MlDsaPoly.add(z[i], z[i], y[i])
                    MlDsaPoly.reduce(z[i])
                    if (MlDsaPoly.exceedsNorm(z[i], GAMMA1 - BETA)) reject = true
                }
                if (reject) continue

                for (i in 0 until K) {
                    MlDsaPoly.pointwise(h[i], cp, s2[i])
                    MlDsaPoly.invNttToMont(h[i])
                    MlDsaPoly.sub(w0[i], w0[i], h[i])
                    MlDsaPoly.reduce(w0[i])
                    if (MlDsaPoly.exceedsNorm(w0[i], GAMMA2 - BETA)) reject = true
                }
                if (reject) continue

                for (i in 0 until K) {
                    MlDsaPoly.pointwise(h[i], cp, t0[i])
                    MlDsaPoly.invNttToMont(h[i])
                    MlDsaPoly.reduce(h[i])
                    if (MlDsaPoly.exceedsNorm(h[i], GAMMA2)) reject = true
                }
                if (reject) continue

                var hints = 0
                for (i in 0 until K) {
                    MlDsaPoly.add(w0[i], w0[i], h[i])
                    hints += MlDsaPoly.makeHint88(h[i], w0[i], w1[i])
                }
                if (hints > OMEGA) continue

                cTilde.copyInto(sig, 0)
                for (i in 0 until L) {
                    // z is the signature from here on: shift it in place for packing.
                    for (j in 0 until N) z[i][j] = GAMMA1 - z[i][j]
                    MlDsaPoly.packBits(sig, CTILDE_BYTES + i * Z_BYTES, z[i], 18)
                }
                packHints(sig, CTILDE_BYTES + L * Z_BYTES, h)
                return sig
            }
        } finally {
            rhoPrime.fill(0)
            for (p in y) p.fill(0)
            for (p in z) p.fill(0)
            for (p in w0) p.fill(0)
            for (p in w1) p.fill(0)
            for (p in h) p.fill(0)
            cp.fill(0)
            w1Packed.fill(0)
            maskXof.reset()
            maskBytes.fill(0)
        }
    }

    /** ML-DSA.Verify_internal(pk, M', sigma). */
    internal fun verifyInternal(
        publicKey: ByteArray,
        messagePrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE) return false
        return verifyInternal(PublicKey.fromBytes(publicKey), messagePrime, signature)
    }

    /** ML-DSA.Verify_internal(pk, M', sigma) with a parsed [publicKey]. */
    internal fun verifyInternal(
        publicKey: PublicKey,
        messagePrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val mu =
            Shake
                .shake256()
                .update(publicKey.tr)
                .update(messagePrime)
                .squeeze(64)
        return verifyMu(publicKey, mu, signature)
    }

    /** Verify_internal from mu (the "external mu" form). */
    internal fun verifyMu(
        publicKey: ByteArray,
        mu: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE || mu.size != 64) return false
        return verifyMu(PublicKey.fromBytes(publicKey), mu, signature)
    }

    /** Verify_internal from mu with a parsed [publicKey]: t1 and A already in the NTT domain. */
    internal fun verifyMu(
        publicKey: PublicKey,
        mu: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (signature.size != SIGNATURE_SIZE || mu.size != 64) return false
        val t1 = publicKey.t1Hat

        val cTilde = signature.copyOfRange(0, CTILDE_BYTES)
        val z = Array(L) { IntArray(N) }
        for (i in 0 until L) {
            MlDsaPoly.unpack18(z[i], signature, CTILDE_BYTES + i * Z_BYTES)
            for (j in 0 until N) z[i][j] = GAMMA1 - z[i][j]
        }
        val h = Array(K) { IntArray(N) }
        if (!unpackHints(h, signature, CTILDE_BYTES + L * Z_BYTES)) return false
        for (i in 0 until L) if (MlDsaPoly.exceedsNorm(z[i], GAMMA1 - BETA)) return false

        val cp = IntArray(N)
        MlDsaPoly.challenge(cp, cTilde, TAU)
        val a = publicKey.aHat
        for (p in z) MlDsaPoly.ntt(p)
        MlDsaPoly.ntt(cp)

        val w1Packed = ByteArray(K * W1_BYTES)
        val w1 = IntArray(N)
        for (i in 0 until K) {
            MlDsaPoly.pointwiseAcc(w1, a[i], z)
            MlDsaPoly.subPointwise(w1, cp, t1[i])
            MlDsaPoly.reduce(w1)
            MlDsaPoly.invNttToMont(w1)
            MlDsaPoly.caddq(w1)
            MlDsaPoly.useHint88(w1, w1, h[i])
            MlDsaPoly.pack6(w1Packed, i * W1_BYTES, w1)
        }
        val again =
            Shake
                .shake256()
                .update(mu)
                .update(w1Packed)
                .squeeze(CTILDE_BYTES)
        return again.contentEquals(cTilde)
    }

    /**
     * A parsed ML-DSA-44 public key: tr = H(pk, 64), t1 decoded, scaled by 2^d and moved to
     * the NTT domain, and the matrix A-hat expanded from rho, each made on the first [verify]
     * on the Kotlin code that needs it (one that fails early, on a malformed signature, makes
     * no A-hat), so later ones skip them. Expanded, it holds 20 polynomials of 256 `Int`s
     * (20 KiB: A-hat is 16 of them) beside its 1,312-byte encoding. Where the platform's ML-DSA
     * is in use for parsed keys (an Android provider; OpenJDK's is slower here than the Kotlin
     * code), it keeps that provider's key object instead, made on the first [verify]. Public
     * data: share it between threads freely, and two keys with the same encoding are equal.
     */
    public class PublicKey internal constructor(
        internal val encoded: ByteArray,
    ) {
        // Made on first use. Public data computed the same way every time: two threads may both
        // make one, and either is kept.
        @Volatile private var trOrNull: ByteArray? = null

        @Volatile private var t1HatOrNull: Array<IntArray>? = null

        @Volatile private var aHatOrNull: Array<Array<IntArray>>? = null

        /** tr = H(pk, 64). */
        internal val tr: ByteArray get() =
            trOrNull ?: Shake
                .shake256()
                .update(encoded)
                .squeeze(64)
                .also { trOrNull = it }

        /** NTT(t1 * 2^d). */
        internal val t1Hat: Array<IntArray>
            get() =
                t1HatOrNull ?: Array(K) {
                    IntArray(N).also { p ->
                        MlDsaPoly.unpackBits(p, encoded, 32 + it * T1_BYTES, 10)
                        MlDsaPoly.shiftl(p)
                        MlDsaPoly.ntt(p)
                    }
                }.also { t1HatOrNull = it }

        /** A-hat, expanded from rho. */
        internal val aHat: Array<Array<IntArray>> get() = aHatOrNull ?: expandA(encoded.copyOfRange(0, 32)).also { aHatOrNull = it }

        /** Whether A-hat was made yet, for tests. */
        internal val aHatMade: Boolean get() = aHatOrNull != null

        /** The platform backend's own key object, made from the encoding on first use. */
        internal val platform = PlatformKeySlot()

        /** The 1,312-byte encoding rho || t1, a copy. */
        public fun toByteArray(): ByteArray = encoded.copyOf()

        /** Equal to another public key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is PublicKey && other.encoded.contentEquals(encoded)

        override fun hashCode(): Int = encoded.contentHashCode()

        override fun toString(): String = "MlDsa44.PublicKey(<$PUBLIC_KEY_SIZE bytes>)"

        public companion object {
            /** Parses a 1,312-byte public key; throws [IllegalArgumentException] for any other length. */
            public fun fromBytes(publicKey: ByteArray): PublicKey {
                require(publicKey.size == PUBLIC_KEY_SIZE) { "ML-DSA-44 public key must be 1312 bytes" }
                return PublicKey(publicKey.copyOf())
            }
        }
    }

    /**
     * A parsed ML-DSA-44 private key: K and tr split out, and s1, s2 and t0 decoded and moved
     * to the NTT domain and the matrix A-hat expanded from rho on the first [sign] on the Kotlin
     * code, so later ones skip them. Expanded, it holds 28 polynomials of 256 `Int`s (28 KiB:
     * A-hat is 16 of them, s1-hat, s2-hat and t0-hat 12) beside a copy of its 2,560-byte
     * encoding; where the platform's ML-DSA signs (OpenJDK from Java 21) it makes none of them
     * and keeps that provider's key object instead, made on the first [sign].
     *
     * It holds secrets: [wipe] (or [close], for `use { }`) zeroes s1-hat, s2-hat and t0-hat
     * (where they were made), K and the encoding and drops (and, where the provider can,
     * destroys) the provider's key object, after which [sign] and [toByteArray] throw
     * [IllegalStateException]. Signatures may be made on several threads at once; [wipe] must
     * not race them. Two keys are equal only when they are the same object.
     */
    public class PrivateKey internal constructor(
        internal val encoded: ByteArray,
    ) : AutoCloseable {
        private var wiped = false

        internal val key: ByteArray = encoded.copyOfRange(32, 64)
        private val tr: ByteArray = encoded.copyOfRange(64, 128)
        private val rho: ByteArray = encoded.copyOfRange(0, 32)

        /** s1-hat, s2-hat and t0-hat, decoded on first use; at most once, so one copy to wipe. */
        private val secrets = lazy { Secrets.decode(encoded) }

        /** A-hat: public, made on first use (two threads may both make one; either is kept). */
        @Volatile private var aHatOrNull: Array<Array<IntArray>>? = null

        internal val aHat: Array<Array<IntArray>> get() = aHatOrNull ?: expandA(rho).also { aHatOrNull = it }

        internal val s2Hat: Array<IntArray> get() = secrets.value.s2Hat

        internal val t0Hat: Array<IntArray> get() = secrets.value.t0Hat

        /** Whether s1-hat, s2-hat and t0-hat (and A-hat) were made yet, for tests. */
        internal val secretsMade: Boolean get() = secrets.isInitialized()

        internal val aHatMade: Boolean get() = aHatOrNull != null

        /** The platform backend's own key object, made from the encoding on first use. */
        internal val platform = PlatformKeySlot()

        internal fun liveS1(): Array<IntArray> {
            check(!wiped) { "ML-DSA-44 private key was wiped" }
            return secrets.value.s1Hat
        }

        internal fun liveTr(): ByteArray {
            check(!wiped) { "ML-DSA-44 private key was wiped" }
            return tr
        }

        /** The 2,560-byte encoding (secret), a copy. */
        public fun toByteArray(): ByteArray {
            check(!wiped) { "ML-DSA-44 private key was wiped" }
            return encoded.copyOf()
        }

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe() {
            wiped = true
            encoded.fill(0)
            key.fill(0)
            // Only what was made: wiping makes nothing.
            if (secrets.isInitialized()) secrets.value.wipe()
            platform.clear()
        }

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "MlDsa44.PrivateKey(<secret>)"

        /** The NTT forms of s1, s2 and t0. */
        private class Secrets(
            val s1Hat: Array<IntArray>,
            val s2Hat: Array<IntArray>,
            val t0Hat: Array<IntArray>,
        ) {
            fun wipe() {
                for (p in s1Hat) p.fill(0)
                for (p in s2Hat) p.fill(0)
                for (p in t0Hat) p.fill(0)
            }

            companion object {
                /** Decodes the secret polynomials of a 2,560-byte key [fromBytes] has checked. */
                fun decode(privateKey: ByteArray): Secrets {
                    val secrets = Secrets(Array(L) { IntArray(N) }, Array(K) { IntArray(N) }, Array(K) { IntArray(N) })
                    // A malformed key that fails a require halfway still has its partial s1 and s2 wiped.
                    try {
                        var off = 128
                        for (i in 0 until L) {
                            unpackEta(secrets.s1Hat[i], privateKey, off)
                            off += ETA_BYTES
                        }
                        for (i in 0 until K) {
                            unpackEta(secrets.s2Hat[i], privateKey, off)
                            off += ETA_BYTES
                        }
                        for (i in 0 until K) {
                            val t0 = secrets.t0Hat[i]
                            MlDsaPoly.unpackBits(t0, privateKey, off, 13)
                            for (j in 0 until N) t0[j] = (1 shl (D - 1)) - t0[j]
                            off += T0_BYTES
                        }
                        for (p in secrets.s1Hat) MlDsaPoly.ntt(p)
                        for (p in secrets.s2Hat) MlDsaPoly.ntt(p)
                        for (p in secrets.t0Hat) MlDsaPoly.ntt(p)
                        return secrets
                    } catch (e: Throwable) {
                        secrets.wipe()
                        throw e
                    }
                }
            }
        }

        public companion object {
            /**
             * Parses a 2,560-byte private key: throws [IllegalArgumentException] for any other
             * length or for an s1 or s2 coefficient outside [-eta, eta] (the same checks
             * [sign] runs).
             */
            public fun fromBytes(privateKey: ByteArray): PrivateKey {
                require(privateKey.size == PRIVATE_KEY_SIZE) { "ML-DSA-44 private key must be 2560 bytes" }
                require(etaInRange(privateKey)) { "malformed ML-DSA-44 private key" }
                return PrivateKey(privateKey.copyOf())
            }
        }
    }

    /** ExpandA: the 16 polynomials of A-hat, on one SHAKE128 and block buffer (public data). */
    private fun expandA(rho: ByteArray): Array<Array<IntArray>> {
        val xof = Shake.shake128()
        val block = ByteArray(MlDsaPoly.SHAKE128_BLOCK_BYTES)
        return Array(K) { i -> Array(L) { j -> IntArray(N).also { MlDsaPoly.uniform(it, rho, (i shl 8) + j, xof, block) } } }
    }

    /**
     * ExpandMask's polynomial: BitUnpack of SHAKE256(rho'' || kappa) with gamma1 = 2^17, on the
     * caller's [xof] (reset first) and [Z_BYTES]-byte [buf], which hold secrets afterwards: the
     * caller resets and wipes them once done.
     */
    private fun expandMask(
        y: IntArray,
        rhoPrime: ByteArray,
        kappa: Int,
        xof: Shake,
        buf: ByteArray,
    ) {
        xof.reset()
        xof
            .update(rhoPrime)
            .update(kappa and 0xFF)
            .update(kappa ushr 8)
            .squeeze(buf, 0, Z_BYTES)
        MlDsaPoly.unpack18(y, buf, 0)
        for (j in 0 until N) y[j] = GAMMA1 - y[j]
    }

    /** s = eta - BitUnpack(3 bits). A 3-bit value above 2 * eta is not a valid key. */
    private fun unpackEta(
        s: IntArray,
        sk: ByteArray,
        off: Int,
    ) {
        MlDsaPoly.unpackBits(s, sk, off, 3)
        var bad = 0
        for (j in 0 until N) {
            bad = bad or ((2 * ETA - s[j]) ushr 31)
            s[j] = ETA - s[j]
        }
        require(bad == 0) { "malformed ML-DSA-44 private key" }
    }

    /** HintBitPack (Algorithm 20): the indices of set hints, then the running count per polynomial. */
    private fun packHints(
        sig: ByteArray,
        off: Int,
        h: Array<IntArray>,
    ) {
        var k = 0
        for (i in 0 until K) {
            for (j in 0 until N) {
                if (h[i][j] != 0) sig[off + k++] = j.toByte()
            }
            sig[off + OMEGA + i] = k.toByte()
        }
    }

    /**
     * HintBitUnpack (Algorithm 21), rejecting every non-canonical encoding: a count that goes
     * down or past omega, indices not strictly increasing within a polynomial, a non-zero
     * unused index byte. Reads the K + omega bytes at [off] of [sig] and sets [h], all zero on
     * entry.
     */
    internal fun unpackHints(
        h: Array<IntArray>,
        sig: ByteArray,
        off: Int,
    ): Boolean {
        var k = 0
        for (i in 0 until K) {
            val end = sig[off + OMEGA + i].toInt() and 0xFF
            if (end < k || end > OMEGA) return false
            for (j in k until end) {
                val idx = sig[off + j].toInt() and 0xFF
                if (j > k && idx <= (sig[off + j - 1].toInt() and 0xFF)) return false
                h[i][idx] = 1
            }
            k = end
        }
        for (j in k until OMEGA) if (sig[off + j].toInt() != 0) return false
        return true
    }
}

/** An ML-DSA key pair, with the 32-byte [seed] it came from. */
public class MlDsaKeyPair(
    public val publicKey: ByteArray,
    public val privateKey: ByteArray,
    public val seed: ByteArray,
) {
    override fun toString(): String = "MlDsaKeyPair(publicKey=<${publicKey.size} bytes>, privateKey=<secret>)"
}
