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

import com.vitorpamplona.crypto.mldsa.MlDsaPoly.D
import com.vitorpamplona.crypto.mldsa.MlDsaPoly.N
import com.vitorpamplona.crypto.mldsa.MlDsaPoly.Q
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.Shake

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
        val s1 = Array(L) { IntArray(N).also { p -> MlDsaPoly.uniformEta2(p, rhoPrime, it) } }
        val s2 = Array(K) { IntArray(N).also { p -> MlDsaPoly.uniformEta2(p, rhoPrime, L + it) } }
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
        require(privateKey.size == PRIVATE_KEY_SIZE) { "ML-DSA-44 private key must be 2560 bytes" }
        val rnd = if (deterministic) ByteArray(32) else RandomInstance.bytes(32)
        try {
            if (context.isEmpty()) platformMlDsa44?.sign(privateKey, message, rnd)?.let { return it }
            return signMu(privateKey, mu(privateKey, 64, message, context), rnd)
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
        if (context.size > MAX_CONTEXT_SIZE || publicKey.size != PUBLIC_KEY_SIZE) return false
        if (context.isEmpty() && signature.size == SIGNATURE_SIZE) platformMlDsa44?.verify(publicKey, message, signature)?.let { return it }
        val tr = Shake.shake256().update(publicKey).squeeze(64)
        return verifyMu(publicKey, mu(tr, 0, message, context), signature)
    }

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
        require(privateKey.size == PRIVATE_KEY_SIZE) { "ML-DSA-44 private key must be 2560 bytes" }
        val mu =
            Shake
                .shake256()
                .update(privateKey, 64, 64)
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
        val rho = privateKey.copyOfRange(0, 32)
        val s1 = Array(L) { IntArray(N) }
        val s2 = Array(K) { IntArray(N) }
        val t0 = Array(K) { IntArray(N) }
        val rhoPrime = ByteArray(64)
        val y = Array(L) { IntArray(N) }
        val z = Array(L) { IntArray(N) }
        val w1 = Array(K) { IntArray(N) }
        val w0 = Array(K) { IntArray(N) }
        val h = Array(K) { IntArray(N) }
        val cp = IntArray(N)
        val w1Packed = ByteArray(K * W1_BYTES)
        // Everything secret is unpacked inside the try, so a malformed key that fails a
        // require halfway still has its partial s1 and s2 wiped.
        try {
            var off = 128
            for (i in 0 until L) {
                unpackEta(s1[i], privateKey, off)
                off += ETA_BYTES
            }
            for (i in 0 until K) {
                unpackEta(s2[i], privateKey, off)
                off += ETA_BYTES
            }
            for (i in 0 until K) {
                MlDsaPoly.unpackBits(t0[i], privateKey, off, 13)
                for (j in 0 until N) t0[i][j] = (1 shl (D - 1)) - t0[i][j]
                off += T0_BYTES
            }
            // rho'' = H(K || rnd || mu, 64); the sponge held K, so it is wiped.
            val hp = Shake.shake256()
            try {
                hp
                    .update(privateKey, 32, 32)
                    .update(rnd)
                    .update(mu)
                    .squeeze(rhoPrime)
            } finally {
                hp.reset()
            }

            val a = expandA(rho)
            for (p in s1) MlDsaPoly.ntt(p)
            for (p in s2) MlDsaPoly.ntt(p)
            for (p in t0) MlDsaPoly.ntt(p)

            val sig = ByteArray(SIGNATURE_SIZE)
            var nonce = 0
            while (true) {
                for (i in 0 until L) expandMask(y[i], rhoPrime, L * nonce + i)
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
            for (p in s1) p.fill(0)
            for (p in s2) p.fill(0)
            for (p in t0) p.fill(0)
            for (p in y) p.fill(0)
            for (p in z) p.fill(0)
            for (p in w0) p.fill(0)
            for (p in w1) p.fill(0)
            for (p in h) p.fill(0)
            cp.fill(0)
            w1Packed.fill(0)
        }
    }

    /** ML-DSA.Verify_internal(pk, M', sigma). */
    internal fun verifyInternal(
        publicKey: ByteArray,
        messagePrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE) return false
        val tr = Shake.shake256().update(publicKey).squeeze(64)
        val mu =
            Shake
                .shake256()
                .update(tr)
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
        val rho = publicKey.copyOfRange(0, 32)
        val t1 = Array(K) { IntArray(N).also { p -> MlDsaPoly.unpackBits(p, publicKey, 32 + it * T1_BYTES, 10) } }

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
        val a = expandA(rho)
        for (p in z) MlDsaPoly.ntt(p)
        MlDsaPoly.ntt(cp)

        val w1Packed = ByteArray(K * W1_BYTES)
        val w1 = IntArray(N)
        val ct1 = IntArray(N)
        for (i in 0 until K) {
            MlDsaPoly.pointwiseAcc(w1, a[i], z)
            MlDsaPoly.shiftl(t1[i])
            MlDsaPoly.ntt(t1[i])
            MlDsaPoly.pointwise(ct1, cp, t1[i])
            MlDsaPoly.sub(w1, w1, ct1)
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

    private fun expandA(rho: ByteArray): Array<Array<IntArray>> = Array(K) { i -> Array(L) { j -> IntArray(N).also { MlDsaPoly.uniform(it, rho, (i shl 8) + j) } } }

    /** ExpandMask's polynomial: BitUnpack of SHAKE256(rho'' || kappa) with gamma1 = 2^17. */
    private fun expandMask(
        y: IntArray,
        rhoPrime: ByteArray,
        kappa: Int,
    ) {
        val xof = Shake.shake256()
        val buf = ByteArray(Z_BYTES)
        try {
            xof
                .update(rhoPrime)
                .update(kappa and 0xFF)
                .update(kappa ushr 8)
                .squeeze(buf)
            MlDsaPoly.unpack18(y, buf, 0)
            for (j in 0 until N) y[j] = GAMMA1 - y[j]
        } finally {
            xof.reset()
            buf.fill(0)
        }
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
