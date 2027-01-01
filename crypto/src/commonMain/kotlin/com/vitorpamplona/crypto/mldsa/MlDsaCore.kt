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
 * FIPS 204 ML-DSA for one parameter set, which [MlDsa44] and [MlDsa87] each hold one of: the
 * matrix's [k] rows and [l] columns, the challenge's [tau] and [cTildeBytes], gamma1 = 2^[gamma1Bits],
 * [gamma2] ((q - 1) / 88 or (q - 1) / 32) and [omega] are all that differs (eta = 2 in both;
 * ML-DSA-65, whose eta is 4, is not covered). The public objects document the operations; this
 * holds their checks, the choice between [platform] and the Kotlin code, and the Kotlin code
 * itself, over the parsed keys [MlDsaPublicKey] and [MlDsaPrivateKey].
 */
internal class MlDsaCore(
    /** The parameter set's name in FIPS 204, for messages. */
    val name: String,
    private val k: Int,
    private val l: Int,
    private val tau: Int,
    gamma1Bits: Int,
    private val gamma2: Int,
    private val omega: Int,
    private val cTildeBytes: Int,
    /** The platform's implementation of this parameter set, asked on every call (tests swap it); null runs Kotlin. */
    private val platform: () -> MlDsaBackend?,
    /**
     * [platform]'s backend if it verifies with parsed keys ([MlDsaBackend.verifiesParsedKeys]), else
     * null: a parameter of its own so that a platform which knows the answer need not load its backend.
     */
    private val platformForParsedVerify: () -> MlDsaBackend?,
) {
    private val beta = tau * ETA
    private val gamma1 = 1 shl gamma1Bits

    /** The width of a coefficient of z, in (-gamma1, gamma1], and the bytes of one of its polynomials. */
    private val zBits = gamma1Bits + 1
    private val zBytes = zBits * N / 8

    /** Whether w1's coefficients are in [0, 15] (four bits each) rather than [0, 43] (six). */
    private val w1In4Bits = gamma2 == (Q - 1) / 32
    private val w1Bytes = (if (w1In4Bits) 4 else 6) * N / 8

    val publicKeySize: Int = 32 + k * T1_BYTES
    val privateKeySize: Int = 128 + (k + l) * ETA_BYTES + k * T0_BYTES
    val signatureSize: Int = cTildeBytes + l * zBytes + omega + k

    private fun malformedKey() = "malformed $name private key"

    fun generateKeyPair(): MlDsaKeyPair = keyPairFromSeed(RandomInstance.bytes(SEED_SIZE))

    fun keyPairFromSeed(seed: ByteArray): MlDsaKeyPair {
        require(seed.size == SEED_SIZE) { "ML-DSA seed must be 32 bytes" }
        // (rho, rho', K) = H(xi || k || l); the sponge held xi, so it is wiped.
        val h = Shake.shake256()
        val expanded =
            try {
                h
                    .update(seed)
                    .update(k)
                    .update(l)
                    .squeeze(128)
            } finally {
                h.reset()
            }
        val rho = expanded.copyOfRange(0, 32)
        val rhoPrime = expanded.copyOfRange(32, 96)
        val key = expanded.copyOfRange(96, 128)
        expanded.fill(0)

        // A a row at a time: key generation reads each row once. s2, t, t1 and t0 are one polynomial
        // each, packed before the next is made, so this holds 2 * l + 5 polynomials and no matrix.
        val sampler = MatrixSampler(rho)
        val row = Array(l) { IntArray(N) }
        val pk = ByteArray(publicKeySize)
        val sk = ByteArray(privateKeySize)
        // One SHAKE256 and block buffer for the k + l secret polynomials, wiped after.
        val xof = Shake.shake256()
        val block = ByteArray(MlDsaPoly.SHAKE256_BLOCK_BYTES)
        val s1 = Array(l) { IntArray(N) }
        val s2 = IntArray(N)
        val t = IntArray(N)
        val t1 = IntArray(N)
        val t0 = IntArray(N)
        // The shifted s1, s2 and t0 on their way into sk.
        val packed = IntArray(N)
        try {
            val s2Offset = 128 + l * ETA_BYTES
            val t0Offset = s2Offset + k * ETA_BYTES
            for (i in 0 until l) {
                MlDsaPoly.uniformEta2(s1[i], rhoPrime, i, xof, block)
                for (j in 0 until N) packed[j] = ETA - s1[i][j]
                MlDsaPoly.packBits(sk, 128 + i * ETA_BYTES, packed, 3)
                MlDsaPoly.ntt(s1[i])
            }
            rho.copyInto(pk, 0)
            for (i in 0 until k) {
                MlDsaPoly.uniformEta2(s2, rhoPrime, l + i, xof, block)
                for (j in 0 until N) packed[j] = ETA - s2[j]
                MlDsaPoly.packBits(sk, s2Offset + i * ETA_BYTES, packed, 3)

                sampler.sample(row, i)
                MlDsaPoly.pointwiseAcc(t, row, s1)
                MlDsaPoly.reduce(t)
                MlDsaPoly.invNttToMont(t)
                MlDsaPoly.add(t, t, s2)
                MlDsaPoly.caddq(t)
                MlDsaPoly.power2round(t1, t0, t)
                MlDsaPoly.packBits(pk, 32 + i * T1_BYTES, t1, 10)
                for (j in 0 until N) packed[j] = (1 shl (D - 1)) - t0[j]
                MlDsaPoly.packBits(sk, t0Offset + i * T0_BYTES, packed, 13)
            }

            rho.copyInto(sk, 0)
            key.copyInto(sk, 32)
            Shake
                .shake256()
                .update(pk)
                .squeeze(sk, 64, 64)
            return MlDsaKeyPair(pk, sk, seed.copyOf())
        } finally {
            xof.reset()
            block.fill(0)
            packed.fill(0)
            rhoPrime.fill(0)
            key.fill(0)
            for (p in s1) p.fill(0)
            s2.fill(0)
            t.fill(0)
            t0.fill(0)
        }
    }

    /** Parses a public key; throws [IllegalArgumentException] for the wrong length. */
    fun publicKey(publicKey: ByteArray): MlDsaPublicKey {
        require(publicKey.size == publicKeySize) { "$name public key must be $publicKeySize bytes" }
        return MlDsaPublicKey(this, publicKey.copyOf())
    }

    /** Parses a private key; throws [IllegalArgumentException] for the wrong length or an s1 or s2 out of range. */
    fun privateKey(privateKey: ByteArray): MlDsaPrivateKey {
        require(privateKey.size == privateKeySize) { "$name private key must be $privateKeySize bytes" }
        require(etaInRange(privateKey)) { malformedKey() }
        return MlDsaPrivateKey(this, privateKey.copyOf())
    }

    /**
     * Whether every s1 and s2 coefficient of a [privateKey] of the right size decodes to
     * [-eta, eta]: a check JCA does not make (FIPS 204 leaves malformed keys to the
     * implementation), so it runs before a platform's code too. Branch-free over the secret
     * coefficients.
     */
    fun etaInRange(privateKey: ByteArray): Boolean {
        val p = IntArray(N)
        var bad = 0
        // s1 then s2: k + l polynomials of 96 bytes from offset 128, three bits per coefficient.
        for (i in 0 until k + l) {
            MlDsaPoly.unpackBits(p, privateKey, 128 + i * ETA_BYTES, 3)
            for (c in p) bad = bad or ((2 * ETA - c) ushr 31)
        }
        p.fill(0)
        return bad == 0
    }

    fun sign(
        privateKey: ByteArray,
        message: ByteArray,
        context: ByteArray,
        deterministic: Boolean,
    ): ByteArray {
        require(context.size <= MAX_CONTEXT_SIZE) { "ML-DSA context must be at most 255 bytes" }
        val rnd = if (deterministic) ByteArray(32) else RandomInstance.bytes(32)
        try {
            if (context.isEmpty() && privateKey.size == privateKeySize) {
                platform()?.sign(this, privateKey, message, rnd)?.let { return it }
            }
            // The Kotlin code, without asking the backend (and importing the key) again.
            val key = privateKey(privateKey)
            try {
                return signMu(key, mu(key.liveTr(), 0, message, context), rnd)
            } finally {
                key.wipe()
            }
        } finally {
            rnd.fill(0)
        }
    }

    fun sign(
        privateKey: MlDsaPrivateKey,
        message: ByteArray,
        context: ByteArray,
        deterministic: Boolean,
    ): ByteArray {
        require(context.size <= MAX_CONTEXT_SIZE) { "ML-DSA context must be at most 255 bytes" }
        val tr = privateKey.liveTr()
        val rnd = if (deterministic) ByteArray(32) else RandomInstance.bytes(32)
        try {
            if (context.isEmpty()) {
                platform()?.let { backend ->
                    val handle = privateKey.platform.get(backend) { backend.privateKey(privateKey.encoded) }
                    if (handle != null) backend.sign(handle, message, rnd)?.let { return it }
                }
            }
            return signMu(privateKey, mu(tr, 0, message, context), rnd)
        } finally {
            rnd.fill(0)
        }
    }

    fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean {
        // A signature of the wrong size is rejected before the key is parsed.
        if (context.size > MAX_CONTEXT_SIZE || publicKey.size != publicKeySize || signature.size != signatureSize) return false
        if (context.isEmpty()) platform()?.verify(publicKey, message, signature)?.let { return it }
        return verifyKotlin(publicKey(publicKey), message, signature, context, keepDecoded = false)
    }

    fun verify(
        publicKey: MlDsaPublicKey,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean {
        if (context.size > MAX_CONTEXT_SIZE || signature.size != signatureSize) return false
        if (context.isEmpty()) {
            platformForParsedVerify()?.let { backend ->
                val handle = publicKey.platform.get(backend) { backend.publicKey(publicKey.encoded) }
                if (handle != null) backend.verify(handle, message, signature)?.let { return it }
            }
        }
        return verifyKotlin(publicKey, message, signature, context, keepDecoded = true)
    }

    /** [verify] on the Kotlin code, for a [context] of at most 255 bytes. */
    private fun verifyKotlin(
        publicKey: MlDsaPublicKey,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray,
        keepDecoded: Boolean,
    ): Boolean = verifyMu(publicKey, mu(publicKey.tr, 0, message, context), signature, keepDecoded)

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
    fun signInternal(
        privateKey: ByteArray,
        messagePrime: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        val key = privateKey(privateKey)
        try {
            return signInternal(key, messagePrime, rnd)
        } finally {
            key.wipe()
        }
    }

    /** ML-DSA.Sign_internal(sk, M', rnd) with a parsed [privateKey]. */
    fun signInternal(
        privateKey: MlDsaPrivateKey,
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
    fun signMu(
        privateKey: ByteArray,
        mu: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        require(mu.size == 64 && rnd.size == 32)
        val key = privateKey(privateKey)
        try {
            return signMu(key, mu, rnd)
        } finally {
            key.wipe()
        }
    }

    /** Sign_internal from mu with a parsed [privateKey]: s1, s2, t0 and A already in the NTT domain. */
    fun signMu(
        privateKey: MlDsaPrivateKey,
        mu: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        require(mu.size == 64 && rnd.size == 32)
        val s1 = privateKey.liveS1()
        val s2 = privateKey.s2Hat
        val t0 = privateKey.t0Hat
        val a = privateKey.aHat
        val rhoPrime = ByteArray(64)
        val y = Array(l) { IntArray(N) }
        val z = Array(l) { IntArray(N) }
        val w1 = Array(k) { IntArray(N) }
        val w0 = Array(k) { IntArray(N) }
        val h = IntArray(N)
        val cp = IntArray(N)
        val w1Packed = ByteArray(k * w1Bytes)
        // ExpandMask's sponge and output, made once for every restart.
        val maskXof = Shake.shake256()
        val maskBytes = ByteArray(zBytes)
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

            val sig = ByteArray(signatureSize)
            var nonce = 0
            while (true) {
                for (i in 0 until l) expandMask(y[i], rhoPrime, l * nonce + i, maskXof, maskBytes)
                nonce++
                for (i in 0 until l) {
                    y[i].copyInto(z[i])
                    MlDsaPoly.ntt(z[i])
                }
                for (i in 0 until k) {
                    MlDsaPoly.pointwiseAcc(w1[i], a[i], z)
                    MlDsaPoly.reduce(w1[i])
                    MlDsaPoly.invNttToMont(w1[i])
                    MlDsaPoly.caddq(w1[i])
                    decompose(w1[i], w0[i], w1[i])
                    packW1(w1Packed, i * w1Bytes, w1[i])
                }
                val cTilde =
                    Shake
                        .shake256()
                        .update(mu)
                        .update(w1Packed)
                        .squeeze(cTildeBytes)
                MlDsaPoly.challenge(cp, cTilde, tau)
                MlDsaPoly.ntt(cp)

                var reject = false
                for (i in 0 until l) {
                    MlDsaPoly.pointwise(z[i], cp, s1[i])
                    MlDsaPoly.invNttToMont(z[i])
                    MlDsaPoly.add(z[i], z[i], y[i])
                    MlDsaPoly.reduce(z[i])
                    if (MlDsaPoly.exceedsNorm(z[i], gamma1 - beta)) reject = true
                }
                if (reject) continue

                for (i in 0 until k) {
                    MlDsaPoly.pointwise(h, cp, s2[i])
                    MlDsaPoly.invNttToMont(h)
                    MlDsaPoly.sub(w0[i], w0[i], h)
                    MlDsaPoly.reduce(w0[i])
                    if (MlDsaPoly.exceedsNorm(w0[i], gamma2 - beta)) reject = true
                }
                if (reject) continue

                // w0[i] becomes w0 - c * s2 + c * t0, and then the hints that w1[i] needs with it.
                for (i in 0 until k) {
                    MlDsaPoly.pointwise(h, cp, t0[i])
                    MlDsaPoly.invNttToMont(h)
                    MlDsaPoly.reduce(h)
                    if (MlDsaPoly.exceedsNorm(h, gamma2)) reject = true
                    MlDsaPoly.add(w0[i], w0[i], h)
                }
                if (reject) continue

                var hints = 0
                for (i in 0 until k) hints += MlDsaPoly.makeHint(w0[i], w0[i], w1[i], gamma2)
                if (hints > omega) continue

                cTilde.copyInto(sig, 0)
                for (i in 0 until l) {
                    // z is the signature from here on: shift it in place for packing.
                    for (j in 0 until N) z[i][j] = gamma1 - z[i][j]
                    MlDsaPoly.packBits(sig, cTildeBytes + i * zBytes, z[i], zBits)
                }
                packHints(sig, cTildeBytes + l * zBytes, w0)
                return sig
            }
        } finally {
            rhoPrime.fill(0)
            for (p in y) p.fill(0)
            for (p in z) p.fill(0)
            for (p in w0) p.fill(0)
            for (p in w1) p.fill(0)
            h.fill(0)
            cp.fill(0)
            w1Packed.fill(0)
            maskXof.reset()
            maskBytes.fill(0)
        }
    }

    /** ML-DSA.Verify_internal(pk, M', sigma). */
    fun verifyInternal(
        publicKey: ByteArray,
        messagePrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != publicKeySize) return false
        return verifyInternal(publicKey(publicKey), messagePrime, signature, keepDecoded = false)
    }

    /** ML-DSA.Verify_internal(pk, M', sigma) with a parsed [publicKey]. */
    fun verifyInternal(
        publicKey: MlDsaPublicKey,
        messagePrime: ByteArray,
        signature: ByteArray,
        keepDecoded: Boolean = true,
    ): Boolean {
        val mu =
            Shake
                .shake256()
                .update(publicKey.tr)
                .update(messagePrime)
                .squeeze(64)
        return verifyMu(publicKey, mu, signature, keepDecoded)
    }

    /** Verify_internal from mu (the "external mu" form). */
    fun verifyMu(
        publicKey: ByteArray,
        mu: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != publicKeySize || signature.size != signatureSize || mu.size != 64) return false
        return verifyMu(publicKey(publicKey), mu, signature, keepDecoded = false)
    }

    /**
     * Verify_internal from mu with a parsed [publicKey]. Where [keepDecoded], t1 and A are in the NTT
     * domain in the key, made there on first use. A key parsed for this call alone is used without
     * it: t1 is decoded and A sampled a row at a time, and neither exists as a whole.
     */
    fun verifyMu(
        publicKey: MlDsaPublicKey,
        mu: ByteArray,
        signature: ByteArray,
        keepDecoded: Boolean = true,
    ): Boolean {
        if (signature.size != signatureSize || mu.size != 64) return false
        val cTilde = signature.copyOfRange(0, cTildeBytes)
        val z = Array(l) { IntArray(N) }
        for (i in 0 until l) {
            unpackZ(z[i], signature, cTildeBytes + i * zBytes)
            for (j in 0 until N) z[i][j] = gamma1 - z[i][j]
        }
        val hints = cTildeBytes + l * zBytes
        if (!hintsValid(signature, hints)) return false
        for (i in 0 until l) if (MlDsaPoly.exceedsNorm(z[i], gamma1 - beta)) return false

        val cp = IntArray(N)
        MlDsaPoly.challenge(cp, cTilde, tau)
        val a = if (keepDecoded) publicKey.aHat else null
        val t1 = if (keepDecoded) publicKey.t1Hat else null
        val sampler = if (a == null) MatrixSampler(publicKey.encoded.copyOfRange(0, 32)) else null
        val row = if (a == null) Array(l) { IntArray(N) } else emptyArray()
        // t1's polynomial where the key does not hold it, and then the hints of the same row.
        val p1 = IntArray(N)
        for (p in z) MlDsaPoly.ntt(p)
        MlDsaPoly.ntt(cp)

        val w1Packed = ByteArray(k * w1Bytes)
        val w1 = IntArray(N)
        for (i in 0 until k) {
            sampler?.sample(row, i)
            MlDsaPoly.pointwiseAcc(w1, if (a != null) a[i] else row, z)
            if (t1 == null) decodeT1(p1, publicKey.encoded, i)
            MlDsaPoly.subPointwise(w1, cp, if (t1 != null) t1[i] else p1)
            MlDsaPoly.reduce(w1)
            MlDsaPoly.invNttToMont(w1)
            MlDsaPoly.caddq(w1)
            unpackHints(p1, signature, hints, i)
            useHint(w1, w1, p1)
            packW1(w1Packed, i * w1Bytes, w1)
        }
        val again =
            Shake
                .shake256()
                .update(mu)
                .update(w1Packed)
                .squeeze(cTildeBytes)
        return again.contentEquals(cTilde)
    }

    /** t1-hat = NTT(t1 * 2^d) from a public key's encoding. */
    fun decodeT1(publicKey: ByteArray): Array<IntArray> = Array(k) { i -> IntArray(N).also { decodeT1(it, publicKey, i) } }

    /** Polynomial [i] of [decodeT1]'s, into [p]. */
    private fun decodeT1(
        p: IntArray,
        publicKey: ByteArray,
        i: Int,
    ) {
        MlDsaPoly.unpackBits(p, publicKey, 32 + i * T1_BYTES, 10)
        MlDsaPoly.shiftl(p)
        MlDsaPoly.ntt(p)
    }

    /** Decodes the secret polynomials of a private key [privateKey] has checked, to the NTT domain. */
    fun decodeSecrets(privateKey: ByteArray): MlDsaSecrets {
        val secrets = MlDsaSecrets(Array(l) { IntArray(N) }, Array(k) { IntArray(N) }, Array(k) { IntArray(N) })
        // A malformed key that fails a require halfway still has its partial s1 and s2 wiped.
        try {
            var off = 128
            for (i in 0 until l) {
                unpackEta(secrets.s1Hat[i], privateKey, off)
                off += ETA_BYTES
            }
            for (i in 0 until k) {
                unpackEta(secrets.s2Hat[i], privateKey, off)
                off += ETA_BYTES
            }
            for (i in 0 until k) {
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

    /** ExpandA: the k * l polynomials of A-hat (public data). */
    fun expandA(rho: ByteArray): Array<Array<IntArray>> {
        val sampler = MatrixSampler(rho)
        return Array(k) { i -> Array(l) { IntArray(N) }.also { sampler.sample(it, i) } }
    }

    /** ExpandA a row at a time, on one SHAKE128 and block buffer (public data). */
    private inner class MatrixSampler(
        private val rho: ByteArray,
    ) {
        private val xof = Shake.shake128()
        private val block = ByteArray(MlDsaPoly.SHAKE128_BLOCK_BYTES)

        fun sample(
            row: Array<IntArray>,
            i: Int,
        ) {
            for (j in 0 until l) MlDsaPoly.uniform(row[j], rho, (i shl 8) + j, xof, block)
        }
    }

    private fun decompose(
        a1: IntArray,
        a0: IntArray,
        a: IntArray,
    ) = if (w1In4Bits) MlDsaPoly.decompose32(a1, a0, a) else MlDsaPoly.decompose88(a1, a0, a)

    private fun useHint(
        b: IntArray,
        a: IntArray,
        h: IntArray,
    ) = if (w1In4Bits) MlDsaPoly.useHint32(b, a, h) else MlDsaPoly.useHint88(b, a, h)

    /** w1Encode of one polynomial. */
    private fun packW1(
        out: ByteArray,
        off: Int,
        w1: IntArray,
    ) = if (w1In4Bits) MlDsaPoly.pack4(out, off, w1) else MlDsaPoly.pack6(out, off, w1)

    /** The [zBits]-bit fields of one polynomial of z or of the mask y. */
    private fun unpackZ(
        values: IntArray,
        input: ByteArray,
        off: Int,
    ) = if (zBits == 18) MlDsaPoly.unpack18(values, input, off) else MlDsaPoly.unpack20(values, input, off)

    /**
     * ExpandMask's polynomial: BitUnpack of SHAKE256(rho'' || kappa) on the caller's
     * [xof] (reset first) and [zBytes]-byte [buf], which hold secrets afterwards: the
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
            .squeeze(buf, 0, zBytes)
        unpackZ(y, buf, 0)
        for (j in 0 until N) y[j] = gamma1 - y[j]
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
        require(bad == 0) { malformedKey() }
    }

    /** HintBitPack (Algorithm 20): the indices of set hints, then the running count per polynomial. */
    private fun packHints(
        sig: ByteArray,
        off: Int,
        h: Array<IntArray>,
    ) {
        var count = 0
        for (i in 0 until k) {
            for (j in 0 until N) {
                if (h[i][j] != 0) sig[off + count++] = j.toByte()
            }
            sig[off + omega + i] = count.toByte()
        }
    }

    /**
     * HintBitUnpack (Algorithm 21), rejecting every non-canonical encoding: a count that goes
     * down or past omega, indices not strictly increasing within a polynomial, a non-zero
     * unused index byte. Reads the k + omega bytes at [off] of [sig] and sets [h].
     */
    fun unpackHints(
        h: Array<IntArray>,
        sig: ByteArray,
        off: Int,
    ): Boolean {
        if (!hintsValid(sig, off)) return false
        for (i in 0 until k) unpackHints(h[i], sig, off, i)
        return true
    }

    /** Polynomial [i] of hints that passed [hintsValid]. */
    private fun unpackHints(
        h: IntArray,
        sig: ByteArray,
        off: Int,
        i: Int,
    ) {
        h.fill(0)
        val start = if (i == 0) 0 else sig[off + omega + i - 1].toInt() and 0xFF
        val end = sig[off + omega + i].toInt() and 0xFF
        for (j in start until end) h[sig[off + j].toInt() and 0xFF] = 1
    }

    /** [unpackHints]'s checks, without the hints. */
    private fun hintsValid(
        sig: ByteArray,
        off: Int,
    ): Boolean {
        var count = 0
        for (i in 0 until k) {
            val end = sig[off + omega + i].toInt() and 0xFF
            if (end < count || end > omega) return false
            for (j in count until end) {
                val idx = sig[off + j].toInt() and 0xFF
                if (j > count && idx <= (sig[off + j - 1].toInt() and 0xFF)) return false
            }
            count = end
        }
        for (j in count until omega) if (sig[off + j].toInt() != 0) return false
        return true
    }

    companion object {
        const val SEED_SIZE = 32
        const val MAX_CONTEXT_SIZE = 255
        private const val ETA = 2
        private const val T1_BYTES = 320
        private const val T0_BYTES = 416
        private const val ETA_BYTES = 96
    }
}

/**
 * A parsed public key of [core]'s parameter set: what [MlDsa44.PublicKey] and [MlDsa87.PublicKey]
 * hold. Public data.
 */
internal class MlDsaPublicKey(
    private val core: MlDsaCore,
    val encoded: ByteArray,
) {
    // Made on first use. Public data computed the same way every time: two threads may both
    // make one, and either is kept.
    @Volatile private var trOrNull: ByteArray? = null

    @Volatile private var t1HatOrNull: Array<IntArray>? = null

    @Volatile private var aHatOrNull: Array<Array<IntArray>>? = null

    /** tr = H(pk, 64). */
    val tr: ByteArray get() =
        trOrNull ?: Shake
            .shake256()
            .update(encoded)
            .squeeze(64)
            .also { trOrNull = it }

    /** NTT(t1 * 2^d). */
    val t1Hat: Array<IntArray> get() = t1HatOrNull ?: core.decodeT1(encoded).also { t1HatOrNull = it }

    /** A-hat, expanded from rho. */
    val aHat: Array<Array<IntArray>> get() = aHatOrNull ?: core.expandA(encoded.copyOfRange(0, 32)).also { aHatOrNull = it }

    /** Whether A-hat was made yet, for tests. */
    val aHatMade: Boolean get() = aHatOrNull != null

    /** The platform backend's own key object, made from the encoding on first use. */
    val platform = PlatformKeySlot()
}

/**
 * A parsed private key of [core]'s parameter set, whose [encoded] bytes it owns: what
 * [MlDsa44.PrivateKey] and [MlDsa87.PrivateKey] hold. It holds secrets, which [wipe] zeroes.
 */
internal class MlDsaPrivateKey(
    private val core: MlDsaCore,
    val encoded: ByteArray,
) {
    private var wiped = false

    val key: ByteArray = encoded.copyOfRange(32, 64)
    private val tr: ByteArray = encoded.copyOfRange(64, 128)
    private val rho: ByteArray = encoded.copyOfRange(0, 32)

    /** s1-hat, s2-hat and t0-hat, decoded on first use; at most once, so one copy to wipe. */
    private val secrets = lazy { core.decodeSecrets(encoded) }

    /** A-hat: public, made on first use (two threads may both make one; either is kept). */
    @Volatile private var aHatOrNull: Array<Array<IntArray>>? = null

    val aHat: Array<Array<IntArray>> get() = aHatOrNull ?: core.expandA(rho).also { aHatOrNull = it }

    val s2Hat: Array<IntArray> get() = secrets.value.s2Hat

    val t0Hat: Array<IntArray> get() = secrets.value.t0Hat

    /** Whether s1-hat, s2-hat and t0-hat (and A-hat) were made yet, for tests. */
    val secretsMade: Boolean get() = secrets.isInitialized()

    val aHatMade: Boolean get() = aHatOrNull != null

    /** The platform backend's own key object, made from the encoding on first use. */
    val platform = PlatformKeySlot()

    private fun checkLive() = check(!wiped) { "${core.name} private key was wiped" }

    fun liveS1(): Array<IntArray> {
        checkLive()
        return secrets.value.s1Hat
    }

    fun liveTr(): ByteArray {
        checkLive()
        return tr
    }

    /** The encoding (secret), a copy. */
    fun toByteArray(): ByteArray {
        checkLive()
        return encoded.copyOf()
    }

    /** Zeroes the secret parts and drops the platform's key; the key cannot be used afterwards. */
    fun wipe() {
        wiped = true
        encoded.fill(0)
        key.fill(0)
        // Only what was made: wiping makes nothing.
        if (secrets.isInitialized()) secrets.value.wipe()
        platform.clear()
    }
}

/** The NTT forms of a private key's s1, s2 and t0. */
internal class MlDsaSecrets(
    val s1Hat: Array<IntArray>,
    val s2Hat: Array<IntArray>,
    val t0Hat: Array<IntArray>,
) {
    fun wipe() {
        for (p in s1Hat) p.fill(0)
        for (p in s2Hat) p.fill(0)
        for (p in t0Hat) p.fill(0)
    }
}
