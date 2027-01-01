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
package com.vitorpamplona.crypto.mlkem

import com.vitorpamplona.crypto.PlatformKeySlot
import com.vitorpamplona.crypto.mlkem.MlKemPoly.N
import com.vitorpamplona.crypto.mlkem.MlKemPoly.POLY_BYTES
import com.vitorpamplona.crypto.mlkem.MlKemPoly.Q
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.SHA3_512_RATE
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.useOnce
import kotlin.concurrent.Volatile

/**
 * FIPS 203 ML-KEM for one parameter set, which [MlKem768] and [MlKem1024] each hold one of: the
 * module rank [k] and the ciphertext's compression to [du] and [dv] bits are all that differs
 * (eta1 = eta2 = 2 in both; ML-KEM-512, whose eta1 is 3, is not covered). The public objects
 * document the operations; this holds their checks, the choice between [platform] and the Kotlin
 * code, and the Kotlin code itself, over the parsed keys [MlKemPublicKey] and [MlKemSecretKey].
 */
internal class MlKemCore(
    /** The parameter set's name in FIPS 203, for messages. */
    val name: String,
    private val k: Int,
    private val du: Int,
    private val dv: Int,
    /** The platform's implementation of this parameter set, asked on every call (tests swap it); null runs Kotlin. */
    private val platform: () -> MlKemBackend?,
    /**
     * [platform]'s backend if it takes parsed keys ([MlKemBackend.takesParsedKeys]), else null: a
     * parameter of its own so that a platform which knows the answer need not load its backend.
     */
    val platformForParsedKeys: () -> MlKemBackend? = { platform()?.takeIf { it.takesParsedKeys } },
) {
    /** The bytes of t-hat or s-hat, [k] polynomials of twelve-bit coefficients. */
    private val polyVecBytes = k * POLY_BYTES

    /** The bytes of one compressed polynomial of u. */
    private val uBytes = du * N / 8

    val encapsulationKeySize: Int = polyVecBytes + 32
    val decapsulationKeySize: Int = polyVecBytes + encapsulationKeySize + 64
    val ciphertextSize: Int = k * uBytes + dv * N / 8

    fun generateKeyPair(): MlKemKeyPair = keyPairFromSeed(RandomInstance.bytes(SEED_SIZE))

    fun keyPairFromSeed(seed: ByteArray): MlKemKeyPair {
        val key = secretKeyFromSeed(seed, keepMatrix = false)
        try {
            return MlKemKeyPair(key.publicKey.toByteArray(), key.toByteArray(), seed.copyOf())
        } finally {
            key.wipe()
        }
    }

    /** The encapsulation key of [seed] alone, from the [backend] where there is one that takes a seed. */
    fun encapsulationKeyFromSeed(
        seed: ByteArray,
        backend: MlKemBackend? = platform(),
    ): ByteArray {
        require(seed.size == SEED_SIZE) { "ML-KEM seed must be 64 bytes" }
        backend?.encapsulationKeyFromSeed(seed)?.let { return it }
        val key = secretKeyFromSeed(seed, keepMatrix = false)
        try {
            return key.publicKey.toByteArray()
        } finally {
            key.wipe()
        }
    }

    /**
     * ML-KEM.Decaps with the decapsulation key of [seed], for one use: a [backend] expands the seed
     * itself, and the Kotlin code keeps the A of its key generation for the re-encryption.
     */
    fun decapsulateFromSeed(
        seed: ByteArray,
        ciphertext: ByteArray,
        backend: MlKemBackend? = platform(),
    ): ByteArray {
        require(seed.size == SEED_SIZE) { "ML-KEM seed must be 64 bytes" }
        requireCiphertextSize(ciphertext)
        backend?.decapsulationKeyFromSeed(seed).useOnce { backend?.decapsulate(it, ciphertext) }?.let { return it }
        val key = secretKeyFromSeed(seed, keepMatrix = true)
        try {
            return decapsulateKotlin(key, ciphertext, keepMatrix = true)
        } finally {
            key.wipe()
        }
    }

    /**
     * ML-KEM.KeyGen_internal, with the decoded key in the result, and A (as A^T) where
     * [keepMatrix]: a key kept for later calls wants it, unless a platform backend does that work
     * (the Kotlin code then expands it again only if it ever runs with this key). Without it, A is
     * one row of k polynomials at a time, not k * k.
     */
    fun secretKeyFromSeed(
        seed: ByteArray,
        keepMatrix: Boolean = platformForParsedKeys() == null,
    ): MlKemSecretKey {
        require(seed.size == SEED_SIZE) { "ML-KEM seed must be 64 bytes" }
        val d = seed.copyOfRange(0, 32)
        val s = Array(k) { IntArray(N) }
        val e = IntArray(N)
        val t = IntArray(N)
        val prf = Shake.shake256()
        val noise = ByteArray(MlKemPoly.NOISE_BYTES)
        var g = ByteArray(0)
        var sigma = ByteArray(0)
        try {
            // (rho, sigma) = G(d || k)
            g = sha3(SHA3_512_RATE, 64, d, byteArrayOf(k.toByte()))
            val rho = g.copyOfRange(0, 32)
            sigma = g.copyOfRange(32, 64)

            val kept = if (keepMatrix) matrix(rho, transposed = false) else null
            val a = MatrixRows(kept, rho, transposed = false)
            for (i in 0 until k) {
                MlKemPoly.getNoiseEta2(s[i], sigma, i, prf, noise)
                MlKemPoly.ntt(s[i])
            }

            // One polynomial for the k e[i], each sampled where it is added: PRF calls are
            // independent of their order.
            val ek = ByteArray(encapsulationKeySize)
            for (i in 0 until k) {
                MlKemPoly.getNoiseEta2(e, sigma, k + i, prf, noise)
                MlKemPoly.ntt(e)
                MlKemPoly.vecBaseMulAcc(t, a[i], s)
                MlKemPoly.toMont(t)
                MlKemPoly.add(t, e)
                MlKemPoly.reduce(t)
                MlKemPoly.toBytes(ek, i * POLY_BYTES, t)
            }
            rho.copyInto(ek, polyVecBytes)

            // The key holds what decoding its bytes would give: t-hat and s-hat are read back
            // from their encodings, so this key and a parsed one compute with the same values.
            // A^T[i][j] = A[j][i]: the same polynomials, read the other way.
            val at = kept?.let { Array(k) { i -> Array(k) { j -> it[j][i] } } }
            val publicKey = MlKemPublicKey(this, ek, decodeVector(ek), at, sha3256(ek), valid = true)
            val sBytes = ByteArray(polyVecBytes)
            try {
                for (i in 0 until k) MlKemPoly.toBytes(sBytes, i * POLY_BYTES, s[i])
                return MlKemSecretKey(this, decodeVector(sBytes), publicKey, seed.copyOfRange(32, 64))
            } finally {
                sBytes.fill(0)
            }
        } finally {
            for (p in s) p.fill(0)
            e.fill(0)
            t.fill(0)
            prf.reset()
            noise.fill(0)
            sigma.fill(0)
            d.fill(0)
            g.fill(0)
        }
    }

    fun isValidEncapsulationKey(encapsulationKey: ByteArray): Boolean {
        if (encapsulationKey.size != encapsulationKeySize) return false
        return modulusHolds(decodeVector(encapsulationKey))
    }

    /** Parses an encapsulation key, throwing [IllegalArgumentException] unless it passes FIPS 203 §7.2. */
    fun publicKey(encapsulationKey: ByteArray): MlKemPublicKey {
        require(encapsulationKey.size == encapsulationKeySize) { "invalid $name encapsulation key" }
        val t = decodeVector(encapsulationKey)
        require(modulusHolds(t)) { "invalid $name encapsulation key" }
        return MlKemPublicKey(this, encapsulationKey.copyOf(), t, null, null, valid = true)
    }

    /** Parses a decapsulation key, throwing [IllegalArgumentException] unless it passes FIPS 203 §7.3's checks. */
    fun secretKey(decapsulationKey: ByteArray): MlKemSecretKey {
        require(decapsulationKey.size == decapsulationKeySize) { "invalid $name decapsulation key" }
        val ek = decapsulationKey.copyOfRange(polyVecBytes, polyVecBytes + encapsulationKeySize)
        val h = sha3256(ek)
        require(hashMatches(h, decapsulationKey)) { "invalid $name decapsulation key" }
        val t = decodeVector(ek)
        val publicKey = MlKemPublicKey(this, ek, t, null, h, valid = modulusHolds(t))
        val zOffset = polyVecBytes + encapsulationKeySize + 32
        return MlKemSecretKey(this, decodeVector(decapsulationKey), publicKey, decapsulationKey.copyOfRange(zOffset, zOffset + 32))
    }

    fun encapsulate(encapsulationKey: ByteArray): MlKemEncapsulation {
        val m = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(encapsulationKey, m)
        } finally {
            m.fill(0)
        }
    }

    fun encapsulate(
        encapsulationKey: ByteArray,
        randomness: ByteArray,
        backend: MlKemBackend? = platform(),
    ): MlKemEncapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "ML-KEM randomness must be 32 bytes" }
        // A backend that runs §7.2 itself takes the bytes unchecked, and refuses an invalid key:
        // publicKey then throws, as it does for a key of the wrong size.
        if (backend != null && backend.checksKeys) {
            if (encapsulationKey.size == encapsulationKeySize) backend.encapsulate(encapsulationKey, randomness)?.let { return it }
            return encapsulateKotlin(publicKey(encapsulationKey), randomness, keepMatrix = false)
        }
        val key = publicKey(encapsulationKey)
        backend?.encapsulate(encapsulationKey, randomness)?.let { return it }
        return encapsulateKotlin(key, randomness, keepMatrix = false)
    }

    fun encapsulate(encapsulationKey: MlKemPublicKey): MlKemEncapsulation {
        val m = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(encapsulationKey, m)
        } finally {
            m.fill(0)
        }
    }

    fun encapsulate(
        encapsulationKey: MlKemPublicKey,
        randomness: ByteArray,
    ): MlKemEncapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "ML-KEM randomness must be 32 bytes" }
        require(encapsulationKey.valid) { "invalid $name encapsulation key" }
        platformForParsedKeys()?.let { backend ->
            val handle = encapsulationKey.platform.get(backend) { backend.encapsulationKey(encapsulationKey.encoded) }
            if (handle != null) backend.encapsulate(handle, randomness)?.let { return it }
        }
        return encapsulateKotlin(encapsulationKey, randomness, keepMatrix = true)
    }

    /**
     * Encaps_internal on the Kotlin code, for a valid key and a 32-byte [randomness]. A key made for
     * this call alone is used without [keepMatrix], so its A^T never exists as a whole.
     */
    private fun encapsulateKotlin(
        encapsulationKey: MlKemPublicKey,
        randomness: ByteArray,
        keepMatrix: Boolean,
    ): MlKemEncapsulation {
        // (K, r) = G(m || H(ek)), hashed in pieces: no copy of m to wipe.
        val g = sha3(SHA3_512_RATE, 64, randomness, encapsulationKey.hash)
        val r = g.copyOfRange(32, 64)
        try {
            val ct = encrypt(encapsulationKey, randomness, r, Array(k) { IntArray(N) }, keepMatrix)
            return MlKemEncapsulation(g.copyOfRange(0, 32), ct)
        } finally {
            r.fill(0)
            g.fill(0)
        }
    }

    fun decapsulate(
        decapsulationKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        requireCiphertextSize(ciphertext)
        // A platform backend parses the bytes itself, after the §7.3 hash check unless it runs
        // that check too; an invalid key falls through to secretKey, which throws.
        platform()?.let { backend ->
            val take = if (backend.checksKeys) decapsulationKey.size == decapsulationKeySize else isValidDecapsulationKey(decapsulationKey)
            if (take) backend.decapsulate(decapsulationKey, ciphertext)?.let { return it }
        }
        val key = secretKey(decapsulationKey)
        try {
            return decapsulateKotlin(key, ciphertext, keepMatrix = false)
        } finally {
            key.wipe()
        }
    }

    fun decapsulate(
        decapsulationKey: MlKemSecretKey,
        ciphertext: ByteArray,
    ): ByteArray {
        requireCiphertextSize(ciphertext)
        decapsulationKey.liveS()
        platformForParsedKeys()?.let { backend ->
            val handle =
                decapsulationKey.platform.get(backend) {
                    val encoded = decapsulationKey.toByteArray()
                    try {
                        backend.decapsulationKey(encoded)
                    } finally {
                        encoded.fill(0)
                    }
                }
            if (handle != null) backend.decapsulate(handle, ciphertext)?.let { return it }
        }
        return decapsulateKotlin(decapsulationKey, ciphertext, keepMatrix = true)
    }

    private fun requireCiphertextSize(ciphertext: ByteArray) = require(ciphertext.size == ciphertextSize) { "$name ciphertext must be $ciphertextSize bytes" }

    /** Decaps_internal on the Kotlin code, for a [ciphertext] of the right length; [keepMatrix] as in [encapsulateKotlin]. */
    private fun decapsulateKotlin(
        dk: MlKemSecretKey,
        ciphertext: ByteArray,
        keepMatrix: Boolean,
    ): ByteArray {
        val ek = dk.publicKey
        val s = dk.liveS()
        // k polynomials for decrypt's u, which encrypt then uses again.
        val work = Array(k) { IntArray(N) }
        val m = decrypt(s, ciphertext, work)
        var g = ByteArray(0)
        var r = ByteArray(0)
        var rejected = ByteArray(0)
        var again = ByteArray(0)
        try {
            g = sha3(SHA3_512_RATE, 64, m, ek.hash)
            val key = g.copyOfRange(0, 32)
            r = g.copyOfRange(32, 64)
            // J(z || c); the sponge is wiped since it held z.
            val j = Shake.shake256()
            try {
                rejected = j.update(dk.z).update(ciphertext).squeeze(32)
            } finally {
                j.reset()
            }
            // c' reveals m' for a tampered c, so it is wiped like m'.
            again = encrypt(ek, m, r, work, keepMatrix)

            // Constant-time compare and select: key if the ciphertexts match, else rejected.
            var diff = 0
            for (i in 0 until ciphertextSize) diff = diff or (again[i].toInt() xor ciphertext[i].toInt())
            // The bytes are sign-extended, so diff is in [-128, 127], zero exactly when every byte
            // matched; for any non-zero diff, diff or -diff has its top bit set, so mask is all ones.
            val mask = -((diff or -diff) ushr 31)
            for (i in 0 until 32) {
                key[i] = (key[i].toInt() xor (mask and (key[i].toInt() xor rejected[i].toInt()))).toByte()
            }
            return key
        } finally {
            m.fill(0)
            g.fill(0)
            r.fill(0)
            rejected.fill(0)
            again.fill(0)
        }
    }

    fun isValidDecapsulationKey(decapsulationKey: ByteArray): Boolean {
        if (decapsulationKey.size != decapsulationKeySize) return false
        val h = sha3256(decapsulationKey.copyOfRange(polyVecBytes, polyVecBytes + encapsulationKeySize))
        return hashMatches(h, decapsulationKey)
    }

    /** Whether [h] is the H(ek) embedded in [dk] (public data: ek and its hash). */
    private fun hashMatches(
        h: ByteArray,
        dk: ByteArray,
    ): Boolean {
        for (i in 0 until 32) if (h[i] != dk[polyVecBytes + encapsulationKeySize + i]) return false
        return true
    }

    /** dk = s-hat || ek || H(ek) || z (secret), for a parsed key that is not wiped. */
    fun encode(key: MlKemSecretKey): ByteArray {
        val s = key.liveS()
        val dk = ByteArray(decapsulationKeySize)
        for (i in 0 until k) MlKemPoly.toBytes(dk, i * POLY_BYTES, s[i])
        key.publicKey.encoded.copyInto(dk, polyVecBytes)
        key.publicKey.hash.copyInto(dk, polyVecBytes + encapsulationKeySize)
        key.z.copyInto(dk, polyVecBytes + encapsulationKeySize + 32)
        return dk
    }

    /** The ByteDecode_12 polynomials at the start of [key]: t-hat of an ek, s-hat of a dk. */
    private fun decodeVector(key: ByteArray): Array<IntArray> = Array(k) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, key, it * POLY_BYTES) } }

    private fun modulusHolds(t: Array<IntArray>): Boolean {
        for (p in t) for (c in p) if (c >= Q) return false
        return true
    }

    /** A^T expanded from the rho at the end of [encapsulationKey]. */
    fun expandAT(encapsulationKey: ByteArray): Array<Array<IntArray>> = matrix(rho(encapsulationKey), transposed = true)

    /** The seed of A at the end of [encapsulationKey]. */
    fun rho(encapsulationKey: ByteArray): ByteArray = encapsulationKey.copyOfRange(polyVecBytes, polyVecBytes + 32)

    /** All of A or A^T from [rho], for a key that keeps it. */
    private fun matrix(
        rho: ByteArray,
        transposed: Boolean,
    ): Array<Array<IntArray>> {
        val sampler = MatrixSampler(rho, transposed)
        return Array(k) { i -> Array(k) { IntArray(N) }.also { sampler.sample(it, i) } }
    }

    /**
     * Samples the rows of A, whose [i][j] is SampleNTT(rho || j || i), or of A^T (the two index
     * bytes swapped), on one SHAKE128 and block buffer. Public data.
     */
    private inner class MatrixSampler(
        private val rho: ByteArray,
        private val transposed: Boolean,
    ) {
        private val xof = Shake.shake128()
        private val buf = ByteArray(MlKemPoly.XOF_BLOCK_BYTES)

        fun sample(
            row: Array<IntArray>,
            i: Int,
        ) {
            for (j in 0 until k) MlKemPoly.sampleNtt(row[j], rho, if (transposed) i else j, if (transposed) j else i, xof, buf)
        }
    }

    /**
     * The rows of A or A^T, read in order: from [kept] where a key holds the matrix, else each
     * sampled from [rho] into the same k polynomials, so a row is good until the next one is read.
     */
    private inner class MatrixRows(
        private val kept: Array<Array<IntArray>>?,
        rho: ByteArray,
        transposed: Boolean,
    ) {
        private val sampler = if (kept == null) MatrixSampler(rho, transposed) else null
        private val row = if (kept == null) Array(k) { IntArray(N) } else emptyArray()

        operator fun get(i: Int): Array<IntArray> {
            if (kept != null) return kept[i]
            sampler?.sample(row, i)
            return row
        }
    }

    /**
     * K-PKE.Encrypt with ek's t-hat already decoded and its A^T either kept in [ek] or sampled a
     * row at a time. [sp] is k polynomials to work in, whose contents don't matter. Each row of u is
     * finished and compressed before the next, so one polynomial holds it, and one more holds
     * each noise term and then the message where it is added: k + 2 polynomials and one PRF and its
     * buffer for the whole call: on Node.js each array over 64 bytes costs 1-2 µs to allocate in a loop
     * of them.
     */
    private fun encrypt(
        ek: MlKemPublicKey,
        m: ByteArray,
        coins: ByteArray,
        sp: Array<IntArray>,
        keepMatrix: Boolean,
    ): ByteArray {
        val at = MatrixRows(if (keepMatrix) ek.aT else null, ek.rho, transposed = true)
        val acc = IntArray(N)
        val e = IntArray(N)
        val prf = Shake.shake256()
        val noise = ByteArray(MlKemPoly.NOISE_BYTES)
        try {
            for (i in 0 until k) {
                MlKemPoly.getNoiseEta2(sp[i], coins, i, prf, noise)
                MlKemPoly.ntt(sp[i])
            }

            val ct = ByteArray(ciphertextSize)
            // u[i] = NTT^-1(A^T[i] * r) + e1[i]
            for (i in 0 until k) {
                MlKemPoly.vecBaseMulAcc(acc, at[i], sp)
                MlKemPoly.invNttToMont(acc)
                MlKemPoly.getNoiseEta2(e, coins, k + i, prf, noise)
                MlKemPoly.add(acc, e)
                MlKemPoly.reduce(acc)
                if (du == 10) MlKemPoly.compress10(ct, i * uBytes, acc) else MlKemPoly.compress11(ct, i * uBytes, acc)
            }

            // v = NTT^-1(t * r) + e2 + Decompress_1(m)
            MlKemPoly.vecBaseMulAcc(acc, ek.tHat, sp)
            MlKemPoly.invNttToMont(acc)
            MlKemPoly.getNoiseEta2(e, coins, 2 * k, prf, noise)
            MlKemPoly.add(acc, e)
            MlKemPoly.fromMsg(e, m)
            MlKemPoly.add(acc, e)
            MlKemPoly.reduce(acc)
            if (dv == 4) MlKemPoly.compress4(ct, k * uBytes, acc) else MlKemPoly.compress5(ct, k * uBytes, acc)
            return ct
        } finally {
            for (p in sp) p.fill(0)
            acc.fill(0)
            e.fill(0)
            prf.reset()
            noise.fill(0)
        }
    }

    /**
     * K-PKE.Decrypt(dk_PKE, c) with dk_PKE's s-hat already decoded. [u] is k polynomials to work
     * in, all public when this returns; u[0], public like all of u, holds v once the product is taken: k + 1 polynomials, not k + 2. The product goes through
     * [MlKemPoly.vecBaseMulAcc] rather than a row at a time: a second caller of its inner
     * multiply-add made Binaryen keep that out of line, and ML-KEM 10-30% slower on Wasm.
     */
    private fun decrypt(
        s: Array<IntArray>,
        ct: ByteArray,
        u: Array<IntArray>,
    ): ByteArray {
        for (i in 0 until k) {
            if (du == 10) MlKemPoly.decompress10(u[i], ct, i * uBytes) else MlKemPoly.decompress11(u[i], ct, i * uBytes)
            MlKemPoly.ntt(u[i])
        }
        val mp = IntArray(N)
        MlKemPoly.vecBaseMulAcc(mp, s, u)
        MlKemPoly.invNttToMont(mp)
        val v = u[0]
        if (dv == 4) MlKemPoly.decompress4(v, ct, k * uBytes) else MlKemPoly.decompress5(v, ct, k * uBytes)
        MlKemPoly.sub(mp, v, mp)
        MlKemPoly.reduce(mp)

        val msg = ByteArray(32)
        MlKemPoly.toMsg(msg, mp)
        mp.fill(0)
        return msg
    }

    companion object {
        const val SEED_SIZE = 64
        const val ENCAPSULATION_RANDOMNESS_SIZE = 32
    }
}

/**
 * A parsed encapsulation key of [core]'s parameter set: what [MlKem768.EncapsulationKey] and
 * [MlKem1024.EncapsulationKey] hold. Public data.
 */
internal class MlKemPublicKey(
    private val core: MlKemCore,
    val encoded: ByteArray,
    val tHat: Array<IntArray>,
    expandedAT: Array<Array<IntArray>>?,
    knownHash: ByteArray?,
    /** False only for an [MlKemSecretKey]'s embedded ek that fails FIPS 203 §7.2: it cannot encapsulate. */
    val valid: Boolean,
) {
    // A^T and H(ek) are made on first use, in plain fields rather than `by lazy`, whose every
    // read goes through a delegate (on Kotlin/JS, a property reference call). Both are public
    // and deterministic, so two threads that race both compute the same value and either
    // store wins; @Volatile publishes the arrays with their contents.
    @Volatile private var aTOrNull: Array<Array<IntArray>>? = expandedAT

    @Volatile private var hashOrNull: ByteArray? = knownHash

    /** A^T, expanded from rho on the Kotlin code's first use (a platform backend needs none). */
    val aT: Array<Array<IntArray>>
        get() = aTOrNull ?: core.expandAT(encoded).also { aTOrNull = it }

    /** The seed A^T expands from, a copy. */
    val rho: ByteArray
        get() = core.rho(encoded)

    /** H(ek), hashed on first use. */
    val hash: ByteArray
        get() = hashOrNull ?: sha3256(encoded).also { hashOrNull = it }

    /** The platform backend's own key object, made from [encoded] on first use. */
    val platform = PlatformKeySlot()

    /** The encoding, a copy. */
    fun toByteArray(): ByteArray = encoded.copyOf()
}

/**
 * A parsed decapsulation key of [core]'s parameter set: what [MlKem768.DecapsulationKey] and
 * [MlKem1024.DecapsulationKey] hold. It holds secrets, which [wipe] zeroes.
 */
internal class MlKemSecretKey(
    private val core: MlKemCore,
    private val sHat: Array<IntArray>,
    val publicKey: MlKemPublicKey,
    val z: ByteArray,
) {
    private var wiped = false

    /** The platform backend's own key object, made from [toByteArray] on first use. */
    val platform = PlatformKeySlot()

    fun liveS(): Array<IntArray> {
        check(!wiped) { "${core.name} decapsulation key was wiped" }
        return sHat
    }

    /** The encoding (secret), rebuilt. */
    fun toByteArray(): ByteArray = core.encode(this)

    /** Zeroes the secret parts and drops the platform's key; the key cannot be used afterwards. */
    fun wipe() {
        wiped = true
        for (p in sHat) p.fill(0)
        z.fill(0)
        platform.clear()
    }
}
