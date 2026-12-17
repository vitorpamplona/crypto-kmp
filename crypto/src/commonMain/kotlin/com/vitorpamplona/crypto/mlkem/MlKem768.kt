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

import com.vitorpamplona.crypto.mlkem.MlKemPoly.N
import com.vitorpamplona.crypto.mlkem.MlKemPoly.POLY_BYTES
import com.vitorpamplona.crypto.mlkem.MlKemPoly.Q
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.SHA3_512_RATE
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3
import com.vitorpamplona.crypto.sha3.sha3256

/**
 * FIPS 203 ML-KEM-768: k = 3, eta1 = eta2 = 2, du = 10, dv = 4. Keys and ciphertexts are the
 * standard byte encodings: a 1,184-byte encapsulation key, a 2,400-byte decapsulation key, a
 * 1,088-byte ciphertext and a 32-byte shared secret. A key pair also has its 64-byte seed
 * (d || z), the form FIPS 203 recommends storing, from which [keyPairFromSeed] rebuilds it.
 *
 * Decapsulation is constant time, including the implicit rejection (FIPS 203 §6.3): the
 * re-encrypted ciphertext is compared without an early exit and the rejection key is selected
 * by mask. [encapsulate] runs the encapsulation-key modulus check of FIPS 203 §7.2 and
 * [decapsulate] the ciphertext-length and decapsulation-key hash checks of §7.3.
 */
public object MlKem768 {
    public const val ENCAPSULATION_KEY_SIZE: Int = 1184
    public const val DECAPSULATION_KEY_SIZE: Int = 2400
    public const val CIPHERTEXT_SIZE: Int = 1088
    public const val SHARED_SECRET_SIZE: Int = 32
    public const val SEED_SIZE: Int = 64
    public const val ENCAPSULATION_RANDOMNESS_SIZE: Int = 32

    private const val K = 3
    private const val POLYVEC_BYTES = K * POLY_BYTES // 1152
    private const val POLYVEC_COMPRESSED_BYTES = K * 320 // 960

    /** A new key pair from fresh randomness. */
    public fun generateKeyPair(): MlKemKeyPair = keyPairFromSeed(RandomInstance.bytes(SEED_SIZE))

    /** ML-KEM.KeyGen_internal(d, z) for the 64-byte [seed] = d || z. */
    public fun keyPairFromSeed(seed: ByteArray): MlKemKeyPair = keyGen(seed).keyPair

    /** A key pair and the matrix A its key generation expanded (public: it comes from rho). */
    internal class KeyGenResult(
        val keyPair: MlKemKeyPair,
        val a: Array<Array<IntArray>>,
    )

    /** ML-KEM.KeyGen_internal, also handing back A for [decapsulateFreshKey]. */
    internal fun keyGen(seed: ByteArray): KeyGenResult {
        require(seed.size == SEED_SIZE) { "ML-KEM seed must be 64 bytes" }
        val d = seed.copyOfRange(0, 32)
        val s = Array(K) { IntArray(N) }
        val e = Array(K) { IntArray(N) }
        val t = IntArray(N)
        var g = ByteArray(0)
        var sigma = ByteArray(0)
        try {
            // (rho, sigma) = G(d || k)
            g = sha3(SHA3_512_RATE, 64, d, byteArrayOf(K.toByte()))
            val rho = g.copyOfRange(0, 32)
            sigma = g.copyOfRange(32, 64)

            val a = matrix(rho, transposed = false)
            for (i in 0 until K) MlKemPoly.getNoiseEta2(s[i], sigma, i)
            for (i in 0 until K) MlKemPoly.getNoiseEta2(e[i], sigma, K + i)
            for (i in 0 until K) MlKemPoly.ntt(s[i])
            for (i in 0 until K) MlKemPoly.ntt(e[i])

            val ek = ByteArray(ENCAPSULATION_KEY_SIZE)
            for (i in 0 until K) {
                MlKemPoly.vecBaseMulAcc(t, a[i], s)
                MlKemPoly.toMont(t)
                MlKemPoly.add(t, e[i])
                MlKemPoly.reduce(t)
                MlKemPoly.toBytes(ek, i * POLY_BYTES, t)
            }
            rho.copyInto(ek, POLYVEC_BYTES)

            val dk = ByteArray(DECAPSULATION_KEY_SIZE)
            for (i in 0 until K) MlKemPoly.toBytes(dk, i * POLY_BYTES, s[i])
            ek.copyInto(dk, POLYVEC_BYTES)
            sha3256(ek).copyInto(dk, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE)
            seed.copyInto(dk, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE + 32, 32, 64)
            return KeyGenResult(MlKemKeyPair(ek, dk, seed.copyOf()), a)
        } finally {
            for (p in s) p.fill(0)
            for (p in e) p.fill(0)
            t.fill(0)
            sigma.fill(0)
            d.fill(0)
            g.fill(0)
        }
    }

    /**
     * True when [encapsulationKey] passes FIPS 203 §7.2: 1,184 bytes whose twelve-bit
     * coefficients all decode below q. (ByteDecode_12 does not reduce, so re-encoding gives the
     * same bytes back; the modulus check is the whole test.)
     */
    public fun isValidEncapsulationKey(encapsulationKey: ByteArray): Boolean {
        if (encapsulationKey.size != ENCAPSULATION_KEY_SIZE) return false
        val p = IntArray(N)
        for (i in 0 until K) {
            MlKemPoly.fromBytes(p, encapsulationKey, i * POLY_BYTES)
            for (c in p) if (c >= Q) return false
        }
        return true
    }

    /** ML-KEM.Encaps with fresh randomness. Throws [IllegalArgumentException] on an invalid key. */
    public fun encapsulate(encapsulationKey: ByteArray): MlKemEncapsulation {
        val m = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(encapsulationKey, m)
        } finally {
            m.fill(0)
        }
    }

    /**
     * ML-KEM.Encaps_internal(ek, m): deterministic in the 32-byte [randomness] m, for test
     * vectors and for constructions (X-Wing) that derive it. Never reuse an m.
     */
    public fun encapsulate(
        encapsulationKey: ByteArray,
        randomness: ByteArray,
    ): MlKemEncapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "ML-KEM randomness must be 32 bytes" }
        require(isValidEncapsulationKey(encapsulationKey)) { "invalid ML-KEM-768 encapsulation key" }
        platformMlKem768?.encapsulate(encapsulationKey, randomness)?.let { return it }
        // (K, r) = G(m || H(ek)), hashed in pieces: no copy of m to wipe.
        val g = sha3(SHA3_512_RATE, 64, randomness, sha3256(encapsulationKey))
        val r = g.copyOfRange(32, 64)
        try {
            val ct = encrypt(encapsulationKey, randomness, r)
            return MlKemEncapsulation(g.copyOfRange(0, 32), ct)
        } finally {
            r.fill(0)
            g.fill(0)
        }
    }

    /**
     * ML-KEM.Decaps(dk, c). Throws [IllegalArgumentException] when [ciphertext] or
     * [decapsulationKey] has the wrong length or the key's embedded H(ek) does not match; a
     * ciphertext that was tampered with gives the implicit-rejection key, not an error.
     */
    public fun decapsulate(
        decapsulationKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "ML-KEM-768 ciphertext must be 1088 bytes" }
        require(isValidDecapsulationKey(decapsulationKey)) { "invalid ML-KEM-768 decapsulation key" }
        platformMlKem768?.decapsulate(decapsulationKey, ciphertext)?.let { return it }
        val rho = decapsulationKey.copyOfRange(POLYVEC_BYTES + POLYVEC_BYTES, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE)
        return decapsulateChecked(decapsulationKey, ciphertext, matrix(rho, transposed = true))
    }

    /**
     * [decapsulate] for a key [keyGen] just made, with the A it expanded: skips the H(ek) check
     * (the key is ours) and the matrix expansion. X-Wing decapsulation, which expands its
     * ML-KEM key from the seed on every call, takes this path.
     */
    internal fun decapsulateFreshKey(
        fresh: KeyGenResult,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "ML-KEM-768 ciphertext must be 1088 bytes" }
        val a = fresh.a
        // A^T[i][j] = A[j][i]: the same polynomials, read the other way.
        val at = Array(K) { i -> Array(K) { j -> a[j][i] } }
        return decapsulateChecked(fresh.keyPair.decapsulationKey, ciphertext, at)
    }

    /** Decaps_internal for a well-formed [dk] and [ciphertext], with A^T of its ek as [at]. */
    private fun decapsulateChecked(
        dk: ByteArray,
        ciphertext: ByteArray,
        at: Array<Array<IntArray>>,
    ): ByteArray {
        val hOffset = POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE
        val h = dk.copyOfRange(hOffset, hOffset + 32)
        val t = Array(K) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, dk, POLYVEC_BYTES + it * POLY_BYTES) } }

        val m = decrypt(dk, ciphertext)
        var g = ByteArray(0)
        var r = ByteArray(0)
        var rejected = ByteArray(0)
        var again = ByteArray(0)
        try {
            g = sha3(SHA3_512_RATE, 64, m, h)
            val key = g.copyOfRange(0, 32)
            r = g.copyOfRange(32, 64)
            // J(z || c), read from the key in place; the sponge is wiped since it held z.
            val j = Shake.shake256()
            try {
                rejected = j.update(dk, hOffset + 32, 32).update(ciphertext).squeeze(32)
            } finally {
                j.reset()
            }
            // c' reveals m' for a tampered c, so it is wiped like m'.
            again = encrypt(t, at, m, r)

            // Constant-time compare and select: key if the ciphertexts match, else rejected.
            var diff = 0
            for (i in 0 until CIPHERTEXT_SIZE) diff = diff or (again[i].toInt() xor ciphertext[i].toInt())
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

    /** FIPS 203 §7.3's decapsulation-key check: its length and its embedded H(ek). */
    public fun isValidDecapsulationKey(decapsulationKey: ByteArray): Boolean {
        if (decapsulationKey.size != DECAPSULATION_KEY_SIZE) return false
        val ek = decapsulationKey.copyOfRange(POLYVEC_BYTES, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE)
        val h = sha3256(ek)
        for (i in 0 until 32) if (h[i] != decapsulationKey[POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE + i]) return false
        return true
    }

    /** A[i][j] = SampleNTT(rho || j || i); transposed swaps the two index bytes. */
    private fun matrix(
        rho: ByteArray,
        transposed: Boolean,
    ): Array<Array<IntArray>> =
        Array(K) { i ->
            Array(K) { j ->
                IntArray(N).also { if (transposed) MlKemPoly.sampleNtt(it, rho, i, j) else MlKemPoly.sampleNtt(it, rho, j, i) }
            }
        }

    /** K-PKE.Encrypt(ek, m, r). */
    private fun encrypt(
        ek: ByteArray,
        m: ByteArray,
        coins: ByteArray,
    ): ByteArray {
        val t = Array(K) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, ek, it * POLY_BYTES) } }
        val rho = ek.copyOfRange(POLYVEC_BYTES, POLYVEC_BYTES + 32)
        return encrypt(t, matrix(rho, transposed = true), m, coins)
    }

    /** K-PKE.Encrypt with ek's t-hat and A^T already decoded and expanded. */
    private fun encrypt(
        t: Array<IntArray>,
        at: Array<Array<IntArray>>,
        m: ByteArray,
        coins: ByteArray,
    ): ByteArray {
        val k = IntArray(N)
        val sp = Array(K) { IntArray(N) }
        val ep = Array(K) { IntArray(N) }
        val epp = IntArray(N)
        val b = Array(K) { IntArray(N) }
        val v = IntArray(N)
        try {
            MlKemPoly.fromMsg(k, m)
            for (i in 0 until K) MlKemPoly.getNoiseEta2(sp[i], coins, i)
            for (i in 0 until K) MlKemPoly.getNoiseEta2(ep[i], coins, K + i)
            MlKemPoly.getNoiseEta2(epp, coins, 2 * K)
            for (i in 0 until K) MlKemPoly.ntt(sp[i])

            for (i in 0 until K) MlKemPoly.vecBaseMulAcc(b[i], at[i], sp)
            MlKemPoly.vecBaseMulAcc(v, t, sp)

            for (i in 0 until K) MlKemPoly.invNttToMont(b[i])
            MlKemPoly.invNttToMont(v)

            for (i in 0 until K) MlKemPoly.add(b[i], ep[i])
            MlKemPoly.add(v, epp)
            MlKemPoly.add(v, k)
            for (i in 0 until K) MlKemPoly.reduce(b[i])
            MlKemPoly.reduce(v)

            val ct = ByteArray(CIPHERTEXT_SIZE)
            for (i in 0 until K) MlKemPoly.compress10(ct, i * 320, b[i])
            MlKemPoly.compress4(ct, POLYVEC_COMPRESSED_BYTES, v)
            return ct
        } finally {
            for (p in sp) p.fill(0)
            for (p in ep) p.fill(0)
            for (p in b) p.fill(0)
            epp.fill(0)
            k.fill(0)
            v.fill(0)
        }
    }

    /** K-PKE.Decrypt(dk_PKE, c), reading dk_PKE from the first 1,152 bytes of [dk]. */
    private fun decrypt(
        dk: ByteArray,
        ct: ByteArray,
    ): ByteArray {
        val b = Array(K) { IntArray(N).also { p -> MlKemPoly.decompress10(p, ct, it * 320) } }
        val v = IntArray(N)
        MlKemPoly.decompress4(v, ct, POLYVEC_COMPRESSED_BYTES)
        val s = Array(K) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, dk, it * POLY_BYTES) } }

        for (i in 0 until K) MlKemPoly.ntt(b[i])
        val mp = IntArray(N)
        MlKemPoly.vecBaseMulAcc(mp, s, b)
        MlKemPoly.invNttToMont(mp)
        MlKemPoly.sub(mp, v, mp)
        MlKemPoly.reduce(mp)

        val msg = ByteArray(32)
        MlKemPoly.toMsg(msg, mp)
        for (p in s) p.fill(0)
        mp.fill(0)
        return msg
    }
}

/** An ML-KEM key pair, with the 64-byte [seed] it came from. */
public class MlKemKeyPair(
    public val encapsulationKey: ByteArray,
    public val decapsulationKey: ByteArray,
    public val seed: ByteArray,
) {
    override fun toString(): String = "MlKemKeyPair(encapsulationKey=<${encapsulationKey.size} bytes>, decapsulationKey=<secret>)"
}

/** The result of an encapsulation: the [sharedSecret] and the [ciphertext] that carries it. */
public class MlKemEncapsulation(
    public val sharedSecret: ByteArray,
    public val ciphertext: ByteArray,
) {
    override fun toString(): String = "MlKemEncapsulation(ciphertext=<${ciphertext.size} bytes>, sharedSecret=<secret>)"
}
