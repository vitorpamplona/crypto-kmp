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
import kotlin.concurrent.Volatile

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
 *
 * To use one key many times, parse it once: [EncapsulationKey.fromBytes] and
 * [DecapsulationKey.fromBytes] (or [decapsulationKeyFromSeed]) run those key checks, decode the
 * key and expand its matrix A once, and the [encapsulate] and [decapsulate] overloads that take
 * them skip that work on every call. The byte-array calls parse a key and run the same code.
 * Where the platform's ML-KEM runs instead (OpenJDK from Java 21, an Android provider), the
 * byte-array calls hand it the bytes, and a parsed key keeps the provider's own key object,
 * made on its first call, so it is not imported again.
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
    public fun keyPairFromSeed(seed: ByteArray): MlKemKeyPair {
        val key = keyGen(seed)
        try {
            return MlKemKeyPair(key.encapsulationKey.toByteArray(), key.toByteArray(), seed.copyOf())
        } finally {
            key.wipe()
        }
    }

    /**
     * ML-KEM.KeyGen_internal(d, z) for the 64-byte [seed] = d || z, as a [DecapsulationKey]
     * ready for many decapsulations: the A that key generation expands is kept (unless a
     * platform backend is in use, which needs none), so nothing is parsed or expanded again.
     */
    public fun decapsulationKeyFromSeed(seed: ByteArray): DecapsulationKey = keyGen(seed)

    /** ML-KEM.KeyGen_internal, keeping A (as A^T) and the decoded key in the result. */
    private fun keyGen(seed: ByteArray): DecapsulationKey {
        require(seed.size == SEED_SIZE) { "ML-KEM seed must be 64 bytes" }
        val d = seed.copyOfRange(0, 32)
        val s = Array(K) { IntArray(N) }
        val e = IntArray(N)
        val t = IntArray(N)
        val noise = ByteArray(MlKemPoly.NOISE_BYTES)
        var g = ByteArray(0)
        var sigma = ByteArray(0)
        try {
            // (rho, sigma) = G(d || k)
            g = sha3(SHA3_512_RATE, 64, d, byteArrayOf(K.toByte()))
            val rho = g.copyOfRange(0, 32)
            sigma = g.copyOfRange(32, 64)

            val a = matrix(rho, transposed = false)
            for (i in 0 until K) {
                MlKemPoly.getNoiseEta2(s[i], sigma, i, noise)
                MlKemPoly.ntt(s[i])
            }

            // One polynomial for the three e[i], each sampled where it is added: PRF calls are
            // independent of their order.
            val ek = ByteArray(ENCAPSULATION_KEY_SIZE)
            for (i in 0 until K) {
                MlKemPoly.getNoiseEta2(e, sigma, K + i, noise)
                MlKemPoly.ntt(e)
                MlKemPoly.vecBaseMulAcc(t, a[i], s)
                MlKemPoly.toMont(t)
                MlKemPoly.add(t, e)
                MlKemPoly.reduce(t)
                MlKemPoly.toBytes(ek, i * POLY_BYTES, t)
            }
            rho.copyInto(ek, POLYVEC_BYTES)

            // The key holds what decoding its bytes would give: t-hat and s-hat are read back
            // from their encodings, so this key and a parsed one compute with the same values.
            // A^T[i][j] = A[j][i]: the same polynomials, read the other way. Where a platform
            // backend is in use it does the work, so A^T (9 KiB) is not kept: the Kotlin code
            // expands it again only if it ever runs with this key.
            val at = if (platformMlKem768 != null) null else Array(K) { i -> Array(K) { j -> a[j][i] } }
            val encapsulationKey = EncapsulationKey(ek, decodeT(ek), at, sha3256(ek), valid = true)
            val sBytes = ByteArray(POLYVEC_BYTES)
            try {
                for (i in 0 until K) MlKemPoly.toBytes(sBytes, i * POLY_BYTES, s[i])
                return DecapsulationKey(decodeS(sBytes), encapsulationKey, seed.copyOfRange(32, 64))
            } finally {
                sBytes.fill(0)
            }
        } finally {
            for (p in s) p.fill(0)
            e.fill(0)
            t.fill(0)
            noise.fill(0)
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
        return modulusHolds(decodeT(encapsulationKey))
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
        // A backend that runs §7.2 itself takes the bytes unchecked, and refuses an invalid key:
        // fromBytes then throws, as it does for a key of the wrong size.
        platformMlKem768?.takeIf { it.checksKeys }?.let { backend ->
            if (encapsulationKey.size == ENCAPSULATION_KEY_SIZE) backend.encapsulate(encapsulationKey, randomness)?.let { return it }
            return encapsulateKotlin(EncapsulationKey.fromBytes(encapsulationKey), randomness)
        }
        return encapsulate(EncapsulationKey.fromBytes(encapsulationKey), randomness)
    }

    /** ML-KEM.Encaps to a parsed [encapsulationKey] with fresh randomness. */
    public fun encapsulate(encapsulationKey: EncapsulationKey): MlKemEncapsulation {
        val m = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(encapsulationKey, m)
        } finally {
            m.fill(0)
        }
    }

    /**
     * ML-KEM.Encaps_internal(ek, m) to a parsed [encapsulationKey]: the same bytes as the
     * byte-array [encapsulate], without decoding t-hat, expanding A or hashing ek again. Throws
     * [IllegalArgumentException] when the key is the embedded one of a [DecapsulationKey] whose
     * ek fails the FIPS 203 §7.2 modulus check.
     */
    public fun encapsulate(
        encapsulationKey: EncapsulationKey,
        randomness: ByteArray,
    ): MlKemEncapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "ML-KEM randomness must be 32 bytes" }
        require(encapsulationKey.valid) { "invalid ML-KEM-768 encapsulation key" }
        platformMlKem768?.let { backend ->
            val handle = encapsulationKey.platform.get(backend) { backend.encapsulationKey(encapsulationKey.encoded) }
            if (handle != null) backend.encapsulate(handle, randomness)?.let { return it }
        }
        return encapsulateKotlin(encapsulationKey, randomness)
    }

    /** Encaps_internal on the Kotlin code, for a valid key and a 32-byte [randomness]. */
    private fun encapsulateKotlin(
        encapsulationKey: EncapsulationKey,
        randomness: ByteArray,
    ): MlKemEncapsulation {
        // (K, r) = G(m || H(ek)), hashed in pieces: no copy of m to wipe.
        val g = sha3(SHA3_512_RATE, 64, randomness, encapsulationKey.hash)
        val r = g.copyOfRange(32, 64)
        try {
            val ct = encrypt(encapsulationKey.tHat, encapsulationKey.aT, randomness, r)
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
        // A platform backend parses the bytes itself, after the §7.3 hash check unless it runs
        // that check too; an invalid key falls through to fromBytes, which throws.
        platformMlKem768?.let { backend ->
            val take = if (backend.checksKeys) decapsulationKey.size == DECAPSULATION_KEY_SIZE else isValidDecapsulationKey(decapsulationKey)
            if (take) backend.decapsulate(decapsulationKey, ciphertext)?.let { return it }
        }
        val key = DecapsulationKey.fromBytes(decapsulationKey)
        try {
            return decapsulateKotlin(key, ciphertext)
        } finally {
            key.wipe()
        }
    }

    /**
     * ML-KEM.Decaps(dk, c) with a parsed [decapsulationKey]: the same bytes as the byte-array
     * [decapsulate], without the H(ek) check, decoding or expanding A again. Throws
     * [IllegalArgumentException] for a ciphertext of the wrong length and
     * [IllegalStateException] once the key is wiped.
     */
    public fun decapsulate(
        decapsulationKey: DecapsulationKey,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "ML-KEM-768 ciphertext must be 1088 bytes" }
        decapsulationKey.liveS()
        platformMlKem768?.let { backend ->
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
        return decapsulateKotlin(decapsulationKey, ciphertext)
    }

    /** Decaps_internal on the Kotlin code, for a [ciphertext] of the right length. */
    private fun decapsulateKotlin(
        dk: DecapsulationKey,
        ciphertext: ByteArray,
    ): ByteArray {
        val ek = dk.encapsulationKey
        val s = dk.liveS()
        val m = decrypt(s, ciphertext)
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
            again = encrypt(ek.tHat, ek.aT, m, r)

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
        val h = sha3256(decapsulationKey.copyOfRange(POLYVEC_BYTES, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE))
        return hashMatches(h, decapsulationKey)
    }

    /** Whether [h] is the H(ek) embedded in [dk] (public data: ek and its hash). */
    private fun hashMatches(
        h: ByteArray,
        dk: ByteArray,
    ): Boolean {
        for (i in 0 until 32) if (h[i] != dk[POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE + i]) return false
        return true
    }

    /** The three ByteDecode_12 polynomials of t-hat at the start of [ek]. */
    private fun decodeT(ek: ByteArray): Array<IntArray> = Array(K) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, ek, it * POLY_BYTES) } }

    /** The three ByteDecode_12 polynomials of s-hat at the start of [dk]. */
    private fun decodeS(dk: ByteArray): Array<IntArray> = Array(K) { IntArray(N).also { p -> MlKemPoly.fromBytes(p, dk, it * POLY_BYTES) } }

    private fun modulusHolds(t: Array<IntArray>): Boolean {
        for (p in t) for (c in p) if (c >= Q) return false
        return true
    }

    /**
     * A parsed ML-KEM-768 encapsulation key: the 1,184-byte encoding with t-hat decoded, and
     * the matrix A^T and H(ek) made on the first [encapsulate] that needs them, so later calls
     * skip them (a third of the byte-array call's time or more). It holds 12 polynomials of 256
     * `Int`s (12 KiB) beside its encoding once expanded. Where the platform's ML-KEM is in use it
     * keeps that provider's key object instead, made on the first call. Public data: share it
     * between threads freely.
     * Make one with [fromBytes] (which runs FIPS 203 §7.2's check), or take a
     * [DecapsulationKey]'s.
     */
    public class EncapsulationKey internal constructor(
        internal val encoded: ByteArray,
        internal val tHat: Array<IntArray>,
        expandedAT: Array<Array<IntArray>>?,
        knownHash: ByteArray?,
        /** False only for a [DecapsulationKey]'s embedded ek that fails §7.2: it cannot encapsulate. */
        internal val valid: Boolean,
    ) {
        // A^T and H(ek) are made on first use, in plain fields rather than `by lazy`, whose every
        // read goes through a delegate (on Kotlin/JS, a property reference call). Both are public
        // and deterministic, so two threads that race both compute the same value and either
        // store wins; @Volatile publishes the arrays with their contents.
        @Volatile private var aTOrNull: Array<Array<IntArray>>? = expandedAT

        @Volatile private var hashOrNull: ByteArray? = knownHash

        /** A^T, expanded from rho on the Kotlin code's first use (a platform backend needs none). */
        internal val aT: Array<Array<IntArray>>
            get() = aTOrNull ?: matrix(encoded.copyOfRange(POLYVEC_BYTES, POLYVEC_BYTES + 32), transposed = true).also { aTOrNull = it }

        /** H(ek), hashed on first use. */
        internal val hash: ByteArray
            get() = hashOrNull ?: sha3256(encoded).also { hashOrNull = it }

        /** The platform backend's own key object, made from [encoded] on first use. */
        internal val platform = PlatformKeySlot()

        /**
         * Whether this key passes FIPS 203 §7.2's modulus check, so that [encapsulate] takes it.
         * Always true for one from [fromBytes] or key generation; a [DecapsulationKey.fromBytes]'s
         * embedded key can fail it (decapsulation does not check ek), and [encapsulate] then
         * throws [IllegalArgumentException].
         */
        public val isValid: Boolean get() = valid

        /** The 1,184-byte encoding, a copy. */
        public fun toByteArray(): ByteArray = encoded.copyOf()

        /**
         * H(ek), FIPS 203's hash of the encapsulation key (SHA3-256 of the encoding): the 32
         * bytes a decapsulation key embeds after ek. A copy.
         */
        public fun hash(): ByteArray = hash.copyOf()

        /** Equal to another encapsulation key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is EncapsulationKey && other.encoded.contentEquals(encoded)

        override fun hashCode(): Int = encoded.contentHashCode()

        override fun toString(): String = "MlKem768.EncapsulationKey(<$ENCAPSULATION_KEY_SIZE bytes>)"

        public companion object {
            /**
             * Parses and checks a 1,184-byte encapsulation key: throws [IllegalArgumentException]
             * unless it passes FIPS 203 §7.2 ([isValidEncapsulationKey]).
             */
            public fun fromBytes(encapsulationKey: ByteArray): EncapsulationKey {
                require(encapsulationKey.size == ENCAPSULATION_KEY_SIZE) { "invalid ML-KEM-768 encapsulation key" }
                val t = decodeT(encapsulationKey)
                require(modulusHolds(t)) { "invalid ML-KEM-768 encapsulation key" }
                return EncapsulationKey(encapsulationKey.copyOf(), t, null, null, valid = true)
            }
        }
    }

    /**
     * A parsed ML-KEM-768 decapsulation key: s-hat decoded, the implicit-rejection secret z, and
     * its [encapsulationKey] parsed as [EncapsulationKey] is (t-hat, A^T, H(ek)), with the
     * FIPS 203 §7.3 hash check run once, at [fromBytes]. Each [decapsulate] then skips the
     * hash, the decoding and A's expansion. It holds 15 polynomials of 256 `Int`s (about
     * 15 KiB) and the 1,184-byte ek, and, where the platform's ML-KEM is in use, that
     * provider's key object, made on the first [decapsulate].
     *
     * It holds secrets: [wipe] (or [close], for `use { }`) zeroes s-hat and z and drops (and,
     * where the provider can, destroys) the provider's key object, after which
     * [decapsulate] and [toByteArray] throw [IllegalStateException]. Decapsulations may run on
     * several threads at once; [wipe] must not race them. Two keys are equal only when they are
     * the same object: comparing secrets is left to the caller, in constant time.
     */
    public class DecapsulationKey internal constructor(
        private val sHat: Array<IntArray>,
        /** The embedded ek; when it fails §7.2 (a decapsulation key need not pass it), it cannot encapsulate. */
        public val encapsulationKey: EncapsulationKey,
        internal val z: ByteArray,
    ) : AutoCloseable {
        private var wiped = false

        /** The platform backend's own key object, made from [toByteArray] on first use. */
        internal val platform = PlatformKeySlot()

        internal fun liveS(): Array<IntArray> {
            check(!wiped) { "ML-KEM-768 decapsulation key was wiped" }
            return sHat
        }

        /** The 2,400-byte encoding dk = s-hat || ek || H(ek) || z (secret), rebuilt. */
        public fun toByteArray(): ByteArray {
            val s = liveS()
            val dk = ByteArray(DECAPSULATION_KEY_SIZE)
            for (i in 0 until K) MlKemPoly.toBytes(dk, i * POLY_BYTES, s[i])
            encapsulationKey.toByteArray().copyInto(dk, POLYVEC_BYTES)
            encapsulationKey.hash.copyInto(dk, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE)
            z.copyInto(dk, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE + 32)
            return dk
        }

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe() {
            wiped = true
            for (p in sHat) p.fill(0)
            z.fill(0)
            platform.clear()
        }

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "MlKem768.DecapsulationKey(<secret>)"

        public companion object {
            /**
             * Parses a 2,400-byte decapsulation key, running FIPS 203 §7.3's checks
             * ([isValidDecapsulationKey]): throws [IllegalArgumentException] for the wrong
             * length or an embedded H(ek) that does not match.
             */
            public fun fromBytes(decapsulationKey: ByteArray): DecapsulationKey {
                require(decapsulationKey.size == DECAPSULATION_KEY_SIZE) { "invalid ML-KEM-768 decapsulation key" }
                val ek = decapsulationKey.copyOfRange(POLYVEC_BYTES, POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE)
                val h = sha3256(ek)
                require(hashMatches(h, decapsulationKey)) { "invalid ML-KEM-768 decapsulation key" }
                val t = decodeT(ek)
                val encapsulationKey = EncapsulationKey(ek, t, null, h, valid = modulusHolds(t))
                val zOffset = POLYVEC_BYTES + ENCAPSULATION_KEY_SIZE + 32
                return DecapsulationKey(decodeS(decapsulationKey), encapsulationKey, decapsulationKey.copyOfRange(zOffset, zOffset + 32))
            }
        }
    }

    /** A[i][j] = SampleNTT(rho || j || i); transposed swaps the two index bytes. One buffer for all nine. */
    private fun matrix(
        rho: ByteArray,
        transposed: Boolean,
    ): Array<Array<IntArray>> {
        val buf = ByteArray(MlKemPoly.XOF_BLOCK_BYTES)
        return Array(K) { i ->
            Array(K) { j ->
                IntArray(N).also { if (transposed) MlKemPoly.sampleNtt(it, rho, i, j, buf) else MlKemPoly.sampleNtt(it, rho, j, i, buf) }
            }
        }
    }

    /**
     * K-PKE.Encrypt with ek's t-hat and A^T already decoded and expanded. Each row of u is
     * finished and compressed before the next, so one polynomial holds it, and one more holds
     * each noise term and then the message where it is added: five polynomials and one PRF buffer
     * for the whole call, where it made twelve polynomials and seven buffers: on Node.js each
     * array over 64 bytes costs 1-2 µs to allocate in a loop of them.
     */
    private fun encrypt(
        t: Array<IntArray>,
        at: Array<Array<IntArray>>,
        m: ByteArray,
        coins: ByteArray,
    ): ByteArray {
        val sp = Array(K) { IntArray(N) }
        val acc = IntArray(N)
        val e = IntArray(N)
        val noise = ByteArray(MlKemPoly.NOISE_BYTES)
        try {
            for (i in 0 until K) {
                MlKemPoly.getNoiseEta2(sp[i], coins, i, noise)
                MlKemPoly.ntt(sp[i])
            }

            val ct = ByteArray(CIPHERTEXT_SIZE)
            // u[i] = NTT^-1(A^T[i] * r) + e1[i]
            for (i in 0 until K) {
                MlKemPoly.vecBaseMulAcc(acc, at[i], sp)
                MlKemPoly.invNttToMont(acc)
                MlKemPoly.getNoiseEta2(e, coins, K + i, noise)
                MlKemPoly.add(acc, e)
                MlKemPoly.reduce(acc)
                MlKemPoly.compress10(ct, i * 320, acc)
            }

            // v = NTT^-1(t * r) + e2 + Decompress_1(m)
            MlKemPoly.vecBaseMulAcc(acc, t, sp)
            MlKemPoly.invNttToMont(acc)
            MlKemPoly.getNoiseEta2(e, coins, 2 * K, noise)
            MlKemPoly.add(acc, e)
            MlKemPoly.fromMsg(e, m)
            MlKemPoly.add(acc, e)
            MlKemPoly.reduce(acc)
            MlKemPoly.compress4(ct, POLYVEC_COMPRESSED_BYTES, acc)
            return ct
        } finally {
            for (p in sp) p.fill(0)
            acc.fill(0)
            e.fill(0)
            noise.fill(0)
        }
    }

    /**
     * K-PKE.Decrypt(dk_PKE, c) with dk_PKE's s-hat already decoded. u[0], public like all of u,
     * holds v once the product is taken: four polynomials, not five. The product goes through
     * [MlKemPoly.vecBaseMulAcc] rather than a row at a time: a second caller of its inner
     * multiply-add made Binaryen keep that out of line, and ML-KEM 10-30% slower on Wasm.
     */
    private fun decrypt(
        s: Array<IntArray>,
        ct: ByteArray,
    ): ByteArray {
        val u = Array(K) { IntArray(N).also { p -> MlKemPoly.decompress10(p, ct, it * 320) } }
        for (i in 0 until K) MlKemPoly.ntt(u[i])
        val mp = IntArray(N)
        MlKemPoly.vecBaseMulAcc(mp, s, u)
        MlKemPoly.invNttToMont(mp)
        val v = u[0]
        MlKemPoly.decompress4(v, ct, POLYVEC_COMPRESSED_BYTES)
        MlKemPoly.sub(mp, v, mp)
        MlKemPoly.reduce(mp)

        val msg = ByteArray(32)
        MlKemPoly.toMsg(msg, mp)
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
