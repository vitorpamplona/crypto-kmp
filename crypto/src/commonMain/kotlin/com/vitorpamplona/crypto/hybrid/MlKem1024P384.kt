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
package com.vitorpamplona.crypto.hybrid

import com.vitorpamplona.crypto.ec.P384
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKemEncapsulation
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.SHA3_256_RATE
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3

/**
 * MLKEM1024-P384, the hybrid ML-KEM-1024 + P-384 KEM of draft-irtf-cfrg-concrete-hybrid-kems (HPKE
 * KEM id 0x0051 in draft-ietf-hpke-pq): a 32-byte private key (the seed both halves are expanded
 * from), a 1,665-byte public key (ML-KEM-1024 encapsulation key || uncompressed P-384 point), a
 * 1,665-byte ciphertext (ML-KEM-1024 ciphertext || ephemeral P-384 point) and a 32-byte shared
 * secret, SHA3-256(ss_M || ss_P || ct_P || pk_P || "MLKEM1024-P384"), where ss_P is the shared
 * point's x-coordinate.
 *
 * Encapsulation checks both halves of the public key (FIPS 203 §7.2, and that the point is
 * uncompressed and on the curve), and decapsulation the ciphertext's point: a failed check throws
 * [IllegalArgumentException]. A changed ML-KEM half is not an error, but gives another secret.
 *
 * To use one key many times, parse or expand it once: [PublicKey.fromBytes] and
 * [PrivateKey.fromBytes], whose [encapsulate] and [decapsulate] overloads skip that work on
 * every call. The byte-array calls give the same bytes, and keep nothing expanded.
 */
public object MlKem1024P384 {
    public const val PRIVATE_KEY_SIZE: Int = 32
    public const val PUBLIC_KEY_SIZE: Int = 1665
    public const val CIPHERTEXT_SIZE: Int = 1665
    public const val SHARED_SECRET_SIZE: Int = 32
    public const val ENCAPSULATION_RANDOMNESS_SIZE: Int = 80

    /** The HPKE KEM identifier draft-ietf-hpke-pq gives MLKEM1024-P384. */
    public const val HPKE_KEM_ID: Int = 0x0051

    private val LABEL = "MLKEM1024-P384".encodeToByteArray()

    /**
     * The platform's ML-KEM-1024 for the byte-array calls, if it also takes parsed keys: not
     * OpenJDK's. That one gains 25 µs on its own, out of the millisecond a hybrid call takes, but
     * beside P-384 it lost them again, and its AVX-512 code slowed P-384's by a tenth (x86-64,
     * OpenJDK 21; BENCHMARKS.md, "HPKE with MLKEM1024-P384").
     */
    private fun mlKemBackend() = MlKem1024.core.platformForParsedKeys()

    /** A new key pair: 32 random bytes and the public key they expand to. */
    public fun generateKeyPair(): MlKem1024P384KeyPair {
        val sk = RandomInstance.bytes(PRIVATE_KEY_SIZE)
        return MlKem1024P384KeyPair(sk, publicKey(sk))
    }

    /** The 1,665-byte public key of [privateKey]. */
    public fun publicKey(privateKey: ByteArray): ByteArray = expand(privateKey) { seed, skP -> MlKem1024.core.encapsulationKeyFromSeed(seed, mlKemBackend()) + P384.publicFromPrivate(skP) }

    /**
     * True when [publicKey] is 1,665 bytes, its ML-KEM half passes the FIPS 203 modulus check and
     * its P-384 half is an uncompressed point on the curve: the checks [encapsulate] makes.
     */
    public fun isValidPublicKey(publicKey: ByteArray): Boolean =
        try {
            PublicKey.fromBytes(publicKey)
            true
        } catch (_: IllegalArgumentException) {
            false
        }

    /**
     * Whether the P-384 half of a 1,665-byte [ciphertext] is an uncompressed point on the curve, the
     * one check [decapsulate] makes on a ciphertext of the right size. Its ML-KEM half has none.
     */
    internal fun hasValidPoint(ciphertext: ByteArray): Boolean =
        try {
            P384.curve.decodePoint(ciphertext.copyOfRange(MlKem1024.CIPHERTEXT_SIZE, CIPHERTEXT_SIZE))
            true
        } catch (_: IllegalArgumentException) {
            false
        }

    /** Encapsulates a fresh shared secret to [publicKey]. */
    public fun encapsulate(publicKey: ByteArray): MlKem1024P384Encapsulation = withRandomness { encapsulate(publicKey, it) }

    /**
     * Encapsulation with the given 80-byte [randomness] (32 bytes for ML-KEM, then the 48-byte
     * big-endian P-384 ephemeral scalar), for test vectors and derandomized HPKE. Never reuse it.
     * Throws [IllegalArgumentException] for a scalar outside [1, n-1], as the draft does, which a
     * random one is about once in 2^194.
     */
    public fun encapsulate(
        publicKey: ByteArray,
        randomness: ByteArray,
    ): MlKem1024P384Encapsulation {
        require(publicKey.size == PUBLIC_KEY_SIZE) { "MLKEM1024-P384 public key must be 1665 bytes" }
        // P384.dh checks the point and ML-KEM's byte-array encapsulation its key.
        val pkM = publicKey.copyOfRange(0, MlKem1024.ENCAPSULATION_KEY_SIZE)
        return encapsulate(publicKey.copyOfRange(MlKem1024.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE), randomness) { MlKem1024.core.encapsulate(pkM, it, mlKemBackend()) }
    }

    /** Encapsulates a fresh shared secret to a parsed [publicKey]. */
    public fun encapsulate(publicKey: PublicKey): MlKem1024P384Encapsulation = withRandomness { encapsulate(publicKey, it) }

    /** [block] with fresh encapsulation randomness, wiped afterwards. */
    private inline fun withRandomness(block: (ByteArray) -> MlKem1024P384Encapsulation): MlKem1024P384Encapsulation {
        val eseed = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return block(eseed)
        } finally {
            eseed.fill(0)
        }
    }

    /**
     * Encapsulation to a parsed [publicKey] with the given 80-byte [randomness]: the same bytes
     * as the byte-array [encapsulate], without parsing the ML-KEM key or expanding its matrix.
     */
    public fun encapsulate(
        publicKey: PublicKey,
        randomness: ByteArray,
    ): MlKem1024P384Encapsulation = encapsulate(publicKey.p384, randomness) { MlKem1024.encapsulate(publicKey.mlKem, it) }

    /** Encapsulation to the P-384 half [pkP] and the ML-KEM half that [encapsulateMlKem], given its m, encapsulates to. */
    private inline fun encapsulate(
        pkP: ByteArray,
        randomness: ByteArray,
        encapsulateMlKem: (ByteArray) -> MlKemEncapsulation,
    ): MlKem1024P384Encapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "MLKEM1024-P384 randomness must be 80 bytes" }
        val m = randomness.copyOfRange(0, 32)
        val ekP = randomness.copyOfRange(32, 80)
        var ssM = ByteArray(0)
        var ssP = ByteArray(0)
        try {
            val ctP = P384.publicFromPrivate(ekP)
            ssP = P384.dh(ekP, pkP)
            val mlkem = encapsulateMlKem(m)
            ssM = mlkem.sharedSecret
            return MlKem1024P384Encapsulation(combiner(ssM, ssP, ctP, pkP), mlkem.ciphertext + ctP)
        } finally {
            m.fill(0)
            ekP.fill(0)
            ssM.fill(0)
            ssP.fill(0)
        }
    }

    /** The shared secret [ciphertext] carries for [privateKey]. */
    public fun decapsulate(
        privateKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "MLKEM1024-P384 ciphertext must be 1665 bytes" }
        return expand(privateKey) { seed, skP ->
            decapsulate(ciphertext, skP, P384.publicFromPrivate(skP)) { MlKem1024.core.decapsulateFromSeed(seed, it, mlKemBackend()) }
        }
    }

    /**
     * The shared secret [ciphertext] carries for an expanded [privateKey]: the same bytes as
     * the byte-array [decapsulate], without expanding the seed again (SHAKE256, ML-KEM key
     * generation and the P-384 public key). Throws [IllegalStateException] once it is wiped.
     */
    public fun decapsulate(
        privateKey: PrivateKey,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "MLKEM1024-P384 ciphertext must be 1665 bytes" }
        return decapsulate(ciphertext, privateKey.liveP384(), privateKey.publicKey.p384) { MlKem1024.decapsulate(privateKey.mlKem, it) }
    }

    /** Decapsulation with the P-384 key pair [skP], [pkP] and the ML-KEM key that [decapsulateMlKem] holds. */
    private inline fun decapsulate(
        ciphertext: ByteArray,
        skP: ByteArray,
        pkP: ByteArray,
        decapsulateMlKem: (ByteArray) -> ByteArray,
    ): ByteArray {
        var ssM = ByteArray(0)
        var ssP = ByteArray(0)
        try {
            val ctM = ciphertext.copyOfRange(0, MlKem1024.CIPHERTEXT_SIZE)
            val ctP = ciphertext.copyOfRange(MlKem1024.CIPHERTEXT_SIZE, CIPHERTEXT_SIZE)
            ssP = P384.dh(skP, ctP)
            ssM = decapsulateMlKem(ctM)
            return combiner(ssM, ssP, ctP, pkP)
        } finally {
            ssM.fill(0)
            ssP.fill(0)
        }
    }

    /**
     * A parsed MLKEM1024-P384 public key: its ML-KEM-1024 half as a [MlKem1024.EncapsulationKey]
     * (t-hat decoded, A^T and H(ek) made on first use: 20 polynomials of 256 `Int`s, 20 KiB) and
     * its 97-byte P-384 half, so each [encapsulate] skips that work. Public data: share it between
     * threads freely.
     */
    public class PublicKey internal constructor(
        internal val mlKem: MlKem1024.EncapsulationKey,
        internal val p384: ByteArray,
    ) {
        /** The 1,665-byte encoding, ML-KEM-1024 encapsulation key || uncompressed P-384 point. */
        public fun toByteArray(): ByteArray = mlKem.toByteArray() + p384

        /** Equal to another public key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is PublicKey && other.mlKem == mlKem && other.p384.contentEquals(p384)

        override fun hashCode(): Int = 31 * mlKem.hashCode() + p384.contentHashCode()

        override fun toString(): String = "MlKem1024P384.PublicKey(<$PUBLIC_KEY_SIZE bytes>)"

        public companion object {
            /**
             * Parses a 1,665-byte public key, running the FIPS 203 §7.2 check on its ML-KEM half
             * and checking that its P-384 half is an uncompressed point on the curve: throws
             * [IllegalArgumentException] when either fails.
             */
            public fun fromBytes(publicKey: ByteArray): PublicKey {
                require(publicKey.size == PUBLIC_KEY_SIZE) { "MLKEM1024-P384 public key must be 1665 bytes" }
                val p384 = publicKey.copyOfRange(MlKem1024.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE)
                P384.curve.decodePoint(p384)
                return PublicKey(MlKem1024.EncapsulationKey.fromBytes(publicKey.copyOfRange(0, MlKem1024.ENCAPSULATION_KEY_SIZE)), p384)
            }
        }
    }

    /**
     * An expanded MLKEM1024-P384 private key: the ML-KEM-1024 [MlKem1024.DecapsulationKey] and the
     * P-384 scalar that SHAKE256 of the 32-byte seed gives, and the [publicKey], made once so that
     * each [decapsulate] skips the expansion. It holds about 26 KiB: 24 polynomials of 256 `Int`s
     * and the 1,568-byte ML-KEM encapsulation key.
     *
     * It holds secrets: [wipe] (or [close], for `use { }`) zeroes the seed, the ML-KEM secret
     * and the P-384 scalar, after which [decapsulate] and [toByteArray] throw
     * [IllegalStateException]. Decapsulations may run on several threads at once; [wipe] must
     * not race them. Two keys are equal only when they are the same object.
     */
    public class PrivateKey internal constructor(
        private val seed: ByteArray,
        internal val mlKem: MlKem1024.DecapsulationKey,
        private val p384Private: ByteArray,
        /** The public key this private key expands to. */
        public val publicKey: PublicKey,
    ) : AutoCloseable {
        private var wiped = false

        internal fun liveP384(): ByteArray {
            check(!wiped) { "MLKEM1024-P384 private key was wiped" }
            return p384Private
        }

        /** The 32-byte private key (the seed both halves expand from), a copy. */
        public fun toByteArray(): ByteArray {
            check(!wiped) { "MLKEM1024-P384 private key was wiped" }
            return seed.copyOf()
        }

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe() {
            wiped = true
            seed.fill(0)
            mlKem.wipe()
            p384Private.fill(0)
        }

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "MlKem1024P384.PrivateKey(<secret>)"

        public companion object {
            /**
             * Expands a 32-byte private key: SHAKE256(sk, 112) = ML-KEM seed || P-384 scalar, then
             * ML-KEM key generation and the P-384 public key. Throws [IllegalArgumentException]
             * for any other length, and for a seed whose scalar is outside [1, n-1], as the draft
             * does: about one in 2^194.
             */
            public fun fromBytes(privateKey: ByteArray): PrivateKey =
                expand(privateKey) { seed, skP ->
                    val pkP = P384.publicFromPrivate(skP)
                    val mlkem = MlKem1024.decapsulationKeyFromSeed(seed)
                    PrivateKey(privateKey.copyOf(), mlkem, skP.copyOf(), PublicKey(mlkem.encapsulationKey, pkP))
                }
        }
    }

    /** [block] with SHAKE256([privateKey], 112) = ML-KEM seed || P-384 scalar; both, and the sponge, are wiped afterwards. */
    private inline fun <T> expand(
        privateKey: ByteArray,
        block: (seed: ByteArray, skP: ByteArray) -> T,
    ): T {
        require(privateKey.size == PRIVATE_KEY_SIZE) { "MLKEM1024-P384 private key must be 32 bytes" }
        val shake = Shake.shake256()
        val seed = ByteArray(MlKem1024.SEED_SIZE)
        val skP = ByteArray(P384.PRIVATE_KEY_LENGTH)
        try {
            shake.update(privateKey).squeeze(seed)
            shake.squeeze(skP)
            return block(seed, skP)
        } finally {
            shake.reset()
            seed.fill(0)
            skP.fill(0)
        }
    }

    /** SHA3-256(ss_M || ss_P || ct_P || pk_P || label), absorbed in pieces, the sponge wiped. */
    private fun combiner(
        ssM: ByteArray,
        ssP: ByteArray,
        ctP: ByteArray,
        pkP: ByteArray,
    ): ByteArray = sha3(SHA3_256_RATE, 32, ssM, ssP, ctP, pkP, LABEL)
}

/** An MLKEM1024-P384 key pair: the 32-byte [privateKey] seed and its 1,665-byte [publicKey]. */
public class MlKem1024P384KeyPair(
    public val privateKey: ByteArray,
    public val publicKey: ByteArray,
) {
    override fun toString(): String = "MlKem1024P384KeyPair(privateKey=<secret>, publicKey=<${publicKey.size} bytes>)"
}

/** The result of an MLKEM1024-P384 encapsulation. */
public class MlKem1024P384Encapsulation(
    public val sharedSecret: ByteArray,
    public val ciphertext: ByteArray,
) {
    override fun toString(): String = "MlKem1024P384Encapsulation(ciphertext=<${ciphertext.size} bytes>, sharedSecret=<secret>)"
}
