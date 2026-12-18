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
package com.vitorpamplona.crypto.xwing

import com.vitorpamplona.crypto.PlatformKeySlot
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.SHA3_256_RATE
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3

/**
 * X-Wing, the hybrid ML-KEM-768 + X25519 KEM of draft-connolly-cfrg-xwing-kem-06 (HPKE KEM id
 * 0x647a, the "MLKEM768-X25519" of draft-ietf-hpke-pq): a 32-byte private key (the seed both
 * halves are expanded from), a 1,216-byte public key (ML-KEM-768 encapsulation key || X25519
 * public key), a 1,120-byte ciphertext and a 32-byte shared secret,
 * SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
 *
 * As the draft specifies, a low-order X25519 ciphertext half is not rejected: its all-zero
 * X25519 secret is hashed like any other. Encapsulation checks the ML-KEM half of the public key
 * (FIPS 203 §7.2) and throws [IllegalArgumentException] when it fails.
 *
 * To use one key many times, parse or expand it once: [PublicKey.fromBytes] and
 * [PrivateKey.fromBytes], whose [encapsulate] and [decapsulate] overloads skip that work on
 * every call. The byte-array calls make one and run the same code.
 */
public object XWing {
    public const val PRIVATE_KEY_SIZE: Int = 32
    public const val PUBLIC_KEY_SIZE: Int = 1216
    public const val CIPHERTEXT_SIZE: Int = 1120
    public const val SHARED_SECRET_SIZE: Int = 32
    public const val ENCAPSULATION_RANDOMNESS_SIZE: Int = 64

    /** The HPKE KEM identifier registered for X-Wing. */
    public const val HPKE_KEM_ID: Int = 0x647a

    // "\.//^\"
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    /** A new key pair: 32 random bytes and the public key they expand to. */
    public fun generateKeyPair(): XWingKeyPair {
        val sk = RandomInstance.bytes(PRIVATE_KEY_SIZE)
        return XWingKeyPair(sk, publicKey(sk))
    }

    /** The 1,216-byte public key of [privateKey]. */
    public fun publicKey(privateKey: ByteArray): ByteArray {
        XWingPlatform.publicKey(privateKey)?.let { return it }
        val key = PrivateKey.fromBytes(privateKey)
        try {
            return key.publicKey.toByteArray()
        } finally {
            key.wipe()
        }
    }

    /**
     * A fixed clamped X25519 scalar for [isValidPublicKey]. A clamped scalar is a multiple of
     * the cofactor 8 and below 2^255, so it is never a multiple of 8 times the prime order of
     * either the curve's or the twist's large subgroup: X25519(k, u) is zero exactly when u is a
     * small-order point, whatever clamped k is used. No randomness is needed.
     */
    private val LOW_ORDER_PROBE = ByteArray(32).also { it[0] = 9 }

    /**
     * True when [publicKey] is 1,216 bytes, its ML-KEM half passes the FIPS 203 modulus check
     * and its X25519 half is not a low-order point (gives a non-zero shared secret): the checks
     * a sender runs before trusting a key it will encapsulate to.
     */
    public fun isValidPublicKey(publicKey: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE) return false
        if (!MlKem768.isValidEncapsulationKey(publicKey.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE))) return false
        val ss = X25519.dhUnchecked(LOW_ORDER_PROBE, publicKey.copyOfRange(MlKem768.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE))
        var acc = 0
        for (b in ss) acc = acc or b.toInt()
        return acc != 0
    }

    /** Encapsulates a fresh shared secret to [publicKey]. */
    public fun encapsulate(publicKey: ByteArray): XWingEncapsulation {
        val eseed = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(publicKey, eseed)
        } finally {
            eseed.fill(0)
        }
    }

    /**
     * Encapsulation with the given 64-byte [randomness] (32 bytes for ML-KEM, then the X25519
     * ephemeral key), for test vectors and derandomized HPKE. Never reuse it.
     */
    public fun encapsulate(
        publicKey: ByteArray,
        randomness: ByteArray,
    ): XWingEncapsulation {
        require(publicKey.size == PUBLIC_KEY_SIZE) { "X-Wing public key must be 1216 bytes" }
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "X-Wing randomness must be 64 bytes" }
        return encapsulate(PublicKey.fromBytes(publicKey), randomness)
    }

    /** Encapsulates a fresh shared secret to a parsed [publicKey]. */
    public fun encapsulate(publicKey: PublicKey): XWingEncapsulation {
        val eseed = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(publicKey, eseed)
        } finally {
            eseed.fill(0)
        }
    }

    /**
     * Encapsulation to a parsed [publicKey] with the given 64-byte [randomness]: the same bytes
     * as the byte-array [encapsulate], without parsing the ML-KEM key or expanding its matrix.
     */
    public fun encapsulate(
        publicKey: PublicKey,
        randomness: ByteArray,
    ): XWingEncapsulation {
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "X-Wing randomness must be 64 bytes" }
        val m = randomness.copyOfRange(0, 32)
        val ekX = randomness.copyOfRange(32, 64)
        var ssM = ByteArray(0)
        var ssX = ByteArray(0)
        try {
            val mlkem = MlKem768.encapsulate(publicKey.mlKem, m)
            ssM = mlkem.sharedSecret
            val ctX = X25519.publicFromPrivate(ekX)
            ssX = X25519.dhUnchecked(ekX, publicKey.x25519)
            return XWingEncapsulation(combiner(ssM, ssX, ctX, publicKey.x25519), mlkem.ciphertext + ctX)
        } finally {
            m.fill(0)
            ekX.fill(0)
            ssM.fill(0)
            ssX.fill(0)
        }
    }

    /** The shared secret [ciphertext] carries for [privateKey]. */
    public fun decapsulate(
        privateKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "X-Wing ciphertext must be 1120 bytes" }
        XWingPlatform.decapsulate(privateKey, ciphertext)?.let { return it }
        val key = PrivateKey.fromBytes(privateKey)
        try {
            return decapsulate(key, ciphertext)
        } finally {
            key.wipe()
        }
    }

    /**
     * The shared secret [ciphertext] carries for an expanded [privateKey]: the same bytes as
     * the byte-array [decapsulate], without expanding the seed again (SHAKE256, ML-KEM key
     * generation and the X25519 public key). Throws [IllegalStateException] once it is wiped.
     */
    public fun decapsulate(
        privateKey: PrivateKey,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "X-Wing ciphertext must be 1120 bytes" }
        val skX = privateKey.liveX25519()
        var ssM = ByteArray(0)
        var ssX = ByteArray(0)
        try {
            val ctM = ciphertext.copyOfRange(0, MlKem768.CIPHERTEXT_SIZE)
            val ctX = ciphertext.copyOfRange(MlKem768.CIPHERTEXT_SIZE, CIPHERTEXT_SIZE)
            ssM = MlKem768.decapsulate(privateKey.mlKem, ctM)
            ssX = X25519.dhUnchecked(privateKey.x25519Platform, skX, ctX)
            return combiner(ssM, ssX, ctX, privateKey.publicKey.x25519)
        } finally {
            ssM.fill(0)
            ssX.fill(0)
        }
    }

    /**
     * A parsed X-Wing public key: its ML-KEM-768 half as a [MlKem768.EncapsulationKey]
     * (t-hat decoded, A^T and H(ek) made on first use: 12 polynomials of 256 `Int`s, 12 KiB, or
     * the platform ML-KEM's key object where that runs) and its 32-byte X25519 half, so each
     * [encapsulate] skips that work. Public data: share it between threads freely.
     */
    public class PublicKey internal constructor(
        internal val mlKem: MlKem768.EncapsulationKey,
        internal val x25519: ByteArray,
    ) {
        /** The 1,216-byte encoding, ML-KEM-768 encapsulation key || X25519 public key. */
        public fun toByteArray(): ByteArray = mlKem.toByteArray() + x25519

        /** Equal to another public key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is PublicKey && other.mlKem == mlKem && other.x25519.contentEquals(x25519)

        override fun hashCode(): Int = 31 * mlKem.hashCode() + x25519.contentHashCode()

        override fun toString(): String = "XWing.PublicKey(<$PUBLIC_KEY_SIZE bytes>)"

        public companion object {
            /**
             * Parses a 1,216-byte public key, running the FIPS 203 §7.2 check on its ML-KEM half
             * as [encapsulate] does: throws [IllegalArgumentException] when it fails. Like
             * [encapsulate], it accepts a low-order X25519 half; [isValidPublicKey] is the
             * sender's full check.
             */
            public fun fromBytes(publicKey: ByteArray): PublicKey {
                require(publicKey.size == PUBLIC_KEY_SIZE) { "X-Wing public key must be 1216 bytes" }
                val mlKem = MlKem768.EncapsulationKey.fromBytes(publicKey.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE))
                return PublicKey(mlKem, publicKey.copyOfRange(MlKem768.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE))
            }
        }
    }

    /**
     * An expanded X-Wing private key: the ML-KEM-768 [MlKem768.DecapsulationKey] and the X25519
     * key that SHAKE256 of the 32-byte seed gives, and the [publicKey], made once so that each
     * [decapsulate] skips the expansion (a third of the byte-array call's time or more). It
     * holds about 16 KiB: 15 polynomials of 256 `Int`s and the 1,184-byte ML-KEM encapsulation
     * key, 9 of those polynomials (A^T) fewer where the platform's ML-KEM is in use.
     *
     * It holds secrets: [wipe] (or [close], for `use { }`) zeroes the seed, the ML-KEM secret
     * and the X25519 key and drops (and, where the providers can, destroys) the platform's key
     * objects for both halves, after which [decapsulate] and [toByteArray] throw
     * [IllegalStateException]. Decapsulations may run on several threads at once; [wipe] must
     * not race them. Two keys are equal only when they are the same object.
     */
    public class PrivateKey internal constructor(
        private val seed: ByteArray,
        internal val mlKem: MlKem768.DecapsulationKey,
        private val x25519Private: ByteArray,
        /** The public key this private key expands to. */
        public val publicKey: PublicKey,
    ) : AutoCloseable {
        private var wiped = false

        /** The platform X25519's own key object for the X25519 half, made on first use. */
        internal val x25519Platform = PlatformKeySlot()

        internal fun liveX25519(): ByteArray {
            check(!wiped) { "X-Wing private key was wiped" }
            return x25519Private
        }

        /** The 32-byte private key (the seed both halves expand from), a copy. */
        public fun toByteArray(): ByteArray {
            check(!wiped) { "X-Wing private key was wiped" }
            return seed.copyOf()
        }

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe() {
            wiped = true
            seed.fill(0)
            mlKem.wipe()
            x25519Private.fill(0)
            x25519Platform.clear()
        }

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "XWing.PrivateKey(<secret>)"

        public companion object {
            /**
             * Expands a 32-byte private key: SHAKE256(sk, 96) = ML-KEM seed || X25519 key, then
             * ML-KEM key generation and the X25519 public key. Throws [IllegalArgumentException]
             * for any other length.
             */
            public fun fromBytes(privateKey: ByteArray): PrivateKey {
                require(privateKey.size == PRIVATE_KEY_SIZE) { "X-Wing private key must be 32 bytes" }
                // The sponge held sk, so it is wiped.
                val shake = Shake.shake256()
                val seed = ByteArray(MlKem768.SEED_SIZE)
                val skX = ByteArray(32)
                try {
                    shake.update(privateKey).squeeze(seed)
                    shake.squeeze(skX)
                    val mlkem = MlKem768.decapsulationKeyFromSeed(seed)
                    val pk = PublicKey(mlkem.encapsulationKey, X25519.publicFromPrivate(skX))
                    return PrivateKey(privateKey.copyOf(), mlkem, skX, pk)
                } catch (e: Throwable) {
                    skX.fill(0)
                    throw e
                } finally {
                    shake.reset()
                    seed.fill(0)
                }
            }
        }
    }

    /** SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel), absorbed in pieces, the sponge wiped. */
    internal fun combiner(
        ssM: ByteArray,
        ssX: ByteArray,
        ctX: ByteArray,
        pkX: ByteArray,
    ): ByteArray = sha3(SHA3_256_RATE, 32, ssM, ssX, ctX, pkX, LABEL)
}

/** An X-Wing key pair: the 32-byte [privateKey] seed and its 1,216-byte [publicKey]. */
public class XWingKeyPair(
    public val privateKey: ByteArray,
    public val publicKey: ByteArray,
) {
    override fun toString(): String = "XWingKeyPair(privateKey=<secret>, publicKey=<${publicKey.size} bytes>)"
}

/** The result of an X-Wing encapsulation. */
public class XWingEncapsulation(
    public val sharedSecret: ByteArray,
    public val ciphertext: ByteArray,
) {
    override fun toString(): String = "XWingEncapsulation(ciphertext=<${ciphertext.size} bytes>, sharedSecret=<secret>)"
}
