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

/**
 * FIPS 203 ML-KEM-1024: k = 4, eta1 = eta2 = 2, du = 11, dv = 5. Keys and ciphertexts are the
 * standard byte encodings: a 1,568-byte encapsulation key, a 3,168-byte decapsulation key, a
 * 1,568-byte ciphertext and a 32-byte shared secret. A key pair also has its 64-byte seed
 * (d || z), the form FIPS 203 recommends storing, from which [keyPairFromSeed] rebuilds it.
 * It is NIST's security category 5, where [MlKem768] is category 3, for larger keys and
 * ciphertexts and more time per call. The two have the same operations, and neither takes the
 * other's keys.
 *
 * Decapsulation is constant time, including the implicit rejection (FIPS 203 §6.3): the
 * re-encrypted ciphertext is compared without an early exit and the rejection key is selected
 * by mask. [encapsulate] runs the encapsulation-key modulus check of FIPS 203 §7.2 and
 * [decapsulate] the ciphertext-length and decapsulation-key hash checks of §7.3.
 *
 * To use one key many times, parse it once: [EncapsulationKey.fromBytes] and
 * [DecapsulationKey.fromBytes] (or [decapsulationKeyFromSeed]) run those key checks, decode the
 * key and expand its matrix A once, and the [encapsulate] and [decapsulate] overloads that take
 * them skip that work on every call. Where the platform has a faster ML-KEM (OpenJDK from Java
 * 21, an Android provider), the byte-array calls hand it the bytes; with a parsed key the Kotlin
 * code is as fast as OpenJDK's and allocates less, so it runs there, as it does on every other
 * target. The bytes are the same.
 */
public object MlKem1024 {
    public const val ENCAPSULATION_KEY_SIZE: Int = 1568
    public const val DECAPSULATION_KEY_SIZE: Int = 3168
    public const val CIPHERTEXT_SIZE: Int = 1568
    public const val SHARED_SECRET_SIZE: Int = 32
    public const val SEED_SIZE: Int = 64
    public const val ENCAPSULATION_RANDOMNESS_SIZE: Int = 32

    internal val core = MlKemCore("ML-KEM-1024", k = 4, du = 11, dv = 5, { platformMlKem1024 }, { platformMlKem1024ForParsedKeys })

    /** A new key pair from fresh randomness. */
    public fun generateKeyPair(): MlKemKeyPair = core.generateKeyPair()

    /** ML-KEM.KeyGen_internal(d, z) for the 64-byte [seed] = d || z. */
    public fun keyPairFromSeed(seed: ByteArray): MlKemKeyPair = core.keyPairFromSeed(seed)

    /**
     * ML-KEM.KeyGen_internal(d, z) for the 64-byte [seed] = d || z, as a [DecapsulationKey]
     * ready for many decapsulations: the A that key generation expands is kept, so nothing is
     * parsed or expanded again.
     */
    public fun decapsulationKeyFromSeed(seed: ByteArray): DecapsulationKey = DecapsulationKey(core.secretKeyFromSeed(seed))

    /**
     * True when [encapsulationKey] passes FIPS 203 §7.2: 1,568 bytes whose twelve-bit
     * coefficients all decode below q. (ByteDecode_12 does not reduce, so re-encoding gives the
     * same bytes back; the modulus check is the whole test.)
     */
    public fun isValidEncapsulationKey(encapsulationKey: ByteArray): Boolean = core.isValidEncapsulationKey(encapsulationKey)

    /** ML-KEM.Encaps with fresh randomness. Throws [IllegalArgumentException] on an invalid key. */
    public fun encapsulate(encapsulationKey: ByteArray): MlKemEncapsulation = core.encapsulate(encapsulationKey)

    /**
     * ML-KEM.Encaps_internal(ek, m): deterministic in the 32-byte [randomness] m, for test
     * vectors and for constructions that derive it. Never reuse an m.
     */
    public fun encapsulate(
        encapsulationKey: ByteArray,
        randomness: ByteArray,
    ): MlKemEncapsulation = core.encapsulate(encapsulationKey, randomness)

    /** ML-KEM.Encaps to a parsed [encapsulationKey] with fresh randomness. */
    public fun encapsulate(encapsulationKey: EncapsulationKey): MlKemEncapsulation = core.encapsulate(encapsulationKey.key)

    /**
     * ML-KEM.Encaps_internal(ek, m) to a parsed [encapsulationKey]: the same bytes as the
     * byte-array [encapsulate], without decoding t-hat, expanding A or hashing ek again. Throws
     * [IllegalArgumentException] when the key is the embedded one of a [DecapsulationKey] whose
     * ek fails the FIPS 203 §7.2 modulus check.
     */
    public fun encapsulate(
        encapsulationKey: EncapsulationKey,
        randomness: ByteArray,
    ): MlKemEncapsulation = core.encapsulate(encapsulationKey.key, randomness)

    /**
     * ML-KEM.Decaps(dk, c). Throws [IllegalArgumentException] when [ciphertext] or
     * [decapsulationKey] has the wrong length or the key's embedded H(ek) does not match; a
     * ciphertext that was tampered with gives the implicit-rejection key, not an error.
     */
    public fun decapsulate(
        decapsulationKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = core.decapsulate(decapsulationKey, ciphertext)

    /**
     * ML-KEM.Decaps(dk, c) with a parsed [decapsulationKey]: the same bytes as the byte-array
     * [decapsulate], without the H(ek) check, decoding or expanding A again. Throws
     * [IllegalArgumentException] for a ciphertext of the wrong length and
     * [IllegalStateException] once the key is wiped.
     */
    public fun decapsulate(
        decapsulationKey: DecapsulationKey,
        ciphertext: ByteArray,
    ): ByteArray = core.decapsulate(decapsulationKey.key, ciphertext)

    /** FIPS 203 §7.3's decapsulation-key check: its length and its embedded H(ek). */
    public fun isValidDecapsulationKey(decapsulationKey: ByteArray): Boolean = core.isValidDecapsulationKey(decapsulationKey)

    /**
     * A parsed ML-KEM-1024 encapsulation key: the 1,568-byte encoding with t-hat decoded, and
     * the matrix A^T and H(ek) made on the first [encapsulate] that needs them, so later calls
     * skip them. It holds 20 polynomials of 256
     * `Int`s (20 KiB) beside its encoding once expanded. Where a platform's ML-KEM is in use for
     * parsed keys (an Android provider), it keeps that provider's key object instead, made on the
     * first call. Public data: share it
     * between threads freely.
     * Make one with [fromBytes] (which runs FIPS 203 §7.2's check), or take a
     * [DecapsulationKey]'s.
     */
    public class EncapsulationKey internal constructor(
        internal val key: MlKemPublicKey,
    ) {
        /**
         * Whether this key passes FIPS 203 §7.2's modulus check, so that [encapsulate] takes it.
         * Always true for one from [fromBytes] or key generation; a [DecapsulationKey.fromBytes]'s
         * embedded key can fail it (decapsulation does not check ek), and [encapsulate] then
         * throws [IllegalArgumentException].
         */
        public val isValid: Boolean get() = key.valid

        /** The 1,568-byte encoding, a copy. */
        public fun toByteArray(): ByteArray = key.toByteArray()

        /**
         * H(ek), FIPS 203's hash of the encapsulation key (SHA3-256 of the encoding): the 32
         * bytes a decapsulation key embeds after ek. A copy.
         */
        public fun hash(): ByteArray = key.hash.copyOf()

        /** Equal to another encapsulation key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is EncapsulationKey && other.key.encoded.contentEquals(key.encoded)

        override fun hashCode(): Int = key.encoded.contentHashCode()

        override fun toString(): String = "MlKem1024.EncapsulationKey(<$ENCAPSULATION_KEY_SIZE bytes>)"

        public companion object {
            /**
             * Parses and checks a 1,568-byte encapsulation key: throws [IllegalArgumentException]
             * unless it passes FIPS 203 §7.2 ([isValidEncapsulationKey]).
             */
            public fun fromBytes(encapsulationKey: ByteArray): EncapsulationKey = EncapsulationKey(core.publicKey(encapsulationKey))
        }
    }

    /**
     * A parsed ML-KEM-1024 decapsulation key: s-hat decoded, the implicit-rejection secret z, and
     * its [encapsulationKey] parsed as [EncapsulationKey] is (t-hat, A^T, H(ek)), with the
     * FIPS 203 §7.3 hash check run once, at [fromBytes]. Each [decapsulate] then skips the
     * hash, the decoding and A's expansion. It holds 24 polynomials of 256 `Int`s (about
     * 24 KiB) and the 1,568-byte ek, and, where a platform's ML-KEM is in use for
     * parsed keys (an Android provider), that provider's key object, made on the first [decapsulate].
     *
     * It holds secrets: [wipe] (or [close], for `use { }`) zeroes s-hat and z and drops (and,
     * where the provider can, destroys) the provider's key object, after which
     * [decapsulate] and [toByteArray] throw [IllegalStateException]. Decapsulations may run on
     * several threads at once; [wipe] must not race them. Two keys are equal only when they are
     * the same object: comparing secrets is left to the caller, in constant time.
     */
    public class DecapsulationKey internal constructor(
        internal val key: MlKemSecretKey,
    ) : AutoCloseable {
        /** The embedded ek; when it fails §7.2 (a decapsulation key need not pass it), it cannot encapsulate. */
        public val encapsulationKey: EncapsulationKey = EncapsulationKey(key.publicKey)

        /** The 3,168-byte encoding dk = s-hat || ek || H(ek) || z (secret), rebuilt. */
        public fun toByteArray(): ByteArray = key.toByteArray()

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe(): Unit = key.wipe()

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "MlKem1024.DecapsulationKey(<secret>)"

        public companion object {
            /**
             * Parses a 3,168-byte decapsulation key, running FIPS 203 §7.3's checks
             * ([isValidDecapsulationKey]): throws [IllegalArgumentException] for the wrong
             * length or an embedded H(ek) that does not match.
             */
            public fun fromBytes(decapsulationKey: ByteArray): DecapsulationKey = DecapsulationKey(core.secretKey(decapsulationKey))
        }
    }
}
