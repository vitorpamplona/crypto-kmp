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

import com.vitorpamplona.crypto.mldsa.MlDsaPoly.Q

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

    /** The operations; internal so that tests reach FIPS 204's internal and external-mu interfaces. */
    internal val core =
        MlDsaCore("ML-DSA-44", k = 4, l = 4, tau = 39, gamma1Bits = 17, gamma2 = (Q - 1) / 88, omega = 80, cTildeBytes = 32, { platformMlDsa44 }, { platformMlDsa44ForParsedVerify })

    /** A new key pair from 32 fresh random bytes. */
    public fun generateKeyPair(): MlDsaKeyPair = core.generateKeyPair()

    /** ML-DSA.KeyGen_internal(xi) for the 32-byte [seed] xi. */
    public fun keyPairFromSeed(seed: ByteArray): MlDsaKeyPair = core.keyPairFromSeed(seed)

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
    ): ByteArray = core.sign(privateKey, message, context, deterministic)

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
    ): ByteArray = core.sign(privateKey.key, message, context, deterministic)

    /** ML-DSA.Verify(pk, M, sigma, ctx) for a pure FIPS 204 signature. */
    public fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean = core.verify(publicKey, message, signature, context)

    /**
     * ML-DSA.Verify(pk, M, sigma, ctx) with a parsed [publicKey]: the same answer as the
     * byte-array [verify], without hashing the key, decoding t1 or expanding A again.
     */
    public fun verify(
        publicKey: PublicKey,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean = core.verify(publicKey.key, message, signature, context)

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
        internal val key: MlDsaPublicKey,
    ) {
        /** The 1,312-byte encoding rho || t1, a copy. */
        public fun toByteArray(): ByteArray = key.encoded.copyOf()

        /** Equal to another public key with the same encoding (public data: not constant time). */
        override fun equals(other: Any?): Boolean = other is PublicKey && other.key.encoded.contentEquals(key.encoded)

        override fun hashCode(): Int = key.encoded.contentHashCode()

        override fun toString(): String = "MlDsa44.PublicKey(<$PUBLIC_KEY_SIZE bytes>)"

        public companion object {
            /** Parses a 1,312-byte public key; throws [IllegalArgumentException] for any other length. */
            public fun fromBytes(publicKey: ByteArray): PublicKey = PublicKey(core.publicKey(publicKey))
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
        internal val key: MlDsaPrivateKey,
    ) : AutoCloseable {
        /** The 2,560-byte encoding (secret), a copy. */
        public fun toByteArray(): ByteArray = key.toByteArray()

        /** Zeroes the secret parts; the key cannot be used afterwards. */
        public fun wipe(): Unit = key.wipe()

        /** [wipe]. */
        override fun close(): Unit = wipe()

        override fun toString(): String = "MlDsa44.PrivateKey(<secret>)"

        public companion object {
            /**
             * Parses a 2,560-byte private key: throws [IllegalArgumentException] for any other
             * length or for an s1 or s2 coefficient outside [-eta, eta] (the same checks
             * [sign] runs).
             */
            public fun fromBytes(privateKey: ByteArray): PrivateKey = PrivateKey(core.privateKey(privateKey))
        }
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
