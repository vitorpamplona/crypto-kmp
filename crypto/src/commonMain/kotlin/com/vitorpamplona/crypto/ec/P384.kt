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
package com.vitorpamplona.crypto.ec

import com.vitorpamplona.crypto.equalsConstantTime
import com.vitorpamplona.crypto.random.RandomInstance

/**
 * P-384 (secp384r1, NIST P-384) Diffie-Hellman: ECDH as TLS 1.3 uses it (RFC 8446 §4.2.8.2,
 * §7.4.2).
 *
 * Keys are encoded as TLS sends them: a private key is a 48-byte big-endian scalar in
 * [1, n-1], and a public key the 97-byte uncompressed SEC1 point 0x04 ‖ X ‖ Y. [dh] returns
 * the 48-byte big-endian x-coordinate of the shared point.
 *
 * Every platform runs the same pure-Kotlin code: [P384Field]'s Montgomery arithmetic and
 * [EcCurve]'s complete addition formulas, with a fixed-window scalar multiplication for [dh]
 * and a comb over a table built once for the generator for [publicFromPrivate]. None of it
 * branches on or indexes by the private scalar, but, being pure Kotlin, it carries no hardware
 * constant-time guarantee.
 *
 * Every failure throws [IllegalArgumentException]: a key of the wrong size, a private scalar
 * outside [1, n-1], and a peer point that is not uncompressed, has a coordinate at or above p,
 * or is not on the curve. That covers RFC 8446 §4.2.8.2's checks; the point at infinity has no
 * 97-byte encoding, and a valid point times a valid scalar never reaches it, since the group
 * has prime order n. Compressed points are not supported.
 */
public object P384 {
    /** Size of a private key: a big-endian scalar. */
    public const val PRIVATE_KEY_LENGTH: Int = 48

    /** Size of a public key: 0x04 ‖ X ‖ Y. */
    public const val PUBLIC_KEY_LENGTH: Int = 97

    /** Size of a shared secret: the x-coordinate. */
    public const val SHARED_SECRET_LENGTH: Int = 48

    /** The group and its operations; internal so that tests reach the group law. */
    internal val curve =
        EcCurve(
            name = "P-384",
            field = p384Field,
            b = constant("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
            gx = constant("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
            gy = constant("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
            order = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        )

    /** A field element from SEC 2's big-endian hex, in the Montgomery domain, whose R is the field's. */
    private fun constant(hex: String): IntArray {
        val bytes = ByteArray(PRIVATE_KEY_LENGTH) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        return p384Field.fromBytes(bytes, 0).also { p384Field.toMontgomery(it, it) }
    }

    /**
     * A new key pair: a private scalar drawn uniformly from [1, n-1] by [RandomInstance], by
     * rejection (a 48-byte draw falls outside about once in 2^194), and its public key.
     */
    public fun generateKeyPair(): P384KeyPair {
        val privateKey = curve.randomScalar()
        return P384KeyPair(privateKey, publicFromPrivate(privateKey))
    }

    /**
     * The public key of [privateKey]: [privateKey]·G as an uncompressed SEC1 point.
     *
     * @param privateKey 48-byte big-endian scalar in [1, n-1]
     * @return 97-byte public key, 0x04 ‖ X ‖ Y
     * @throws IllegalArgumentException if [privateKey] is not 48 bytes or not in [1, n-1]
     */
    public fun publicFromPrivate(privateKey: ByteArray): ByteArray = curve.publicFromPrivate(privateKey)

    /**
     * ECDH: the x-coordinate of [privateKey]·[peerPublicKey] (RFC 8446 §7.4.2).
     *
     * [peerPublicKey] is checked before it is used (RFC 8446 §4.2.8.2): 97 bytes, a leading
     * 0x04, both coordinates below p, and on the curve.
     *
     * @param privateKey 48-byte big-endian scalar in [1, n-1]
     * @param peerPublicKey the peer's 97-byte uncompressed point, 0x04 ‖ X ‖ Y
     * @return 48-byte shared secret, big-endian
     * @throws IllegalArgumentException if [privateKey] is not a valid scalar or
     *   [peerPublicKey] is not a valid point
     */
    public fun dh(
        privateKey: ByteArray,
        peerPublicKey: ByteArray,
    ): ByteArray = curve.dh(privateKey, peerPublicKey)
}

/**
 * A P-384 key pair: a 48-byte big-endian [privateKey] scalar and its 97-byte uncompressed
 * [publicKey], 0x04 ‖ X ‖ Y.
 *
 * Equality and hash code go by the key bytes, not by array identity; the private keys are
 * compared in constant time. [toString] prints no key bytes, so a pair that ends up in a log or
 * an exception message leaks nothing.
 */
public data class P384KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is P384KeyPair) return false
        return privateKey.equalsConstantTime(other.privateKey) && publicKey.contentEquals(other.publicKey)
    }

    override fun hashCode(): Int {
        var result = privateKey.contentHashCode()
        result = 31 * result + publicKey.contentHashCode()
        return result
    }

    override fun toString(): String = "P384KeyPair(privateKey=<${privateKey.size} bytes>, publicKey=<${publicKey.size} bytes>)"
}
