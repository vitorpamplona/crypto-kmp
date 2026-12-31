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
 * P-256 (secp256r1, NIST P-256) Diffie-Hellman: ECDH as TLS 1.3 uses it (RFC 8446 §4.2.8.2,
 * §7.4.2).
 *
 * Keys are encoded as TLS sends them: a private key is a 32-byte big-endian scalar in
 * [1, n-1], and a public key the 65-byte uncompressed SEC1 point 0x04 ‖ X ‖ Y. [dh] returns
 * the 32-byte big-endian x-coordinate of the shared point.
 *
 * Every platform runs the same pure-Kotlin code: [P256Field]'s Montgomery arithmetic and
 * [EcCurve]'s complete addition formulas, with a fixed-window scalar multiplication for [dh]
 * and a comb over a table built once for the generator for [publicFromPrivate]. None of it
 * branches on or indexes by the private scalar, but, being pure Kotlin, it carries no hardware
 * constant-time guarantee.
 *
 * Every failure throws [IllegalArgumentException]: a key of the wrong size, a private scalar
 * outside [1, n-1], and a peer point that is not uncompressed, has a coordinate at or above p,
 * or is not on the curve. That covers RFC 8446 §4.2.8.2's checks; the point at infinity has no
 * 65-byte encoding, and a valid point times a valid scalar never reaches it, since the group
 * has prime order n. Compressed points are not supported.
 */
public object P256 {
    /** Size of a private key: a big-endian scalar. */
    public const val PRIVATE_KEY_LENGTH: Int = 32

    /** Size of a public key: 0x04 ‖ X ‖ Y. */
    public const val PUBLIC_KEY_LENGTH: Int = 65

    /** Size of a shared secret: the x-coordinate. */
    public const val SHARED_SECRET_LENGTH: Int = 32

    /** The group and its operations; internal so that tests reach the group law. b and G are in the Montgomery domain. */
    internal val curve =
        EcCurve(
            name = "P-256",
            field = P256Field,
            b = longArrayOf(0x29c4bddfL, 0xd89cdf62L, 0x78843090L, 0xacf005cdL, 0xf7212ed6L, 0xe5a220abL, 0x04874834L, 0xdc30061dL),
            gx = longArrayOf(0x18a9143cL, 0x79e730d4L, 0x5fedb601L, 0x75ba95fcL, 0x77622510L, 0x79fb732bL, 0xa53755c6L, 0x18905f76L),
            gy = longArrayOf(0xce95560aL, 0xddf25357L, 0xba19e45cL, 0x8b4ab8e4L, 0xdd21f325L, 0xd2e88688L, 0x25885d85L, 0x8571ff18L),
            order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        )

    /**
     * A new key pair: a private scalar drawn uniformly from [1, n-1] by [RandomInstance], by
     * rejection (a 32-byte draw falls outside about once in 2^32), and its public key.
     */
    public fun generateKeyPair(): P256KeyPair {
        val privateKey = curve.randomScalar()
        return P256KeyPair(privateKey, publicFromPrivate(privateKey))
    }

    /**
     * The public key of [privateKey]: [privateKey]·G as an uncompressed SEC1 point.
     *
     * @param privateKey 32-byte big-endian scalar in [1, n-1]
     * @return 65-byte public key, 0x04 ‖ X ‖ Y
     * @throws IllegalArgumentException if [privateKey] is not 32 bytes or not in [1, n-1]
     */
    public fun publicFromPrivate(privateKey: ByteArray): ByteArray = curve.publicFromPrivate(privateKey)

    /**
     * ECDH: the x-coordinate of [privateKey]·[peerPublicKey] (RFC 8446 §7.4.2).
     *
     * [peerPublicKey] is checked before it is used (RFC 8446 §4.2.8.2): 65 bytes, a leading
     * 0x04, both coordinates below p, and on the curve.
     *
     * @param privateKey 32-byte big-endian scalar in [1, n-1]
     * @param peerPublicKey the peer's 65-byte uncompressed point, 0x04 ‖ X ‖ Y
     * @return 32-byte shared secret, big-endian
     * @throws IllegalArgumentException if [privateKey] is not a valid scalar or
     *   [peerPublicKey] is not a valid point
     */
    public fun dh(
        privateKey: ByteArray,
        peerPublicKey: ByteArray,
    ): ByteArray = curve.dh(privateKey, peerPublicKey)
}

/**
 * A P-256 key pair: a 32-byte big-endian [privateKey] scalar and its 65-byte uncompressed
 * [publicKey], 0x04 ‖ X ‖ Y.
 *
 * Equality and hash code go by the key bytes, not by array identity; the private keys are
 * compared in constant time. [toString] prints no key bytes, so a pair that ends up in a log or
 * an exception message leaks nothing.
 */
public data class P256KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is P256KeyPair) return false
        return privateKey.equalsConstantTime(other.privateKey) && publicKey.contentEquals(other.publicKey)
    }

    override fun hashCode(): Int {
        var result = privateKey.contentHashCode()
        result = 31 * result + publicKey.contentHashCode()
        return result
    }

    override fun toString(): String = "P256KeyPair(privateKey=<${privateKey.size} bytes>, publicKey=<${publicKey.size} bytes>)"
}
