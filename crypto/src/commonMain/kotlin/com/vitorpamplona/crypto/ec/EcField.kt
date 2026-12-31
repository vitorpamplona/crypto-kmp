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

/**
 * The prime field an [EcCurve] is over, in constant time: [P256Field] and [P384Field]. An element
 * is an array of limbs, least significant first, always fully reduced. Elements are in the
 * field's Montgomery domain between [toMontgomery] and [fromMontgomery].
 */
internal interface EcField {
    /** The bytes of an encoded element. */
    val size: Int

    /** 1 in the Montgomery domain. */
    val one: LongArray

    /** p as [size] big-endian bytes, for range checks on encoded coordinates. */
    val modulus: ByteArray

    fun zero(): LongArray

    /** out = a·b, in the Montgomery domain. [out] may be [a] or [b]. */
    fun mul(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    )

    /** out = a^2, in the Montgomery domain. [out] may be [a]. */
    fun sqr(
        out: LongArray,
        a: LongArray,
    )

    /** out = a + b mod p. [out] may be [a] or [b]. */
    fun add(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    )

    /** out = a - b mod p. [out] may be [a] or [b]. */
    fun sub(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    )

    fun toMontgomery(
        out: LongArray,
        a: LongArray,
    )

    fun fromMontgomery(
        out: LongArray,
        a: LongArray,
    )

    /** out = a^-1, in the Montgomery domain; 0 for 0. */
    fun invert(
        out: LongArray,
        a: LongArray,
    )

    /** 1 if [a] is zero, else 0, without a branch on its value. */
    fun isZero(a: LongArray): Int {
        var acc = 0L
        for (limb in a) acc = acc or limb
        // A limb is below 2^32, so acc is too: acc - 1 goes negative exactly when acc is 0.
        return ((acc - 1) ushr 63).toInt()
    }

    /** The [size] big-endian bytes at [offset] as limbs, not reduced: callers check them against p. */
    fun fromBytes(
        bytes: ByteArray,
        offset: Int,
    ): LongArray

    /** [a], a reduced element outside the Montgomery domain, as [size] big-endian bytes at [offset]. */
    fun toBytes(
        a: LongArray,
        out: ByteArray,
        offset: Int,
    )
}
