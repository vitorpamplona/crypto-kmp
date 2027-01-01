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
 * The prime field an [EcCurve] is over, in constant time: [P256Field] and P-384's [p384Field]. An
 * element is an array [E] of limbs, least significant first, a `LongArray` or an `IntArray` as the
 * field prefers. Elements are in the field's Montgomery domain between [toMontgomery] and
 * [fromMontgomery].
 *
 * The same element may have several representations. [mul] and [sqr] give a *reduced* one; [add]
 * and [sub] may leave their carries for later, so their results grow with every step: [reduce]
 * brings one back. How far that may go before a [mul] is a field's own matter, and [EcCurve]'s
 * formulas are written for the strictest: EcFormulaBoundsTest follows the sizes through them.
 * Only [freeze], and so [isZero] and [toBytes], gives the one value below p.
 */
internal interface EcField<E> {
    /** The bytes of an encoded element. */
    val size: Int

    /** 1 in the Montgomery domain. */
    val one: E

    /** p as [size] big-endian bytes, for range checks on encoded coordinates. */
    val modulus: ByteArray

    fun zero(): E

    /** [count] elements in one array, zeroed: what [select] reads, and [copy] writes. */
    fun table(count: Int): E

    /** Copies element [from] of [source] to element [to] of [out], either a single element or a [table]. */
    fun copy(
        out: E,
        to: Int,
        source: E,
        from: Int,
    )

    fun wipe(a: E)

    /**
     * out = the three elements at 3·[index] of [table], a [table] of 3·n: every entry is read, under
     * a mask that keeps only the secret [index]'s. [out] is a [table] of 3.
     */
    fun select(
        out: E,
        table: E,
        index: Int,
    )

    /** out = a·b, in the Montgomery domain. [out] may be [a] or [b]. */
    fun mul(
        out: E,
        a: E,
        b: E,
    )

    /** out = a^2, in the Montgomery domain. [out] may be [a]. */
    fun sqr(
        out: E,
        a: E,
    )

    /** out = a + b mod p, maybe not reduced. [out] may be [a] or [b]. */
    fun add(
        out: E,
        a: E,
        b: E,
    )

    /** out = a - b mod p, maybe not reduced. [out] may be [a] or [b]. */
    fun sub(
        out: E,
        a: E,
        b: E,
    )

    /** a = -a if [mask] is all ones, unchanged if it is 0. */
    fun negateIf(
        a: E,
        mask: Int,
    )

    /** The same element with its limbs and value back in the range of a product's. */
    fun reduce(a: E)

    /** The same element as its one value in [0, p). */
    fun freeze(a: E)

    /** a = 1 (Montgomery) if [mask] is all ones, unchanged if it is 0. */
    fun setOneIf(
        a: E,
        mask: Int,
    )

    fun toMontgomery(
        out: E,
        a: E,
    )

    fun fromMontgomery(
        out: E,
        a: E,
    )

    /** out = a^-1, in the Montgomery domain; 0 for 0. */
    fun invert(
        out: E,
        a: E,
    )

    /** 1 if [a] is zero, else 0, without a branch on its value. It [freeze]s [a]. */
    fun isZero(a: E): Int

    /** The [size] big-endian bytes at [offset] as limbs, not reduced: callers check them against p. */
    fun fromBytes(
        bytes: ByteArray,
        offset: Int,
    ): E

    /** [a], outside the Montgomery domain, as [size] big-endian bytes at [offset]. It [freeze]s [a]. */
    fun toBytes(
        a: E,
        out: ByteArray,
        offset: Int,
    )
}
