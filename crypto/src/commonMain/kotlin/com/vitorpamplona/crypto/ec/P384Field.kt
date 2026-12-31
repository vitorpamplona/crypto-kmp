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

import com.vitorpamplona.crypto.mul64
import com.vitorpamplona.crypto.toUnsignedLong

/**
 * Arithmetic modulo the P-384 prime p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (FIPS 186-5, SEC 2), in
 * constant time: no branch or array index depends on an element's value.
 *
 * An element is a `LongArray(14)` of 28-bit limbs, least significant first, each in 0..2^28-1,
 * and always fully reduced (below p). [P256Field] has 32-bit limbs and carries after every
 * product; here a column of up to 14 products, below 2^60 in all, is summed in one Long and
 * carried once. That is fewer operations, and it keeps [mul] small: written out like P-256's, over
 * 12 limbs of 32 bits, it would come near the 8,000 bytes of bytecode above which HotSpot never
 * compiles a method. Every multiply goes through [mul64], so Kotlin/JS's emulated Long stays
 * branch-free too.
 *
 * Multiplication is Montgomery's with R = 2^392: [mul] gives a·b·R^-1, by summing the 27 columns
 * of a·b and then clearing the low 14, one at a time, in [reduce]. So elements live in the
 * Montgomery domain (a·R mod p) between [toMontgomery] and [fromMontgomery]; addition and
 * subtraction work the same in both. Since p ≡ -1 mod 2^28, -p^-1 ≡ 1 mod 2^28 and the reduction
 * factor of each round is just the low limb.
 *
 * Nothing here allocates scratch: [mul] and [sqr] work in locals and [add], [sub] in the output,
 * so no secret-derived temporary is left in an array to wipe; [invert] wipes its two copies.
 */
internal object P384Field : EcField {
    private const val LIMBS = 14
    private const val LIMB_BITS = 28
    private const val MASK = 0xFFF_FFFFL

    override val size: Int = 48

    /** p, least significant limb first. */
    private val P = longArrayOf(0xfffffffL, 0x000000fL, 0x0000000L, 0xffff000L, 0xffeffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0xfffffffL, 0x00fffffL)

    /** R^2 mod p, which [toMontgomery] multiplies by. */
    private val R2 = longArrayOf(0x0010000L, 0xfe00000L, 0x0ffffffL, 0x0000000L, 0x0000002L, 0x0000000L, 0xffffe00L, 0x0000fffL, 0x0020000L, 0x0100000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L)

    /** 1, outside the Montgomery domain: [fromMontgomery] multiplies by it. */
    private val PLAIN_ONE = LongArray(LIMBS).also { it[0] = 1L }

    /** 1 in the Montgomery domain: R mod p. */
    override val one: LongArray = longArrayOf(0x0000100L, 0xffff000L, 0xfffffffL, 0x00fffffL, 0x1000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L, 0x0000000L)

    override val modulus: ByteArray = ByteArray(size).also { toBytes(P, it, 0) }

    override fun zero(): LongArray = LongArray(LIMBS)

    /** out = a·b·R^-1 mod p, by columns. [out] may be [a] or [b]. */
    override fun mul(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    ) {
        val a0 = a[0]
        val a1 = a[1]
        val a2 = a[2]
        val a3 = a[3]
        val a4 = a[4]
        val a5 = a[5]
        val a6 = a[6]
        val a7 = a[7]
        val a8 = a[8]
        val a9 = a[9]
        val a10 = a[10]
        val a11 = a[11]
        val a12 = a[12]
        val a13 = a[13]
        val b0 = b[0]
        val b1 = b[1]
        val b2 = b[2]
        val b3 = b[3]
        val b4 = b[4]
        val b5 = b[5]
        val b6 = b[6]
        val b7 = b[7]
        val b8 = b[8]
        val b9 = b[9]
        val b10 = b[10]
        val b11 = b[11]
        val b12 = b[12]
        val b13 = b[13]
        reduce(
            out,
            mul64(a0, b0),
            mul64(a0, b1) + mul64(a1, b0),
            mul64(a0, b2) + mul64(a1, b1) + mul64(a2, b0),
            mul64(a0, b3) + mul64(a1, b2) + mul64(a2, b1) + mul64(a3, b0),
            mul64(a0, b4) + mul64(a1, b3) + mul64(a2, b2) + mul64(a3, b1) +
                mul64(a4, b0),
            mul64(a0, b5) + mul64(a1, b4) + mul64(a2, b3) + mul64(a3, b2) +
                mul64(a4, b1) + mul64(a5, b0),
            mul64(a0, b6) + mul64(a1, b5) + mul64(a2, b4) + mul64(a3, b3) +
                mul64(a4, b2) + mul64(a5, b1) + mul64(a6, b0),
            mul64(a0, b7) + mul64(a1, b6) + mul64(a2, b5) + mul64(a3, b4) +
                mul64(a4, b3) + mul64(a5, b2) + mul64(a6, b1) + mul64(a7, b0),
            mul64(a0, b8) + mul64(a1, b7) + mul64(a2, b6) + mul64(a3, b5) +
                mul64(a4, b4) + mul64(a5, b3) + mul64(a6, b2) + mul64(a7, b1) +
                mul64(a8, b0),
            mul64(a0, b9) + mul64(a1, b8) + mul64(a2, b7) + mul64(a3, b6) +
                mul64(a4, b5) + mul64(a5, b4) + mul64(a6, b3) + mul64(a7, b2) +
                mul64(a8, b1) + mul64(a9, b0),
            mul64(a0, b10) + mul64(a1, b9) + mul64(a2, b8) + mul64(a3, b7) +
                mul64(a4, b6) + mul64(a5, b5) + mul64(a6, b4) + mul64(a7, b3) +
                mul64(a8, b2) + mul64(a9, b1) + mul64(a10, b0),
            mul64(a0, b11) + mul64(a1, b10) + mul64(a2, b9) + mul64(a3, b8) +
                mul64(a4, b7) + mul64(a5, b6) + mul64(a6, b5) + mul64(a7, b4) +
                mul64(a8, b3) + mul64(a9, b2) + mul64(a10, b1) + mul64(a11, b0),
            mul64(a0, b12) + mul64(a1, b11) + mul64(a2, b10) + mul64(a3, b9) +
                mul64(a4, b8) + mul64(a5, b7) + mul64(a6, b6) + mul64(a7, b5) +
                mul64(a8, b4) + mul64(a9, b3) + mul64(a10, b2) + mul64(a11, b1) +
                mul64(a12, b0),
            mul64(a0, b13) + mul64(a1, b12) + mul64(a2, b11) + mul64(a3, b10) +
                mul64(a4, b9) + mul64(a5, b8) + mul64(a6, b7) + mul64(a7, b6) +
                mul64(a8, b5) + mul64(a9, b4) + mul64(a10, b3) + mul64(a11, b2) +
                mul64(a12, b1) + mul64(a13, b0),
            mul64(a1, b13) + mul64(a2, b12) + mul64(a3, b11) + mul64(a4, b10) +
                mul64(a5, b9) + mul64(a6, b8) + mul64(a7, b7) + mul64(a8, b6) +
                mul64(a9, b5) + mul64(a10, b4) + mul64(a11, b3) + mul64(a12, b2) +
                mul64(a13, b1),
            mul64(a2, b13) + mul64(a3, b12) + mul64(a4, b11) + mul64(a5, b10) +
                mul64(a6, b9) + mul64(a7, b8) + mul64(a8, b7) + mul64(a9, b6) +
                mul64(a10, b5) + mul64(a11, b4) + mul64(a12, b3) + mul64(a13, b2),
            mul64(a3, b13) + mul64(a4, b12) + mul64(a5, b11) + mul64(a6, b10) +
                mul64(a7, b9) + mul64(a8, b8) + mul64(a9, b7) + mul64(a10, b6) +
                mul64(a11, b5) + mul64(a12, b4) + mul64(a13, b3),
            mul64(a4, b13) + mul64(a5, b12) + mul64(a6, b11) + mul64(a7, b10) +
                mul64(a8, b9) + mul64(a9, b8) + mul64(a10, b7) + mul64(a11, b6) +
                mul64(a12, b5) + mul64(a13, b4),
            mul64(a5, b13) + mul64(a6, b12) + mul64(a7, b11) + mul64(a8, b10) +
                mul64(a9, b9) + mul64(a10, b8) + mul64(a11, b7) + mul64(a12, b6) +
                mul64(a13, b5),
            mul64(a6, b13) + mul64(a7, b12) + mul64(a8, b11) + mul64(a9, b10) +
                mul64(a10, b9) + mul64(a11, b8) + mul64(a12, b7) + mul64(a13, b6),
            mul64(a7, b13) + mul64(a8, b12) + mul64(a9, b11) + mul64(a10, b10) +
                mul64(a11, b9) + mul64(a12, b8) + mul64(a13, b7),
            mul64(a8, b13) + mul64(a9, b12) + mul64(a10, b11) + mul64(a11, b10) +
                mul64(a12, b9) + mul64(a13, b8),
            mul64(a9, b13) + mul64(a10, b12) + mul64(a11, b11) + mul64(a12, b10) +
                mul64(a13, b9),
            mul64(a10, b13) + mul64(a11, b12) + mul64(a12, b11) + mul64(a13, b10),
            mul64(a11, b13) + mul64(a12, b12) + mul64(a13, b11),
            mul64(a12, b13) + mul64(a13, b12),
            mul64(a13, b13),
        )
    }

    /** out = a^2·R^-1 mod p: [mul] with each pair of equal products taken once, doubled. [out] may be [a]. */
    override fun sqr(
        out: LongArray,
        a: LongArray,
    ) {
        val a0 = a[0]
        val a1 = a[1]
        val a2 = a[2]
        val a3 = a[3]
        val a4 = a[4]
        val a5 = a[5]
        val a6 = a[6]
        val a7 = a[7]
        val a8 = a[8]
        val a9 = a[9]
        val a10 = a[10]
        val a11 = a[11]
        val a12 = a[12]
        val a13 = a[13]
        val d0 = a0 shl 1
        val d1 = a1 shl 1
        val d2 = a2 shl 1
        val d3 = a3 shl 1
        val d4 = a4 shl 1
        val d5 = a5 shl 1
        val d6 = a6 shl 1
        val d7 = a7 shl 1
        val d8 = a8 shl 1
        val d9 = a9 shl 1
        val d10 = a10 shl 1
        val d11 = a11 shl 1
        val d12 = a12 shl 1
        reduce(
            out,
            mul64(a0, a0),
            mul64(d0, a1),
            mul64(d0, a2) + mul64(a1, a1),
            mul64(d0, a3) + mul64(d1, a2),
            mul64(d0, a4) + mul64(d1, a3) + mul64(a2, a2),
            mul64(d0, a5) + mul64(d1, a4) + mul64(d2, a3),
            mul64(d0, a6) + mul64(d1, a5) + mul64(d2, a4) + mul64(a3, a3),
            mul64(d0, a7) + mul64(d1, a6) + mul64(d2, a5) + mul64(d3, a4),
            mul64(d0, a8) + mul64(d1, a7) + mul64(d2, a6) + mul64(d3, a5) +
                mul64(a4, a4),
            mul64(d0, a9) + mul64(d1, a8) + mul64(d2, a7) + mul64(d3, a6) +
                mul64(d4, a5),
            mul64(d0, a10) + mul64(d1, a9) + mul64(d2, a8) + mul64(d3, a7) +
                mul64(d4, a6) + mul64(a5, a5),
            mul64(d0, a11) + mul64(d1, a10) + mul64(d2, a9) + mul64(d3, a8) +
                mul64(d4, a7) + mul64(d5, a6),
            mul64(d0, a12) + mul64(d1, a11) + mul64(d2, a10) + mul64(d3, a9) +
                mul64(d4, a8) + mul64(d5, a7) + mul64(a6, a6),
            mul64(d0, a13) + mul64(d1, a12) + mul64(d2, a11) + mul64(d3, a10) +
                mul64(d4, a9) + mul64(d5, a8) + mul64(d6, a7),
            mul64(d1, a13) + mul64(d2, a12) + mul64(d3, a11) + mul64(d4, a10) +
                mul64(d5, a9) + mul64(d6, a8) + mul64(a7, a7),
            mul64(d2, a13) + mul64(d3, a12) + mul64(d4, a11) + mul64(d5, a10) +
                mul64(d6, a9) + mul64(d7, a8),
            mul64(d3, a13) + mul64(d4, a12) + mul64(d5, a11) + mul64(d6, a10) +
                mul64(d7, a9) + mul64(a8, a8),
            mul64(d4, a13) + mul64(d5, a12) + mul64(d6, a11) + mul64(d7, a10) +
                mul64(d8, a9),
            mul64(d5, a13) + mul64(d6, a12) + mul64(d7, a11) + mul64(d8, a10) +
                mul64(a9, a9),
            mul64(d6, a13) + mul64(d7, a12) + mul64(d8, a11) + mul64(d9, a10),
            mul64(d7, a13) + mul64(d8, a12) + mul64(d9, a11) + mul64(a10, a10),
            mul64(d8, a13) + mul64(d9, a12) + mul64(d10, a11),
            mul64(d9, a13) + mul64(d10, a12) + mul64(a11, a11),
            mul64(d10, a13) + mul64(d11, a12),
            mul64(d11, a13) + mul64(a12, a12),
            mul64(d12, a13),
            mul64(a13, a13),
        )
    }

    /**
     * out = t·R^-1 mod p for the t < p^2 whose 28-bit columns are [c0]..[c26], each in 0..2^60.
     *
     * Fourteen rounds, each clearing the lowest column left: with m its low 28 bits, adding m·p
     * makes the column a multiple of 2^28 (p ≡ -1), and the rest of p is four powers of two, so
     * m·p needs only shifts: +2^32 is 4 bits into the next column, -2^96 12 bits into the third
     * after, -2^128 16 bits into the fourth and +2^384 20 bits into the thirteenth. Taking m off
     * a column and dividing by 2^28 is one shift, rounding down, so columns may go below zero
     * on the way (the shifts are arithmetic); they stay under 2^61 in size. What is left is
     * t·R^-1 plus less than p, so below 2p, and one conditional subtraction ends it. The rounds
     * are one pattern written out; P384JcaTest checks them against BigInteger.
     */
    private fun reduce(
        out: LongArray,
        c0: Long,
        c1: Long,
        c2: Long,
        c3: Long,
        c4: Long,
        c5: Long,
        c6: Long,
        c7: Long,
        c8: Long,
        c9: Long,
        c10: Long,
        c11: Long,
        c12: Long,
        c13: Long,
        c14: Long,
        c15: Long,
        c16: Long,
        c17: Long,
        c18: Long,
        c19: Long,
        c20: Long,
        c21: Long,
        c22: Long,
        c23: Long,
        c24: Long,
        c25: Long,
        c26: Long,
    ) {
        val t0 = c0
        var t1 = c1
        var t2 = c2
        var t3 = c3
        var t4 = c4
        var t5 = c5
        var t6 = c6
        var t7 = c7
        var t8 = c8
        var t9 = c9
        var t10 = c10
        var t11 = c11
        var t12 = c12
        var t13 = c13
        var t14 = c14
        var t15 = c15
        var t16 = c16
        var t17 = c17
        var t18 = c18
        var t19 = c19
        var t20 = c20
        var t21 = c21
        var t22 = c22
        var t23 = c23
        var t24 = c24
        var t25 = c25
        var t26 = c26
        var m: Long
        m = t0 and MASK
        t1 += (t0 shr 28) + (m shl 4)
        t3 -= m shl 12
        t4 -= m shl 16
        t13 += m shl 20
        m = t1 and MASK
        t2 += (t1 shr 28) + (m shl 4)
        t4 -= m shl 12
        t5 -= m shl 16
        t14 += m shl 20
        m = t2 and MASK
        t3 += (t2 shr 28) + (m shl 4)
        t5 -= m shl 12
        t6 -= m shl 16
        t15 += m shl 20
        m = t3 and MASK
        t4 += (t3 shr 28) + (m shl 4)
        t6 -= m shl 12
        t7 -= m shl 16
        t16 += m shl 20
        m = t4 and MASK
        t5 += (t4 shr 28) + (m shl 4)
        t7 -= m shl 12
        t8 -= m shl 16
        t17 += m shl 20
        m = t5 and MASK
        t6 += (t5 shr 28) + (m shl 4)
        t8 -= m shl 12
        t9 -= m shl 16
        t18 += m shl 20
        m = t6 and MASK
        t7 += (t6 shr 28) + (m shl 4)
        t9 -= m shl 12
        t10 -= m shl 16
        t19 += m shl 20
        m = t7 and MASK
        t8 += (t7 shr 28) + (m shl 4)
        t10 -= m shl 12
        t11 -= m shl 16
        t20 += m shl 20
        m = t8 and MASK
        t9 += (t8 shr 28) + (m shl 4)
        t11 -= m shl 12
        t12 -= m shl 16
        t21 += m shl 20
        m = t9 and MASK
        t10 += (t9 shr 28) + (m shl 4)
        t12 -= m shl 12
        t13 -= m shl 16
        t22 += m shl 20
        m = t10 and MASK
        t11 += (t10 shr 28) + (m shl 4)
        t13 -= m shl 12
        t14 -= m shl 16
        t23 += m shl 20
        m = t11 and MASK
        t12 += (t11 shr 28) + (m shl 4)
        t14 -= m shl 12
        t15 -= m shl 16
        t24 += m shl 20
        m = t12 and MASK
        t13 += (t12 shr 28) + (m shl 4)
        t15 -= m shl 12
        t16 -= m shl 16
        t25 += m shl 20
        m = t13 and MASK
        t14 += (t13 shr 28) + (m shl 4)
        t16 -= m shl 12
        t17 -= m shl 16
        t26 += m shl 20

        // Carry the upper columns into limbs of 28 bits.
        t15 += t14 shr 28
        t16 += t15 shr 28
        t17 += t16 shr 28
        t18 += t17 shr 28
        t19 += t18 shr 28
        t20 += t19 shr 28
        t21 += t20 shr 28
        t22 += t21 shr 28
        t23 += t22 shr 28
        t24 += t23 shr 28
        t25 += t24 shr 28
        t26 += t25 shr 28

        // t < 2p: subtract p once if t >= p, that is, if t - p doesn't borrow.
        out[0] = t14 and MASK
        out[1] = t15 and MASK
        out[2] = t16 and MASK
        out[3] = t17 and MASK
        out[4] = t18 and MASK
        out[5] = t19 and MASK
        out[6] = t20 and MASK
        out[7] = t21 and MASK
        out[8] = t22 and MASK
        out[9] = t23 and MASK
        out[10] = t24 and MASK
        out[11] = t25 and MASK
        out[12] = t26 and MASK
        out[13] = t26 shr 28
        subtractPIfAtLeastP(out)
    }

    /** out = a + b mod p. [out] may be [a] or [b]. */
    override fun add(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    ) {
        var c = 0L
        for (i in 0 until LIMBS) {
            val s = a[i] + b[i] + c
            out[i] = s and MASK
            c = s ushr LIMB_BITS
        }
        // The top limb has 20 bits of p's 384 and room for the carry: c is 0 here.
        subtractPIfAtLeastP(out)
    }

    /** out = a - b mod p. [out] may be [a] or [b]. */
    override fun sub(
        out: LongArray,
        a: LongArray,
        b: LongArray,
    ) {
        var borrow = 0L
        for (i in 0 until LIMBS) {
            val d = a[i] - b[i] - borrow
            out[i] = d and MASK
            borrow = d ushr 63
        }
        // Add p back exactly when it went below zero.
        val mask = -borrow
        var c = 0L
        for (i in 0 until LIMBS) {
            val s = out[i] + (P[i] and mask) + c
            out[i] = s and MASK
            c = s ushr LIMB_BITS
        }
    }

    /**
     * t = t - p if t is at least p, for a t below 2p. One pass finds whether t - p borrows; a
     * second subtracts p under a mask, so no branch and no scratch array.
     */
    private fun subtractPIfAtLeastP(t: LongArray) {
        var borrow = 0L
        for (i in 0 until LIMBS) borrow = (t[i] - P[i] - borrow) ushr 63
        val keep = -(1L - borrow)
        borrow = 0L
        for (i in 0 until LIMBS) {
            val d = t[i] - (P[i] and keep) - borrow
            t[i] = d and MASK
            borrow = d ushr 63
        }
    }

    override fun toMontgomery(
        out: LongArray,
        a: LongArray,
    ) = mul(out, a, R2)

    override fun fromMontgomery(
        out: LongArray,
        a: LongArray,
    ) = mul(out, a, PLAIN_ONE)

    /**
     * out = a^-1 = a^(p-2) (Fermat), in the Montgomery domain; 0 for 0. The exponent is the
     * public p - 2, so branching on its bits leaks nothing about [a].
     */
    override fun invert(
        out: LongArray,
        a: LongArray,
    ) {
        val r = one.copyOf()
        val base = a.copyOf()
        for (bit in 383 downTo 0) {
            sqr(r, r)
            if (exponentBit(bit)) mul(r, r, base)
        }
        r.copyInto(out)
        r.fill(0)
        base.fill(0)
    }

    /** Bit [bit] of p - 2, whose low limb is 0xffffffd and the rest p's. */
    private fun exponentBit(bit: Int): Boolean {
        val limb = if (bit < LIMB_BITS) 0xffffffdL else P[bit / LIMB_BITS]
        return (limb ushr (bit % LIMB_BITS)) and 1L == 1L
    }

    /** Each limb is seven of the encoding's hex digits: half bytes 7i to 7i + 6 from its end. */
    override fun fromBytes(
        bytes: ByteArray,
        offset: Int,
    ): LongArray {
        val out = LongArray(LIMBS)
        for (i in 0 until 2 * size) {
            val half = (bytes[offset + size - 1 - i / 2].toUnsignedLong() ushr (4 * (i % 2))) and 0xFL
            out[i / 7] = out[i / 7] or (half shl (4 * (i % 7)))
        }
        return out
    }

    override fun toBytes(
        a: LongArray,
        out: ByteArray,
        offset: Int,
    ) {
        for (i in 0 until size) {
            val low = (a[2 * i / 7] ushr (4 * (2 * i % 7))) and 0xFL
            val high = (a[(2 * i + 1) / 7] ushr (4 * ((2 * i + 1) % 7))) and 0xFL
            out[offset + size - 1 - i] = (low or (high shl 4)).toByte()
        }
    }
}
