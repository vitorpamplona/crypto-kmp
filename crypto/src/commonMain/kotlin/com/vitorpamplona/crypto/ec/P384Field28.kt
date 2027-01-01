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
import com.vitorpamplona.crypto.widen

/**
 * [P384Field] on 14 limbs of 28 bits, for every target with 64-bit integers; R = 2^392. A column of
 * 14 products of limbs is summed in one `Long` and carried once.
 *
 * [add] and [sub] only add the limbs, and leave carrying to the product that follows: with
 * |a| <= x·2^28 and |b| <= y·2^28 in every limb, [mul] takes any x·y up to 9, its largest column
 * then staying below 14·9·2^56 + 2^52 < 2^63. An `Int` holds a limb of up to 7·2^28.
 */
internal object P384Field28 : P384Field(
    limbs = 14,
    limbBits = 28,
    one = intArrayOf(0x100, 0xffff000, 0xfffffff, 0xfffff, 0x1000000, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0),
    r2 = intArrayOf(0x10000, 0xfe00000, 0xffffff, 0x0, 0x2, 0x0, 0xffffe00, 0xfff, 0x20000, 0x100000, 0x0, 0x0, 0x0, 0x0),
) {
    private const val LIMBS = 14
    private const val MASK = 0xFFF_FFFFL

    override fun add(
        out: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until LIMBS) out[i] = a[i] + b[i]
    }

    override fun sub(
        out: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until LIMBS) out[i] = a[i] - b[i]
    }

    /**
     * out = a·b·R^-1 mod p, column by column, the reduction folded in: t is the running column and
     * m0..m13 the multiples of p that clear the low 14 columns, each its column's low 28 bits
     * (p ≡ -1 mod 2^28). m·p needs no multiply, the rest of p being four powers of two: +2^32 is
     * 4 bits into the next column, -2^96 12 bits into the third after, -2^128 16 bits into the
     * fourth and +2^384 20 bits into the thirteenth; taking m off its own column and dividing by
     * 2^28 is one shift, rounding down. So everything stays in locals, and nothing is left in an
     * array to wipe. P384JcaTest checks it against BigInteger.
     *
     * The columns come from one step of Karatsuba's: with the operands cut in half, the products
     * crossing the halves are those of the halves' sums less the other two, 147 multiplications for
     * 196. Those of the sums may pass 2^63, but `Long` wraps, and what is left after the
     * subtractions fits, so it is exact.
     */
    override fun mul(
        out: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        val a0 = widen(a[0])
        val a1 = widen(a[1])
        val a2 = widen(a[2])
        val a3 = widen(a[3])
        val a4 = widen(a[4])
        val a5 = widen(a[5])
        val a6 = widen(a[6])
        val a7 = widen(a[7])
        val a8 = widen(a[8])
        val a9 = widen(a[9])
        val a10 = widen(a[10])
        val a11 = widen(a[11])
        val a12 = widen(a[12])
        val a13 = widen(a[13])
        val b0 = widen(b[0])
        val b1 = widen(b[1])
        val b2 = widen(b[2])
        val b3 = widen(b[3])
        val b4 = widen(b[4])
        val b5 = widen(b[5])
        val b6 = widen(b[6])
        val b7 = widen(b[7])
        val b8 = widen(b[8])
        val b9 = widen(b[9])
        val b10 = widen(b[10])
        val b11 = widen(b[11])
        val b12 = widen(b[12])
        val b13 = widen(b[13])
        // The sums of the halves.
        val s0 = a0 + a7
        val s1 = a1 + a8
        val s2 = a2 + a9
        val s3 = a3 + a10
        val s4 = a4 + a11
        val s5 = a5 + a12
        val s6 = a6 + a13
        val u0 = b0 + b7
        val u1 = b1 + b8
        val u2 = b2 + b9
        val u3 = b3 + b10
        val u4 = b4 + b11
        val u5 = b5 + b12
        val u6 = b6 + b13
        // The products of the low halves, of the high ones, and of the sums less those two.
        val l0 = mul64(a0, b0)
        val l1 = mul64(a0, b1) + mul64(a1, b0)
        val l2 = mul64(a0, b2) + mul64(a1, b1) + mul64(a2, b0)
        val l3 = mul64(a0, b3) + mul64(a1, b2) + mul64(a2, b1) + mul64(a3, b0)
        val l4 = mul64(a0, b4) + mul64(a1, b3) + mul64(a2, b2) + mul64(a3, b1) + mul64(a4, b0)
        val l5 = mul64(a0, b5) + mul64(a1, b4) + mul64(a2, b3) + mul64(a3, b2) + mul64(a4, b1) + mul64(a5, b0)
        val l6 = mul64(a0, b6) + mul64(a1, b5) + mul64(a2, b4) + mul64(a3, b3) + mul64(a4, b2) + mul64(a5, b1) + mul64(a6, b0)
        val l7 = mul64(a1, b6) + mul64(a2, b5) + mul64(a3, b4) + mul64(a4, b3) + mul64(a5, b2) + mul64(a6, b1)
        val l8 = mul64(a2, b6) + mul64(a3, b5) + mul64(a4, b4) + mul64(a5, b3) + mul64(a6, b2)
        val l9 = mul64(a3, b6) + mul64(a4, b5) + mul64(a5, b4) + mul64(a6, b3)
        val l10 = mul64(a4, b6) + mul64(a5, b5) + mul64(a6, b4)
        val l11 = mul64(a5, b6) + mul64(a6, b5)
        val l12 = mul64(a6, b6)
        val h0 = mul64(a7, b7)
        val h1 = mul64(a7, b8) + mul64(a8, b7)
        val h2 = mul64(a7, b9) + mul64(a8, b8) + mul64(a9, b7)
        val h3 = mul64(a7, b10) + mul64(a8, b9) + mul64(a9, b8) + mul64(a10, b7)
        val h4 = mul64(a7, b11) + mul64(a8, b10) + mul64(a9, b9) + mul64(a10, b8) + mul64(a11, b7)
        val h5 = mul64(a7, b12) + mul64(a8, b11) + mul64(a9, b10) + mul64(a10, b9) + mul64(a11, b8) + mul64(a12, b7)
        val h6 =
            mul64(a7, b13) + mul64(a8, b12) + mul64(a9, b11) + mul64(a10, b10) + mul64(a11, b9) + mul64(a12, b8) +
                mul64(a13, b7)
        val h7 = mul64(a8, b13) + mul64(a9, b12) + mul64(a10, b11) + mul64(a11, b10) + mul64(a12, b9) + mul64(a13, b8)
        val h8 = mul64(a9, b13) + mul64(a10, b12) + mul64(a11, b11) + mul64(a12, b10) + mul64(a13, b9)
        val h9 = mul64(a10, b13) + mul64(a11, b12) + mul64(a12, b11) + mul64(a13, b10)
        val h10 = mul64(a11, b13) + mul64(a12, b12) + mul64(a13, b11)
        val h11 = mul64(a12, b13) + mul64(a13, b12)
        val h12 = mul64(a13, b13)
        val x0 = mul64(s0, u0) - l0 - h0
        val x1 = mul64(s0, u1) + mul64(s1, u0) - l1 - h1
        val x2 = mul64(s0, u2) + mul64(s1, u1) + mul64(s2, u0) - l2 - h2
        val x3 = mul64(s0, u3) + mul64(s1, u2) + mul64(s2, u1) + mul64(s3, u0) - l3 - h3
        val x4 = mul64(s0, u4) + mul64(s1, u3) + mul64(s2, u2) + mul64(s3, u1) + mul64(s4, u0) - l4 - h4
        val x5 = mul64(s0, u5) + mul64(s1, u4) + mul64(s2, u3) + mul64(s3, u2) + mul64(s4, u1) + mul64(s5, u0) - l5 - h5
        val x6 = mul64(s0, u6) + mul64(s1, u5) + mul64(s2, u4) + mul64(s3, u3) + mul64(s4, u2) + mul64(s5, u1) + mul64(s6, u0) - l6 - h6
        val x7 = mul64(s1, u6) + mul64(s2, u5) + mul64(s3, u4) + mul64(s4, u3) + mul64(s5, u2) + mul64(s6, u1) - l7 - h7
        val x8 = mul64(s2, u6) + mul64(s3, u5) + mul64(s4, u4) + mul64(s5, u3) + mul64(s6, u2) - l8 - h8
        val x9 = mul64(s3, u6) + mul64(s4, u5) + mul64(s5, u4) + mul64(s6, u3) - l9 - h9
        val x10 = mul64(s4, u6) + mul64(s5, u5) + mul64(s6, u4) - l10 - h10
        val x11 = mul64(s5, u6) + mul64(s6, u5) - l11 - h11
        val x12 = mul64(s6, u6) - l12 - h12
        // The columns, reduced.
        var t = l0
        val m0 = t and MASK
        t = (t shr 28) + l1 + (m0 shl 4)
        val m1 = t and MASK
        t = (t shr 28) + l2 + (m1 shl 4)
        val m2 = t and MASK
        t = (t shr 28) + l3 + (m2 shl 4) - (m0 shl 12)
        val m3 = t and MASK
        t = (t shr 28) + l4 + (m3 shl 4) - (m1 shl 12) - (m0 shl 16)
        val m4 = t and MASK
        t = (t shr 28) + l5 + (m4 shl 4) - (m2 shl 12) - (m1 shl 16)
        val m5 = t and MASK
        t = (t shr 28) + l6 + (m5 shl 4) - (m3 shl 12) - (m2 shl 16)
        val m6 = t and MASK
        t = (t shr 28) + l7 + x0 + (m6 shl 4) - (m4 shl 12) - (m3 shl 16)
        val m7 = t and MASK
        t = (t shr 28) + l8 + x1 + (m7 shl 4) - (m5 shl 12) - (m4 shl 16)
        val m8 = t and MASK
        t = (t shr 28) + l9 + x2 + (m8 shl 4) - (m6 shl 12) - (m5 shl 16)
        val m9 = t and MASK
        t = (t shr 28) + l10 + x3 + (m9 shl 4) - (m7 shl 12) - (m6 shl 16)
        val m10 = t and MASK
        t = (t shr 28) + l11 + x4 + (m10 shl 4) - (m8 shl 12) - (m7 shl 16)
        val m11 = t and MASK
        t = (t shr 28) + l12 + x5 + (m11 shl 4) - (m9 shl 12) - (m8 shl 16)
        val m12 = t and MASK
        t = (t shr 28) + x6 + (m12 shl 4) - (m10 shl 12) - (m9 shl 16) + (m0 shl 20)
        val m13 = t and MASK
        t = (t shr 28) + x7 + h0 + (m13 shl 4) - (m11 shl 12) - (m10 shl 16) + (m1 shl 20)
        out[0] = (t and MASK).toInt()
        t = (t shr 28) + x8 + h1 - (m12 shl 12) - (m11 shl 16) + (m2 shl 20)
        out[1] = (t and MASK).toInt()
        t = (t shr 28) + x9 + h2 - (m13 shl 12) - (m12 shl 16) + (m3 shl 20)
        out[2] = (t and MASK).toInt()
        t = (t shr 28) + x10 + h3 - (m13 shl 16) + (m4 shl 20)
        out[3] = (t and MASK).toInt()
        t = (t shr 28) + x11 + h4 + (m5 shl 20)
        out[4] = (t and MASK).toInt()
        t = (t shr 28) + x12 + h5 + (m6 shl 20)
        out[5] = (t and MASK).toInt()
        t = (t shr 28) + h6 + (m7 shl 20)
        out[6] = (t and MASK).toInt()
        t = (t shr 28) + h7 + (m8 shl 20)
        out[7] = (t and MASK).toInt()
        t = (t shr 28) + h8 + (m9 shl 20)
        out[8] = (t and MASK).toInt()
        t = (t shr 28) + h9 + (m10 shl 20)
        out[9] = (t and MASK).toInt()
        t = (t shr 28) + h10 + (m11 shl 20)
        out[10] = (t and MASK).toInt()
        t = (t shr 28) + h11 + (m12 shl 20)
        out[11] = (t and MASK).toInt()
        t = (t shr 28) + h12 + (m13 shl 20)
        out[12] = (t and MASK).toInt()
        out[13] = (t shr 28).toInt()
    }

    /** out = a^2·R^-1 mod p: [mul] with each pair of equal products taken once. */
    override fun sqr(
        out: IntArray,
        a: IntArray,
    ) {
        val a0 = widen(a[0])
        val a1 = widen(a[1])
        val a2 = widen(a[2])
        val a3 = widen(a[3])
        val a4 = widen(a[4])
        val a5 = widen(a[5])
        val a6 = widen(a[6])
        val a7 = widen(a[7])
        val a8 = widen(a[8])
        val a9 = widen(a[9])
        val a10 = widen(a[10])
        val a11 = widen(a[11])
        val a12 = widen(a[12])
        val a13 = widen(a[13])
        // The sums of the halves.
        val s0 = a0 + a7
        val s1 = a1 + a8
        val s2 = a2 + a9
        val s3 = a3 + a10
        val s4 = a4 + a11
        val s5 = a5 + a12
        val s6 = a6 + a13
        // The products of the low halves, of the high ones, and of the sums less those two.
        val l0 = mul64(a0, a0)
        val l1 = (mul64(a0, a1) shl 1)
        val l2 = (mul64(a0, a2) shl 1) + mul64(a1, a1)
        val l3 = ((mul64(a0, a3) + mul64(a1, a2)) shl 1)
        val l4 = ((mul64(a0, a4) + mul64(a1, a3)) shl 1) + mul64(a2, a2)
        val l5 = ((mul64(a0, a5) + mul64(a1, a4) + mul64(a2, a3)) shl 1)
        val l6 = ((mul64(a0, a6) + mul64(a1, a5) + mul64(a2, a4)) shl 1) + mul64(a3, a3)
        val l7 = ((mul64(a1, a6) + mul64(a2, a5) + mul64(a3, a4)) shl 1)
        val l8 = ((mul64(a2, a6) + mul64(a3, a5)) shl 1) + mul64(a4, a4)
        val l9 = ((mul64(a3, a6) + mul64(a4, a5)) shl 1)
        val l10 = (mul64(a4, a6) shl 1) + mul64(a5, a5)
        val l11 = (mul64(a5, a6) shl 1)
        val l12 = mul64(a6, a6)
        val h0 = mul64(a7, a7)
        val h1 = (mul64(a7, a8) shl 1)
        val h2 = (mul64(a7, a9) shl 1) + mul64(a8, a8)
        val h3 = ((mul64(a7, a10) + mul64(a8, a9)) shl 1)
        val h4 = ((mul64(a7, a11) + mul64(a8, a10)) shl 1) + mul64(a9, a9)
        val h5 = ((mul64(a7, a12) + mul64(a8, a11) + mul64(a9, a10)) shl 1)
        val h6 = ((mul64(a7, a13) + mul64(a8, a12) + mul64(a9, a11)) shl 1) + mul64(a10, a10)
        val h7 = ((mul64(a8, a13) + mul64(a9, a12) + mul64(a10, a11)) shl 1)
        val h8 = ((mul64(a9, a13) + mul64(a10, a12)) shl 1) + mul64(a11, a11)
        val h9 = ((mul64(a10, a13) + mul64(a11, a12)) shl 1)
        val h10 = (mul64(a11, a13) shl 1) + mul64(a12, a12)
        val h11 = (mul64(a12, a13) shl 1)
        val h12 = mul64(a13, a13)
        val x0 = mul64(s0, s0) - l0 - h0
        val x1 = (mul64(s0, s1) shl 1) - l1 - h1
        val x2 = (mul64(s0, s2) shl 1) + mul64(s1, s1) - l2 - h2
        val x3 = ((mul64(s0, s3) + mul64(s1, s2)) shl 1) - l3 - h3
        val x4 = ((mul64(s0, s4) + mul64(s1, s3)) shl 1) + mul64(s2, s2) - l4 - h4
        val x5 = ((mul64(s0, s5) + mul64(s1, s4) + mul64(s2, s3)) shl 1) - l5 - h5
        val x6 = ((mul64(s0, s6) + mul64(s1, s5) + mul64(s2, s4)) shl 1) + mul64(s3, s3) - l6 - h6
        val x7 = ((mul64(s1, s6) + mul64(s2, s5) + mul64(s3, s4)) shl 1) - l7 - h7
        val x8 = ((mul64(s2, s6) + mul64(s3, s5)) shl 1) + mul64(s4, s4) - l8 - h8
        val x9 = ((mul64(s3, s6) + mul64(s4, s5)) shl 1) - l9 - h9
        val x10 = (mul64(s4, s6) shl 1) + mul64(s5, s5) - l10 - h10
        val x11 = (mul64(s5, s6) shl 1) - l11 - h11
        val x12 = mul64(s6, s6) - l12 - h12
        // The columns, reduced.
        var t = l0
        val m0 = t and MASK
        t = (t shr 28) + l1 + (m0 shl 4)
        val m1 = t and MASK
        t = (t shr 28) + l2 + (m1 shl 4)
        val m2 = t and MASK
        t = (t shr 28) + l3 + (m2 shl 4) - (m0 shl 12)
        val m3 = t and MASK
        t = (t shr 28) + l4 + (m3 shl 4) - (m1 shl 12) - (m0 shl 16)
        val m4 = t and MASK
        t = (t shr 28) + l5 + (m4 shl 4) - (m2 shl 12) - (m1 shl 16)
        val m5 = t and MASK
        t = (t shr 28) + l6 + (m5 shl 4) - (m3 shl 12) - (m2 shl 16)
        val m6 = t and MASK
        t = (t shr 28) + l7 + x0 + (m6 shl 4) - (m4 shl 12) - (m3 shl 16)
        val m7 = t and MASK
        t = (t shr 28) + l8 + x1 + (m7 shl 4) - (m5 shl 12) - (m4 shl 16)
        val m8 = t and MASK
        t = (t shr 28) + l9 + x2 + (m8 shl 4) - (m6 shl 12) - (m5 shl 16)
        val m9 = t and MASK
        t = (t shr 28) + l10 + x3 + (m9 shl 4) - (m7 shl 12) - (m6 shl 16)
        val m10 = t and MASK
        t = (t shr 28) + l11 + x4 + (m10 shl 4) - (m8 shl 12) - (m7 shl 16)
        val m11 = t and MASK
        t = (t shr 28) + l12 + x5 + (m11 shl 4) - (m9 shl 12) - (m8 shl 16)
        val m12 = t and MASK
        t = (t shr 28) + x6 + (m12 shl 4) - (m10 shl 12) - (m9 shl 16) + (m0 shl 20)
        val m13 = t and MASK
        t = (t shr 28) + x7 + h0 + (m13 shl 4) - (m11 shl 12) - (m10 shl 16) + (m1 shl 20)
        out[0] = (t and MASK).toInt()
        t = (t shr 28) + x8 + h1 - (m12 shl 12) - (m11 shl 16) + (m2 shl 20)
        out[1] = (t and MASK).toInt()
        t = (t shr 28) + x9 + h2 - (m13 shl 12) - (m12 shl 16) + (m3 shl 20)
        out[2] = (t and MASK).toInt()
        t = (t shr 28) + x10 + h3 - (m13 shl 16) + (m4 shl 20)
        out[3] = (t and MASK).toInt()
        t = (t shr 28) + x11 + h4 + (m5 shl 20)
        out[4] = (t and MASK).toInt()
        t = (t shr 28) + x12 + h5 + (m6 shl 20)
        out[5] = (t and MASK).toInt()
        t = (t shr 28) + h6 + (m7 shl 20)
        out[6] = (t and MASK).toInt()
        t = (t shr 28) + h7 + (m8 shl 20)
        out[7] = (t and MASK).toInt()
        t = (t shr 28) + h8 + (m9 shl 20)
        out[8] = (t and MASK).toInt()
        t = (t shr 28) + h9 + (m10 shl 20)
        out[9] = (t and MASK).toInt()
        t = (t shr 28) + h10 + (m11 shl 20)
        out[10] = (t and MASK).toInt()
        t = (t shr 28) + h11 + (m12 shl 20)
        out[11] = (t and MASK).toInt()
        t = (t shr 28) + h12 + (m13 shl 20)
        out[12] = (t and MASK).toInt()
        out[13] = (t shr 28).toInt()
    }
}
