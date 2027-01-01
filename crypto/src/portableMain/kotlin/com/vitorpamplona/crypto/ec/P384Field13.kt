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
 * [P384Field] on 30 limbs of 13 bits, for Kotlin/JS, whose `Long` is emulated, an object per value:
 * every product and sum here is an `Int`'s (`Math.imul`, one machine multiply). R = 2^390.
 *
 * A column is at most 30 products below 2^26, one of them with a top limb of some 8 bits, so it
 * stays below 2^31 with the reduction's terms. That leaves no room for limbs over 13 bits, so [add]
 * and [sub] reduce their results right away.
 */
internal object P384Field13 : P384Field(
    limbs = 30,
    limbBits = 13,
    one = intArrayOf(0x40, 0x0, 0x1000, 0x1fff, 0x1fff, 0x1fff, 0x1fff, 0x7ff, 0x0, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0),
    r2 = intArrayOf(0x1000, 0x0, 0x0, 0x1fc0, 0x1fff, 0x7ff, 0x0, 0x0, 0x20, 0x0, 0x0, 0x0, 0x0, 0x1ff0, 0x1fff, 0x1ff, 0x0, 0x0, 0x8, 0x0, 0x100, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0),
) {
    private const val LIMBS = 30
    private const val MASK = 0x1FFF

    override fun add(
        out: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until LIMBS) out[i] = a[i] + b[i]
        reduce(out)
    }

    override fun sub(
        out: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until LIMBS) out[i] = a[i] - b[i]
        reduce(out)
    }

    /**
     * out = a·b·R^-1 mod p, as [P384Field28.mul] does it: p ≡ -1 mod 2^13 too, and m·p's other
     * terms are 6 bits into the second column after m's, 5 into the seventh, 11 into the ninth and
     * 7 into the twenty-ninth. Karatsuba's step makes 675 multiplications of 900.
     */
    override fun mul(
        out: IntArray,
        a: IntArray,
        b: IntArray,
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
        val a14 = a[14]
        val a15 = a[15]
        val a16 = a[16]
        val a17 = a[17]
        val a18 = a[18]
        val a19 = a[19]
        val a20 = a[20]
        val a21 = a[21]
        val a22 = a[22]
        val a23 = a[23]
        val a24 = a[24]
        val a25 = a[25]
        val a26 = a[26]
        val a27 = a[27]
        val a28 = a[28]
        val a29 = a[29]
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
        val b14 = b[14]
        val b15 = b[15]
        val b16 = b[16]
        val b17 = b[17]
        val b18 = b[18]
        val b19 = b[19]
        val b20 = b[20]
        val b21 = b[21]
        val b22 = b[22]
        val b23 = b[23]
        val b24 = b[24]
        val b25 = b[25]
        val b26 = b[26]
        val b27 = b[27]
        val b28 = b[28]
        val b29 = b[29]
        // The sums of the halves.
        val s0 = a0 + a15
        val s1 = a1 + a16
        val s2 = a2 + a17
        val s3 = a3 + a18
        val s4 = a4 + a19
        val s5 = a5 + a20
        val s6 = a6 + a21
        val s7 = a7 + a22
        val s8 = a8 + a23
        val s9 = a9 + a24
        val s10 = a10 + a25
        val s11 = a11 + a26
        val s12 = a12 + a27
        val s13 = a13 + a28
        val s14 = a14 + a29
        val u0 = b0 + b15
        val u1 = b1 + b16
        val u2 = b2 + b17
        val u3 = b3 + b18
        val u4 = b4 + b19
        val u5 = b5 + b20
        val u6 = b6 + b21
        val u7 = b7 + b22
        val u8 = b8 + b23
        val u9 = b9 + b24
        val u10 = b10 + b25
        val u11 = b11 + b26
        val u12 = b12 + b27
        val u13 = b13 + b28
        val u14 = b14 + b29
        // The products of the low halves, of the high ones, and of the sums less those two.
        val l0 = a0 * b0
        val l1 = a0 * b1 + a1 * b0
        val l2 = a0 * b2 + a1 * b1 + a2 * b0
        val l3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0
        val l4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0
        val l5 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0
        val l6 = a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0
        val l7 = a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0
        val l8 = a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0
        val l9 = a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0
        val l10 = a0 * b10 + a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1 + a10 * b0
        val l11 =
            a0 * b11 + a1 * b10 + a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2 + a10 * b1 +
                a11 * b0
        val l12 =
            a0 * b12 + a1 * b11 + a2 * b10 + a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3 + a10 * b2 +
                a11 * b1 + a12 * b0
        val l13 =
            a0 * b13 + a1 * b12 + a2 * b11 + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + a10 * b3 +
                a11 * b2 + a12 * b1 + a13 * b0
        val l14 =
            a0 * b14 + a1 * b13 + a2 * b12 + a3 * b11 + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + a10 * b4 +
                a11 * b3 + a12 * b2 + a13 * b1 + a14 * b0
        val l15 =
            a1 * b14 + a2 * b13 + a3 * b12 + a4 * b11 + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + a10 * b5 +
                a11 * b4 + a12 * b3 + a13 * b2 + a14 * b1
        val l16 =
            a2 * b14 + a3 * b13 + a4 * b12 + a5 * b11 + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7 + a10 * b6 + a11 * b5 +
                a12 * b4 + a13 * b3 + a14 * b2
        val l17 =
            a3 * b14 + a4 * b13 + a5 * b12 + a6 * b11 + a7 * b10 + a8 * b9 + a9 * b8 + a10 * b7 + a11 * b6 + a12 * b5 +
                a13 * b4 + a14 * b3
        val l18 =
            a4 * b14 + a5 * b13 + a6 * b12 + a7 * b11 + a8 * b10 + a9 * b9 + a10 * b8 + a11 * b7 + a12 * b6 + a13 * b5 +
                a14 * b4
        val l19 = a5 * b14 + a6 * b13 + a7 * b12 + a8 * b11 + a9 * b10 + a10 * b9 + a11 * b8 + a12 * b7 + a13 * b6 + a14 * b5
        val l20 = a6 * b14 + a7 * b13 + a8 * b12 + a9 * b11 + a10 * b10 + a11 * b9 + a12 * b8 + a13 * b7 + a14 * b6
        val l21 = a7 * b14 + a8 * b13 + a9 * b12 + a10 * b11 + a11 * b10 + a12 * b9 + a13 * b8 + a14 * b7
        val l22 = a8 * b14 + a9 * b13 + a10 * b12 + a11 * b11 + a12 * b10 + a13 * b9 + a14 * b8
        val l23 = a9 * b14 + a10 * b13 + a11 * b12 + a12 * b11 + a13 * b10 + a14 * b9
        val l24 = a10 * b14 + a11 * b13 + a12 * b12 + a13 * b11 + a14 * b10
        val l25 = a11 * b14 + a12 * b13 + a13 * b12 + a14 * b11
        val l26 = a12 * b14 + a13 * b13 + a14 * b12
        val l27 = a13 * b14 + a14 * b13
        val l28 = a14 * b14
        val h0 = a15 * b15
        val h1 = a15 * b16 + a16 * b15
        val h2 = a15 * b17 + a16 * b16 + a17 * b15
        val h3 = a15 * b18 + a16 * b17 + a17 * b16 + a18 * b15
        val h4 = a15 * b19 + a16 * b18 + a17 * b17 + a18 * b16 + a19 * b15
        val h5 = a15 * b20 + a16 * b19 + a17 * b18 + a18 * b17 + a19 * b16 + a20 * b15
        val h6 = a15 * b21 + a16 * b20 + a17 * b19 + a18 * b18 + a19 * b17 + a20 * b16 + a21 * b15
        val h7 = a15 * b22 + a16 * b21 + a17 * b20 + a18 * b19 + a19 * b18 + a20 * b17 + a21 * b16 + a22 * b15
        val h8 = a15 * b23 + a16 * b22 + a17 * b21 + a18 * b20 + a19 * b19 + a20 * b18 + a21 * b17 + a22 * b16 + a23 * b15
        val h9 =
            a15 * b24 + a16 * b23 + a17 * b22 + a18 * b21 + a19 * b20 + a20 * b19 + a21 * b18 + a22 * b17 + a23 * b16 +
                a24 * b15
        val h10 =
            a15 * b25 + a16 * b24 + a17 * b23 + a18 * b22 + a19 * b21 + a20 * b20 + a21 * b19 + a22 * b18 + a23 * b17 +
                a24 * b16 + a25 * b15
        val h11 =
            a15 * b26 + a16 * b25 + a17 * b24 + a18 * b23 + a19 * b22 + a20 * b21 + a21 * b20 + a22 * b19 + a23 * b18 +
                a24 * b17 + a25 * b16 + a26 * b15
        val h12 =
            a15 * b27 + a16 * b26 + a17 * b25 + a18 * b24 + a19 * b23 + a20 * b22 + a21 * b21 + a22 * b20 + a23 * b19 +
                a24 * b18 + a25 * b17 + a26 * b16 + a27 * b15
        val h13 =
            a15 * b28 + a16 * b27 + a17 * b26 + a18 * b25 + a19 * b24 + a20 * b23 + a21 * b22 + a22 * b21 + a23 * b20 +
                a24 * b19 + a25 * b18 + a26 * b17 + a27 * b16 + a28 * b15
        val h14 =
            a15 * b29 + a16 * b28 + a17 * b27 + a18 * b26 + a19 * b25 + a20 * b24 + a21 * b23 + a22 * b22 + a23 * b21 +
                a24 * b20 + a25 * b19 + a26 * b18 + a27 * b17 + a28 * b16 + a29 * b15
        val h15 =
            a16 * b29 + a17 * b28 + a18 * b27 + a19 * b26 + a20 * b25 + a21 * b24 + a22 * b23 + a23 * b22 + a24 * b21 +
                a25 * b20 + a26 * b19 + a27 * b18 + a28 * b17 + a29 * b16
        val h16 =
            a17 * b29 + a18 * b28 + a19 * b27 + a20 * b26 + a21 * b25 + a22 * b24 + a23 * b23 + a24 * b22 + a25 * b21 +
                a26 * b20 + a27 * b19 + a28 * b18 + a29 * b17
        val h17 =
            a18 * b29 + a19 * b28 + a20 * b27 + a21 * b26 + a22 * b25 + a23 * b24 + a24 * b23 + a25 * b22 + a26 * b21 +
                a27 * b20 + a28 * b19 + a29 * b18
        val h18 =
            a19 * b29 + a20 * b28 + a21 * b27 + a22 * b26 + a23 * b25 + a24 * b24 + a25 * b23 + a26 * b22 + a27 * b21 +
                a28 * b20 + a29 * b19
        val h19 =
            a20 * b29 + a21 * b28 + a22 * b27 + a23 * b26 + a24 * b25 + a25 * b24 + a26 * b23 + a27 * b22 + a28 * b21 +
                a29 * b20
        val h20 = a21 * b29 + a22 * b28 + a23 * b27 + a24 * b26 + a25 * b25 + a26 * b24 + a27 * b23 + a28 * b22 + a29 * b21
        val h21 = a22 * b29 + a23 * b28 + a24 * b27 + a25 * b26 + a26 * b25 + a27 * b24 + a28 * b23 + a29 * b22
        val h22 = a23 * b29 + a24 * b28 + a25 * b27 + a26 * b26 + a27 * b25 + a28 * b24 + a29 * b23
        val h23 = a24 * b29 + a25 * b28 + a26 * b27 + a27 * b26 + a28 * b25 + a29 * b24
        val h24 = a25 * b29 + a26 * b28 + a27 * b27 + a28 * b26 + a29 * b25
        val h25 = a26 * b29 + a27 * b28 + a28 * b27 + a29 * b26
        val h26 = a27 * b29 + a28 * b28 + a29 * b27
        val h27 = a28 * b29 + a29 * b28
        val h28 = a29 * b29
        val x0 = s0 * u0 - l0 - h0
        val x1 = s0 * u1 + s1 * u0 - l1 - h1
        val x2 = s0 * u2 + s1 * u1 + s2 * u0 - l2 - h2
        val x3 = s0 * u3 + s1 * u2 + s2 * u1 + s3 * u0 - l3 - h3
        val x4 = s0 * u4 + s1 * u3 + s2 * u2 + s3 * u1 + s4 * u0 - l4 - h4
        val x5 = s0 * u5 + s1 * u4 + s2 * u3 + s3 * u2 + s4 * u1 + s5 * u0 - l5 - h5
        val x6 = s0 * u6 + s1 * u5 + s2 * u4 + s3 * u3 + s4 * u2 + s5 * u1 + s6 * u0 - l6 - h6
        val x7 = s0 * u7 + s1 * u6 + s2 * u5 + s3 * u4 + s4 * u3 + s5 * u2 + s6 * u1 + s7 * u0 - l7 - h7
        val x8 = s0 * u8 + s1 * u7 + s2 * u6 + s3 * u5 + s4 * u4 + s5 * u3 + s6 * u2 + s7 * u1 + s8 * u0 - l8 - h8
        val x9 = s0 * u9 + s1 * u8 + s2 * u7 + s3 * u6 + s4 * u5 + s5 * u4 + s6 * u3 + s7 * u2 + s8 * u1 + s9 * u0 - l9 - h9
        val x10 = s0 * u10 + s1 * u9 + s2 * u8 + s3 * u7 + s4 * u6 + s5 * u5 + s6 * u4 + s7 * u3 + s8 * u2 + s9 * u1 + s10 * u0 - l10 - h10
        val x11 =
            s0 * u11 + s1 * u10 + s2 * u9 + s3 * u8 + s4 * u7 + s5 * u6 + s6 * u5 + s7 * u4 + s8 * u3 + s9 * u2 + s10 * u1 +
                s11 * u0 - l11 - h11
        val x12 =
            s0 * u12 + s1 * u11 + s2 * u10 + s3 * u9 + s4 * u8 + s5 * u7 + s6 * u6 + s7 * u5 + s8 * u4 + s9 * u3 + s10 * u2 +
                s11 * u1 + s12 * u0 - l12 - h12
        val x13 =
            s0 * u13 + s1 * u12 + s2 * u11 + s3 * u10 + s4 * u9 + s5 * u8 + s6 * u7 + s7 * u6 + s8 * u5 + s9 * u4 + s10 * u3 +
                s11 * u2 + s12 * u1 + s13 * u0 - l13 - h13
        val x14 =
            s0 * u14 + s1 * u13 + s2 * u12 + s3 * u11 + s4 * u10 + s5 * u9 + s6 * u8 + s7 * u7 + s8 * u6 + s9 * u5 + s10 * u4 +
                s11 * u3 + s12 * u2 + s13 * u1 + s14 * u0 - l14 - h14
        val x15 =
            s1 * u14 + s2 * u13 + s3 * u12 + s4 * u11 + s5 * u10 + s6 * u9 + s7 * u8 + s8 * u7 + s9 * u6 + s10 * u5 +
                s11 * u4 + s12 * u3 + s13 * u2 + s14 * u1 - l15 - h15
        val x16 =
            s2 * u14 + s3 * u13 + s4 * u12 + s5 * u11 + s6 * u10 + s7 * u9 + s8 * u8 + s9 * u7 + s10 * u6 + s11 * u5 +
                s12 * u4 + s13 * u3 + s14 * u2 - l16 - h16
        val x17 =
            s3 * u14 + s4 * u13 + s5 * u12 + s6 * u11 + s7 * u10 + s8 * u9 + s9 * u8 + s10 * u7 + s11 * u6 + s12 * u5 +
                s13 * u4 + s14 * u3 - l17 - h17
        val x18 =
            s4 * u14 + s5 * u13 + s6 * u12 + s7 * u11 + s8 * u10 + s9 * u9 + s10 * u8 + s11 * u7 + s12 * u6 + s13 * u5 +
                s14 * u4 - l18 - h18
        val x19 = s5 * u14 + s6 * u13 + s7 * u12 + s8 * u11 + s9 * u10 + s10 * u9 + s11 * u8 + s12 * u7 + s13 * u6 + s14 * u5 - l19 - h19
        val x20 = s6 * u14 + s7 * u13 + s8 * u12 + s9 * u11 + s10 * u10 + s11 * u9 + s12 * u8 + s13 * u7 + s14 * u6 - l20 - h20
        val x21 = s7 * u14 + s8 * u13 + s9 * u12 + s10 * u11 + s11 * u10 + s12 * u9 + s13 * u8 + s14 * u7 - l21 - h21
        val x22 = s8 * u14 + s9 * u13 + s10 * u12 + s11 * u11 + s12 * u10 + s13 * u9 + s14 * u8 - l22 - h22
        val x23 = s9 * u14 + s10 * u13 + s11 * u12 + s12 * u11 + s13 * u10 + s14 * u9 - l23 - h23
        val x24 = s10 * u14 + s11 * u13 + s12 * u12 + s13 * u11 + s14 * u10 - l24 - h24
        val x25 = s11 * u14 + s12 * u13 + s13 * u12 + s14 * u11 - l25 - h25
        val x26 = s12 * u14 + s13 * u13 + s14 * u12 - l26 - h26
        val x27 = s13 * u14 + s14 * u13 - l27 - h27
        val x28 = s14 * u14 - l28 - h28
        // The columns, reduced.
        var t = l0
        val m0 = t and MASK
        t = (t shr 13) + l1
        val m1 = t and MASK
        t = (t shr 13) + l2 + (m0 shl 6)
        val m2 = t and MASK
        t = (t shr 13) + l3 + (m1 shl 6)
        val m3 = t and MASK
        t = (t shr 13) + l4 + (m2 shl 6)
        val m4 = t and MASK
        t = (t shr 13) + l5 + (m3 shl 6)
        val m5 = t and MASK
        t = (t shr 13) + l6 + (m4 shl 6)
        val m6 = t and MASK
        t = (t shr 13) + l7 + (m5 shl 6) - (m0 shl 5)
        val m7 = t and MASK
        t = (t shr 13) + l8 + (m6 shl 6) - (m1 shl 5)
        val m8 = t and MASK
        t = (t shr 13) + l9 + (m7 shl 6) - (m2 shl 5) - (m0 shl 11)
        val m9 = t and MASK
        t = (t shr 13) + l10 + (m8 shl 6) - (m3 shl 5) - (m1 shl 11)
        val m10 = t and MASK
        t = (t shr 13) + l11 + (m9 shl 6) - (m4 shl 5) - (m2 shl 11)
        val m11 = t and MASK
        t = (t shr 13) + l12 + (m10 shl 6) - (m5 shl 5) - (m3 shl 11)
        val m12 = t and MASK
        t = (t shr 13) + l13 + (m11 shl 6) - (m6 shl 5) - (m4 shl 11)
        val m13 = t and MASK
        t = (t shr 13) + l14 + (m12 shl 6) - (m7 shl 5) - (m5 shl 11)
        val m14 = t and MASK
        t = (t shr 13) + l15 + x0 + (m13 shl 6) - (m8 shl 5) - (m6 shl 11)
        val m15 = t and MASK
        t = (t shr 13) + l16 + x1 + (m14 shl 6) - (m9 shl 5) - (m7 shl 11)
        val m16 = t and MASK
        t = (t shr 13) + l17 + x2 + (m15 shl 6) - (m10 shl 5) - (m8 shl 11)
        val m17 = t and MASK
        t = (t shr 13) + l18 + x3 + (m16 shl 6) - (m11 shl 5) - (m9 shl 11)
        val m18 = t and MASK
        t = (t shr 13) + l19 + x4 + (m17 shl 6) - (m12 shl 5) - (m10 shl 11)
        val m19 = t and MASK
        t = (t shr 13) + l20 + x5 + (m18 shl 6) - (m13 shl 5) - (m11 shl 11)
        val m20 = t and MASK
        t = (t shr 13) + l21 + x6 + (m19 shl 6) - (m14 shl 5) - (m12 shl 11)
        val m21 = t and MASK
        t = (t shr 13) + l22 + x7 + (m20 shl 6) - (m15 shl 5) - (m13 shl 11)
        val m22 = t and MASK
        t = (t shr 13) + l23 + x8 + (m21 shl 6) - (m16 shl 5) - (m14 shl 11)
        val m23 = t and MASK
        t = (t shr 13) + l24 + x9 + (m22 shl 6) - (m17 shl 5) - (m15 shl 11)
        val m24 = t and MASK
        t = (t shr 13) + l25 + x10 + (m23 shl 6) - (m18 shl 5) - (m16 shl 11)
        val m25 = t and MASK
        t = (t shr 13) + l26 + x11 + (m24 shl 6) - (m19 shl 5) - (m17 shl 11)
        val m26 = t and MASK
        t = (t shr 13) + l27 + x12 + (m25 shl 6) - (m20 shl 5) - (m18 shl 11)
        val m27 = t and MASK
        t = (t shr 13) + l28 + x13 + (m26 shl 6) - (m21 shl 5) - (m19 shl 11)
        val m28 = t and MASK
        t = (t shr 13) + x14 + (m27 shl 6) - (m22 shl 5) - (m20 shl 11) + (m0 shl 7)
        val m29 = t and MASK
        t = (t shr 13) + x15 + h0 + (m28 shl 6) - (m23 shl 5) - (m21 shl 11) + (m1 shl 7)
        out[0] = t and MASK
        t = (t shr 13) + x16 + h1 + (m29 shl 6) - (m24 shl 5) - (m22 shl 11) + (m2 shl 7)
        out[1] = t and MASK
        t = (t shr 13) + x17 + h2 - (m25 shl 5) - (m23 shl 11) + (m3 shl 7)
        out[2] = t and MASK
        t = (t shr 13) + x18 + h3 - (m26 shl 5) - (m24 shl 11) + (m4 shl 7)
        out[3] = t and MASK
        t = (t shr 13) + x19 + h4 - (m27 shl 5) - (m25 shl 11) + (m5 shl 7)
        out[4] = t and MASK
        t = (t shr 13) + x20 + h5 - (m28 shl 5) - (m26 shl 11) + (m6 shl 7)
        out[5] = t and MASK
        t = (t shr 13) + x21 + h6 - (m29 shl 5) - (m27 shl 11) + (m7 shl 7)
        out[6] = t and MASK
        t = (t shr 13) + x22 + h7 - (m28 shl 11) + (m8 shl 7)
        out[7] = t and MASK
        t = (t shr 13) + x23 + h8 - (m29 shl 11) + (m9 shl 7)
        out[8] = t and MASK
        t = (t shr 13) + x24 + h9 + (m10 shl 7)
        out[9] = t and MASK
        t = (t shr 13) + x25 + h10 + (m11 shl 7)
        out[10] = t and MASK
        t = (t shr 13) + x26 + h11 + (m12 shl 7)
        out[11] = t and MASK
        t = (t shr 13) + x27 + h12 + (m13 shl 7)
        out[12] = t and MASK
        t = (t shr 13) + x28 + h13 + (m14 shl 7)
        out[13] = t and MASK
        t = (t shr 13) + h14 + (m15 shl 7)
        out[14] = t and MASK
        t = (t shr 13) + h15 + (m16 shl 7)
        out[15] = t and MASK
        t = (t shr 13) + h16 + (m17 shl 7)
        out[16] = t and MASK
        t = (t shr 13) + h17 + (m18 shl 7)
        out[17] = t and MASK
        t = (t shr 13) + h18 + (m19 shl 7)
        out[18] = t and MASK
        t = (t shr 13) + h19 + (m20 shl 7)
        out[19] = t and MASK
        t = (t shr 13) + h20 + (m21 shl 7)
        out[20] = t and MASK
        t = (t shr 13) + h21 + (m22 shl 7)
        out[21] = t and MASK
        t = (t shr 13) + h22 + (m23 shl 7)
        out[22] = t and MASK
        t = (t shr 13) + h23 + (m24 shl 7)
        out[23] = t and MASK
        t = (t shr 13) + h24 + (m25 shl 7)
        out[24] = t and MASK
        t = (t shr 13) + h25 + (m26 shl 7)
        out[25] = t and MASK
        t = (t shr 13) + h26 + (m27 shl 7)
        out[26] = t and MASK
        t = (t shr 13) + h27 + (m28 shl 7)
        out[27] = t and MASK
        t = (t shr 13) + h28 + (m29 shl 7)
        out[28] = t and MASK
        out[29] = t shr 13
    }

    /** out = a^2·R^-1 mod p: [mul] with each pair of equal products taken once. */
    override fun sqr(
        out: IntArray,
        a: IntArray,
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
        val a14 = a[14]
        val a15 = a[15]
        val a16 = a[16]
        val a17 = a[17]
        val a18 = a[18]
        val a19 = a[19]
        val a20 = a[20]
        val a21 = a[21]
        val a22 = a[22]
        val a23 = a[23]
        val a24 = a[24]
        val a25 = a[25]
        val a26 = a[26]
        val a27 = a[27]
        val a28 = a[28]
        val a29 = a[29]
        // The sums of the halves.
        val s0 = a0 + a15
        val s1 = a1 + a16
        val s2 = a2 + a17
        val s3 = a3 + a18
        val s4 = a4 + a19
        val s5 = a5 + a20
        val s6 = a6 + a21
        val s7 = a7 + a22
        val s8 = a8 + a23
        val s9 = a9 + a24
        val s10 = a10 + a25
        val s11 = a11 + a26
        val s12 = a12 + a27
        val s13 = a13 + a28
        val s14 = a14 + a29
        // The products of the low halves, of the high ones, and of the sums less those two.
        val l0 = a0 * a0
        val l1 = (a0 * a1 shl 1)
        val l2 = (a0 * a2 shl 1) + a1 * a1
        val l3 = ((a0 * a3 + a1 * a2) shl 1)
        val l4 = ((a0 * a4 + a1 * a3) shl 1) + a2 * a2
        val l5 = ((a0 * a5 + a1 * a4 + a2 * a3) shl 1)
        val l6 = ((a0 * a6 + a1 * a5 + a2 * a4) shl 1) + a3 * a3
        val l7 = ((a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4) shl 1)
        val l8 = ((a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) shl 1) + a4 * a4
        val l9 = ((a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5) shl 1)
        val l10 = ((a0 * a10 + a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) shl 1) + a5 * a5
        val l11 = ((a0 * a11 + a1 * a10 + a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6) shl 1)
        val l12 = ((a0 * a12 + a1 * a11 + a2 * a10 + a3 * a9 + a4 * a8 + a5 * a7) shl 1) + a6 * a6
        val l13 = ((a0 * a13 + a1 * a12 + a2 * a11 + a3 * a10 + a4 * a9 + a5 * a8 + a6 * a7) shl 1)
        val l14 = ((a0 * a14 + a1 * a13 + a2 * a12 + a3 * a11 + a4 * a10 + a5 * a9 + a6 * a8) shl 1) + a7 * a7
        val l15 = ((a1 * a14 + a2 * a13 + a3 * a12 + a4 * a11 + a5 * a10 + a6 * a9 + a7 * a8) shl 1)
        val l16 = ((a2 * a14 + a3 * a13 + a4 * a12 + a5 * a11 + a6 * a10 + a7 * a9) shl 1) + a8 * a8
        val l17 = ((a3 * a14 + a4 * a13 + a5 * a12 + a6 * a11 + a7 * a10 + a8 * a9) shl 1)
        val l18 = ((a4 * a14 + a5 * a13 + a6 * a12 + a7 * a11 + a8 * a10) shl 1) + a9 * a9
        val l19 = ((a5 * a14 + a6 * a13 + a7 * a12 + a8 * a11 + a9 * a10) shl 1)
        val l20 = ((a6 * a14 + a7 * a13 + a8 * a12 + a9 * a11) shl 1) + a10 * a10
        val l21 = ((a7 * a14 + a8 * a13 + a9 * a12 + a10 * a11) shl 1)
        val l22 = ((a8 * a14 + a9 * a13 + a10 * a12) shl 1) + a11 * a11
        val l23 = ((a9 * a14 + a10 * a13 + a11 * a12) shl 1)
        val l24 = ((a10 * a14 + a11 * a13) shl 1) + a12 * a12
        val l25 = ((a11 * a14 + a12 * a13) shl 1)
        val l26 = (a12 * a14 shl 1) + a13 * a13
        val l27 = (a13 * a14 shl 1)
        val l28 = a14 * a14
        val h0 = a15 * a15
        val h1 = (a15 * a16 shl 1)
        val h2 = (a15 * a17 shl 1) + a16 * a16
        val h3 = ((a15 * a18 + a16 * a17) shl 1)
        val h4 = ((a15 * a19 + a16 * a18) shl 1) + a17 * a17
        val h5 = ((a15 * a20 + a16 * a19 + a17 * a18) shl 1)
        val h6 = ((a15 * a21 + a16 * a20 + a17 * a19) shl 1) + a18 * a18
        val h7 = ((a15 * a22 + a16 * a21 + a17 * a20 + a18 * a19) shl 1)
        val h8 = ((a15 * a23 + a16 * a22 + a17 * a21 + a18 * a20) shl 1) + a19 * a19
        val h9 = ((a15 * a24 + a16 * a23 + a17 * a22 + a18 * a21 + a19 * a20) shl 1)
        val h10 = ((a15 * a25 + a16 * a24 + a17 * a23 + a18 * a22 + a19 * a21) shl 1) + a20 * a20
        val h11 = ((a15 * a26 + a16 * a25 + a17 * a24 + a18 * a23 + a19 * a22 + a20 * a21) shl 1)
        val h12 = ((a15 * a27 + a16 * a26 + a17 * a25 + a18 * a24 + a19 * a23 + a20 * a22) shl 1) + a21 * a21
        val h13 = ((a15 * a28 + a16 * a27 + a17 * a26 + a18 * a25 + a19 * a24 + a20 * a23 + a21 * a22) shl 1)
        val h14 = ((a15 * a29 + a16 * a28 + a17 * a27 + a18 * a26 + a19 * a25 + a20 * a24 + a21 * a23) shl 1) + a22 * a22
        val h15 = ((a16 * a29 + a17 * a28 + a18 * a27 + a19 * a26 + a20 * a25 + a21 * a24 + a22 * a23) shl 1)
        val h16 = ((a17 * a29 + a18 * a28 + a19 * a27 + a20 * a26 + a21 * a25 + a22 * a24) shl 1) + a23 * a23
        val h17 = ((a18 * a29 + a19 * a28 + a20 * a27 + a21 * a26 + a22 * a25 + a23 * a24) shl 1)
        val h18 = ((a19 * a29 + a20 * a28 + a21 * a27 + a22 * a26 + a23 * a25) shl 1) + a24 * a24
        val h19 = ((a20 * a29 + a21 * a28 + a22 * a27 + a23 * a26 + a24 * a25) shl 1)
        val h20 = ((a21 * a29 + a22 * a28 + a23 * a27 + a24 * a26) shl 1) + a25 * a25
        val h21 = ((a22 * a29 + a23 * a28 + a24 * a27 + a25 * a26) shl 1)
        val h22 = ((a23 * a29 + a24 * a28 + a25 * a27) shl 1) + a26 * a26
        val h23 = ((a24 * a29 + a25 * a28 + a26 * a27) shl 1)
        val h24 = ((a25 * a29 + a26 * a28) shl 1) + a27 * a27
        val h25 = ((a26 * a29 + a27 * a28) shl 1)
        val h26 = (a27 * a29 shl 1) + a28 * a28
        val h27 = (a28 * a29 shl 1)
        val h28 = a29 * a29
        val x0 = s0 * s0 - l0 - h0
        val x1 = (s0 * s1 shl 1) - l1 - h1
        val x2 = (s0 * s2 shl 1) + s1 * s1 - l2 - h2
        val x3 = ((s0 * s3 + s1 * s2) shl 1) - l3 - h3
        val x4 = ((s0 * s4 + s1 * s3) shl 1) + s2 * s2 - l4 - h4
        val x5 = ((s0 * s5 + s1 * s4 + s2 * s3) shl 1) - l5 - h5
        val x6 = ((s0 * s6 + s1 * s5 + s2 * s4) shl 1) + s3 * s3 - l6 - h6
        val x7 = ((s0 * s7 + s1 * s6 + s2 * s5 + s3 * s4) shl 1) - l7 - h7
        val x8 = ((s0 * s8 + s1 * s7 + s2 * s6 + s3 * s5) shl 1) + s4 * s4 - l8 - h8
        val x9 = ((s0 * s9 + s1 * s8 + s2 * s7 + s3 * s6 + s4 * s5) shl 1) - l9 - h9
        val x10 = ((s0 * s10 + s1 * s9 + s2 * s8 + s3 * s7 + s4 * s6) shl 1) + s5 * s5 - l10 - h10
        val x11 = ((s0 * s11 + s1 * s10 + s2 * s9 + s3 * s8 + s4 * s7 + s5 * s6) shl 1) - l11 - h11
        val x12 = ((s0 * s12 + s1 * s11 + s2 * s10 + s3 * s9 + s4 * s8 + s5 * s7) shl 1) + s6 * s6 - l12 - h12
        val x13 = ((s0 * s13 + s1 * s12 + s2 * s11 + s3 * s10 + s4 * s9 + s5 * s8 + s6 * s7) shl 1) - l13 - h13
        val x14 = ((s0 * s14 + s1 * s13 + s2 * s12 + s3 * s11 + s4 * s10 + s5 * s9 + s6 * s8) shl 1) + s7 * s7 - l14 - h14
        val x15 = ((s1 * s14 + s2 * s13 + s3 * s12 + s4 * s11 + s5 * s10 + s6 * s9 + s7 * s8) shl 1) - l15 - h15
        val x16 = ((s2 * s14 + s3 * s13 + s4 * s12 + s5 * s11 + s6 * s10 + s7 * s9) shl 1) + s8 * s8 - l16 - h16
        val x17 = ((s3 * s14 + s4 * s13 + s5 * s12 + s6 * s11 + s7 * s10 + s8 * s9) shl 1) - l17 - h17
        val x18 = ((s4 * s14 + s5 * s13 + s6 * s12 + s7 * s11 + s8 * s10) shl 1) + s9 * s9 - l18 - h18
        val x19 = ((s5 * s14 + s6 * s13 + s7 * s12 + s8 * s11 + s9 * s10) shl 1) - l19 - h19
        val x20 = ((s6 * s14 + s7 * s13 + s8 * s12 + s9 * s11) shl 1) + s10 * s10 - l20 - h20
        val x21 = ((s7 * s14 + s8 * s13 + s9 * s12 + s10 * s11) shl 1) - l21 - h21
        val x22 = ((s8 * s14 + s9 * s13 + s10 * s12) shl 1) + s11 * s11 - l22 - h22
        val x23 = ((s9 * s14 + s10 * s13 + s11 * s12) shl 1) - l23 - h23
        val x24 = ((s10 * s14 + s11 * s13) shl 1) + s12 * s12 - l24 - h24
        val x25 = ((s11 * s14 + s12 * s13) shl 1) - l25 - h25
        val x26 = (s12 * s14 shl 1) + s13 * s13 - l26 - h26
        val x27 = (s13 * s14 shl 1) - l27 - h27
        val x28 = s14 * s14 - l28 - h28
        // The columns, reduced.
        var t = l0
        val m0 = t and MASK
        t = (t shr 13) + l1
        val m1 = t and MASK
        t = (t shr 13) + l2 + (m0 shl 6)
        val m2 = t and MASK
        t = (t shr 13) + l3 + (m1 shl 6)
        val m3 = t and MASK
        t = (t shr 13) + l4 + (m2 shl 6)
        val m4 = t and MASK
        t = (t shr 13) + l5 + (m3 shl 6)
        val m5 = t and MASK
        t = (t shr 13) + l6 + (m4 shl 6)
        val m6 = t and MASK
        t = (t shr 13) + l7 + (m5 shl 6) - (m0 shl 5)
        val m7 = t and MASK
        t = (t shr 13) + l8 + (m6 shl 6) - (m1 shl 5)
        val m8 = t and MASK
        t = (t shr 13) + l9 + (m7 shl 6) - (m2 shl 5) - (m0 shl 11)
        val m9 = t and MASK
        t = (t shr 13) + l10 + (m8 shl 6) - (m3 shl 5) - (m1 shl 11)
        val m10 = t and MASK
        t = (t shr 13) + l11 + (m9 shl 6) - (m4 shl 5) - (m2 shl 11)
        val m11 = t and MASK
        t = (t shr 13) + l12 + (m10 shl 6) - (m5 shl 5) - (m3 shl 11)
        val m12 = t and MASK
        t = (t shr 13) + l13 + (m11 shl 6) - (m6 shl 5) - (m4 shl 11)
        val m13 = t and MASK
        t = (t shr 13) + l14 + (m12 shl 6) - (m7 shl 5) - (m5 shl 11)
        val m14 = t and MASK
        t = (t shr 13) + l15 + x0 + (m13 shl 6) - (m8 shl 5) - (m6 shl 11)
        val m15 = t and MASK
        t = (t shr 13) + l16 + x1 + (m14 shl 6) - (m9 shl 5) - (m7 shl 11)
        val m16 = t and MASK
        t = (t shr 13) + l17 + x2 + (m15 shl 6) - (m10 shl 5) - (m8 shl 11)
        val m17 = t and MASK
        t = (t shr 13) + l18 + x3 + (m16 shl 6) - (m11 shl 5) - (m9 shl 11)
        val m18 = t and MASK
        t = (t shr 13) + l19 + x4 + (m17 shl 6) - (m12 shl 5) - (m10 shl 11)
        val m19 = t and MASK
        t = (t shr 13) + l20 + x5 + (m18 shl 6) - (m13 shl 5) - (m11 shl 11)
        val m20 = t and MASK
        t = (t shr 13) + l21 + x6 + (m19 shl 6) - (m14 shl 5) - (m12 shl 11)
        val m21 = t and MASK
        t = (t shr 13) + l22 + x7 + (m20 shl 6) - (m15 shl 5) - (m13 shl 11)
        val m22 = t and MASK
        t = (t shr 13) + l23 + x8 + (m21 shl 6) - (m16 shl 5) - (m14 shl 11)
        val m23 = t and MASK
        t = (t shr 13) + l24 + x9 + (m22 shl 6) - (m17 shl 5) - (m15 shl 11)
        val m24 = t and MASK
        t = (t shr 13) + l25 + x10 + (m23 shl 6) - (m18 shl 5) - (m16 shl 11)
        val m25 = t and MASK
        t = (t shr 13) + l26 + x11 + (m24 shl 6) - (m19 shl 5) - (m17 shl 11)
        val m26 = t and MASK
        t = (t shr 13) + l27 + x12 + (m25 shl 6) - (m20 shl 5) - (m18 shl 11)
        val m27 = t and MASK
        t = (t shr 13) + l28 + x13 + (m26 shl 6) - (m21 shl 5) - (m19 shl 11)
        val m28 = t and MASK
        t = (t shr 13) + x14 + (m27 shl 6) - (m22 shl 5) - (m20 shl 11) + (m0 shl 7)
        val m29 = t and MASK
        t = (t shr 13) + x15 + h0 + (m28 shl 6) - (m23 shl 5) - (m21 shl 11) + (m1 shl 7)
        out[0] = t and MASK
        t = (t shr 13) + x16 + h1 + (m29 shl 6) - (m24 shl 5) - (m22 shl 11) + (m2 shl 7)
        out[1] = t and MASK
        t = (t shr 13) + x17 + h2 - (m25 shl 5) - (m23 shl 11) + (m3 shl 7)
        out[2] = t and MASK
        t = (t shr 13) + x18 + h3 - (m26 shl 5) - (m24 shl 11) + (m4 shl 7)
        out[3] = t and MASK
        t = (t shr 13) + x19 + h4 - (m27 shl 5) - (m25 shl 11) + (m5 shl 7)
        out[4] = t and MASK
        t = (t shr 13) + x20 + h5 - (m28 shl 5) - (m26 shl 11) + (m6 shl 7)
        out[5] = t and MASK
        t = (t shr 13) + x21 + h6 - (m29 shl 5) - (m27 shl 11) + (m7 shl 7)
        out[6] = t and MASK
        t = (t shr 13) + x22 + h7 - (m28 shl 11) + (m8 shl 7)
        out[7] = t and MASK
        t = (t shr 13) + x23 + h8 - (m29 shl 11) + (m9 shl 7)
        out[8] = t and MASK
        t = (t shr 13) + x24 + h9 + (m10 shl 7)
        out[9] = t and MASK
        t = (t shr 13) + x25 + h10 + (m11 shl 7)
        out[10] = t and MASK
        t = (t shr 13) + x26 + h11 + (m12 shl 7)
        out[11] = t and MASK
        t = (t shr 13) + x27 + h12 + (m13 shl 7)
        out[12] = t and MASK
        t = (t shr 13) + x28 + h13 + (m14 shl 7)
        out[13] = t and MASK
        t = (t shr 13) + h14 + (m15 shl 7)
        out[14] = t and MASK
        t = (t shr 13) + h15 + (m16 shl 7)
        out[15] = t and MASK
        t = (t shr 13) + h16 + (m17 shl 7)
        out[16] = t and MASK
        t = (t shr 13) + h17 + (m18 shl 7)
        out[17] = t and MASK
        t = (t shr 13) + h18 + (m19 shl 7)
        out[18] = t and MASK
        t = (t shr 13) + h19 + (m20 shl 7)
        out[19] = t and MASK
        t = (t shr 13) + h20 + (m21 shl 7)
        out[20] = t and MASK
        t = (t shr 13) + h21 + (m22 shl 7)
        out[21] = t and MASK
        t = (t shr 13) + h22 + (m23 shl 7)
        out[22] = t and MASK
        t = (t shr 13) + h23 + (m24 shl 7)
        out[23] = t and MASK
        t = (t shr 13) + h24 + (m25 shl 7)
        out[24] = t and MASK
        t = (t shr 13) + h25 + (m26 shl 7)
        out[25] = t and MASK
        t = (t shr 13) + h26 + (m27 shl 7)
        out[26] = t and MASK
        t = (t shr 13) + h27 + (m28 shl 7)
        out[27] = t and MASK
        t = (t shr 13) + h28 + (m29 shl 7)
        out[28] = t and MASK
        out[29] = t shr 13
    }
}
