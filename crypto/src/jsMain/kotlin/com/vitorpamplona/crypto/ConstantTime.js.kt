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
package com.vitorpamplona.crypto

/**
 * The low 64 bits of `a * b` from the 32-bit halves, with no branch on the values: an [Int]
 * multiply is `Math.imul`, and the emulated [Long] operations used here (`toInt`, constant
 * shifts, `or` and [toUnsignedLong]) run the same steps for every input.
 *
 * With a = aHi·2^32 + aLo and b likewise, the product mod 2^64 is aLo·bLo plus the low 32
 * bits of aHi·bLo + aLo·bHi in the top half. aLo·bLo is the one full 32x32 product, built
 * from 16-bit pieces so that no partial sum overflows.
 */
internal actual fun mul64(
    a: Long,
    b: Long,
): Long {
    val aLo = a.toInt()
    val aHi = (a ushr 32).toInt()
    val bLo = b.toInt()
    val bHi = (b ushr 32).toInt()

    val a0 = aLo and 0xFFFF
    val a1 = aLo ushr 16
    val b0 = bLo and 0xFFFF
    val b1 = bLo ushr 16

    // Each 16x16 product fits in 32 unsigned bits; ushr reads it as unsigned.
    val p00 = a0 * b0
    val p01 = a0 * b1
    val p10 = a1 * b0
    val mid = (p00 ushr 16) + (p01 and 0xFFFF) + (p10 and 0xFFFF)
    val lo = (mid shl 16) or (p00 and 0xFFFF)
    val hi = a1 * b1 + (mid ushr 16) + (p01 ushr 16) + (p10 ushr 16) + aHi * bLo + aLo * bHi

    return (hi.toUnsignedLong() shl 32) or lo.toUnsignedLong()
}

/**
 * Sign extension without `Int.toLong()`'s test of the sign: the unsigned value, minus 2^32
 * when the top bit is set. `x ushr 31` is 0 or 1, never negative, so its own widening takes
 * the same path for every input.
 */
internal actual fun widen(x: Int): Long = x.toUnsignedLong() - ((x ushr 31).toLong() shl 32)

/** [mulHi32]: `Math.imul` and 32-bit operations, no emulated `Long` and no branch on the values. */
@Suppress("NOTHING_TO_INLINE")
internal actual inline fun mulHi(
    a: Int,
    b: Int,
): Int = mulHi32(a, b)

/**
 * [montgomeryMul] on JS numbers: t = a * b * [mInv] mod 2^32 with `Math.imul`, then
 * (a * b - t * m) / 2^32 in float64 arithmetic, rounded to the integer it is. Two `Math.imul`s
 * and six double operations, against [montgomeryMul32]'s eight `Math.imul`s and the adds and
 * masks around them, which made ML-DSA 0.72-0.88x of its time on Node.js (BENCHMARKS.md). ML-DSA
 * (`MlDsaPoly.mulMont`: its NTTs and pointwise products, in key generation, signing and
 * verification) is the only caller; ML-KEM reduces its int16 products with its own `Int`
 * Montgomery step and does not come here. [montgomeryMul32] stays for the tests, which hold
 * this form to it.
 *
 * Exact for every [Int] a and b when 0 < m < 2^23 (ML-DSA's q = 8380417 is), not only in the
 * Montgomery domain |a * b| < m * 2^31: it equals the reference's 64-bit expression bit for bit.
 * Inside `js()` the operands are doubles and every operation rounds to nearest:
 * - t is exact: `Math.imul` is the low 32 bits of the product whatever its size, so a * b - t * m
 *   is r * 2^32 exactly for an integer r with |r| <= (2^62 + 2^31 * m) / 2^32 < 2^30 + 2^22.
 * - |a * b| <= 2^62, so its double is off by at most half an ulp, 2^9; |t * m| < 2^54, off by at
 *   most 1; their difference is below 2^63, off by at most 2^9 more. In all, the double of
 *   a * b - t * m is within 2^10 + 1 of r * 2^32.
 * - Scaling by 2^-32 is exact (a power of two, and every value here is zero or an integer
 *   before it, so at least 2^-32 after it: never subnormal). That leaves r + e with |e| < 2^-21.
 * - Adding 1.5 * 2^52 lands in [2^52, 2^53), where doubles are the integers, so round to nearest
 *   gives 1.5 * 2^52 + r exactly (|e| < 1/2); subtracting 1.5 * 2^52 is exact (Sterbenz) and
 *   leaves r, which `| 0` keeps, being an integer in [Int] range.
 * JavaScript never contracts a * b - t * m into a fused multiply-add: each operation rounds.
 *
 * Constant time: no branch and no table. The doubles are normal or zero throughout (above), so no
 * operand takes a CPU's slow subnormal path, and the result is always in [Int] range, so V8's
 * `| 0` (a truncating conversion, cvttsd2si on x86-64, fcvtzs on ARM64) never takes its
 * out-of-range path. Double multiply, add and subtract (mulsd, addsd, subsd; fmul, fadd, fsub)
 * run in time independent of their normal operands on x86-64 and ARM64. V8 picks the machine
 * form of `a * b` from type feedback; ML-DSA's products leave the small-integer range on the
 * first NTT, so that feedback is for doubles, not for an integer multiply that checks for
 * overflow. This is the one place in the library where secret values go through floating point;
 * AGENTS.md's constant-time rules name it.
 */
internal actual fun montgomeryMul(
    a: Int,
    b: Int,
    m: Int,
    mInv: Int,
): Int {
    val t = a * b * mInv
    return js("(((a * b - t * m) * 2.3283064365386963e-10 + 6755399441055744.0) - 6755399441055744.0) | 0").unsafeCast<Int>()
}
