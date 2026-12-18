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

// One machine multiply, which takes the same time for every operand.
@Suppress("NOTHING_TO_INLINE")
internal actual inline fun mul64(
    a: Long,
    b: Long,
): Long = a * b

// One sign-extending machine instruction, which takes the same time for every value.
@Suppress("NOTHING_TO_INLINE")
internal actual inline fun widen(x: Int): Long = x.toLong()

// Two sign extensions and one machine multiply, the same time for every operand.
@Suppress("NOTHING_TO_INLINE")
internal actual inline fun mulHi(
    a: Int,
    b: Int,
): Int = ((a.toLong() * b.toLong()) shr 32).toInt()

// The reference's form: two machine multiplies on 64-bit words, the same time for every operand.
@Suppress("NOTHING_TO_INLINE")
internal actual inline fun montgomeryMul(
    a: Int,
    b: Int,
    m: Int,
    mInv: Int,
): Int {
    val p = a.toLong() * b.toLong()
    val t = p.toInt() * mInv
    return ((p - t.toLong() * m.toLong()) ushr 32).toInt()
}
