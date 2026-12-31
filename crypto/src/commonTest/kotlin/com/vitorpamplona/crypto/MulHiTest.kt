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

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * [mulHi], its 32-bit form [mulHi32] (the JS actual, tested here on every target) and the unsigned
 * [mulHiUnsigned] against `Long`.
 */
class MulHiTest {
    private fun reference(
        a: Int,
        b: Int,
    ): Int = ((a.toLong() * b.toLong()) shr 32).toInt()

    private fun check(
        a: Int,
        b: Int,
    ) {
        val expected = reference(a, b)
        assertEquals(expected, mulHi32(a, b), "mulHi32($a, $b)")
        assertEquals(expected, mulHi(a, b), "mulHi($a, $b)")
        val unsigned = ((a.toUInt().toULong() * b.toUInt().toULong()) shr 32).toInt()
        assertEquals(unsigned, mulHiUnsigned(a, b), "mulHiUnsigned($a, $b)")
    }

    @Test
    fun edgeValues() {
        val edges = mutableListOf(0, 1, 2, 3, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x10001, 0x7FFFFF, 0x800000, 8380417, 1290167, 3410561, 0x7FFFFFFF, Int.MIN_VALUE)
        for (s in 1 until 31) {
            edges += 1 shl s
            edges += (1 shl s) - 1
        }
        val all = edges.flatMap { listOf(it, -it, it.inv()) }.distinct()
        for (a in all) for (b in all) check(a, b)
    }

    @Test
    fun randomValues() {
        val random = Random(0x6d756c68)
        repeat(200_000) {
            check(random.nextInt(), random.nextInt())
            // Coefficient-sized operands, as ML-DSA multiplies them.
            check(random.nextInt(-(1 shl 26), 1 shl 26), random.nextInt(-(1 shl 23), 1 shl 23))
        }
    }
}
