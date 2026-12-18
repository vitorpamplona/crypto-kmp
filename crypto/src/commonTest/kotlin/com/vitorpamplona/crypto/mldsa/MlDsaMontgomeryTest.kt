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
package com.vitorpamplona.crypto.mldsa

import com.vitorpamplona.crypto.montgomeryMul32
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [MlDsaPoly.mulMont] (this target's montgomeryMul: the 64-bit product off Kotlin/JS, float64
 * arithmetic on it) and [montgomeryMul32] (the 32-bit pieces, here on every target) against the
 * reference's montgomery_reduce on the 64-bit product (`Long`s, which Kotlin/JS emulates exactly):
 * over its domain |a * b| < q * 2^31, edge values and random ones, and over every `Int` pair,
 * where both forms still equal the 64-bit expression. Then the NTT and inverse NTT against the
 * same loops on the reference product.
 */
class MlDsaMontgomeryTest {
    private val q = MlDsaPoly.Q
    private val qinv = 58728449

    private fun reference(
        a: Int,
        b: Int,
    ): Int {
        val p = a.toLong() * b.toLong()
        val t = p.toInt() * qinv
        return ((p - t.toLong() * q) shr 32).toInt()
    }

    private fun inDomain(
        a: Int,
        b: Int,
    ): Boolean {
        val p = a.toLong() * b.toLong()
        val bound = q.toLong() shl 31
        return p < bound && p > -bound
    }

    /** Outside the domain the result is not a Montgomery product, but both forms equal the expression. */
    private fun checkAnyInts(
        a: Int,
        b: Int,
    ) {
        val expected = reference(a, b)
        assertEquals(expected, MlDsaPoly.mulMont(a, b), "mulMont($a, $b)")
        assertEquals(expected, montgomeryMul32(a, b, q, qinv), "montgomeryMul32($a, $b)")
    }

    private fun check(
        a: Int,
        b: Int,
    ) {
        if (!inDomain(a, b)) return
        val r = MlDsaPoly.mulMont(a, b)
        assertEquals(reference(a, b), r, "mulMont($a, $b)")
        assertEquals(r, montgomeryMul32(a, b, q, qinv), "montgomeryMul32($a, $b)")
        assertTrue(r > -q && r < q, "mulMont($a, $b) = $r outside (-q, q)")
    }

    @Test
    fun edgeValues() {
        val edges = mutableListOf(0, 1, 2, q - 1, q, q + 1, q / 2, q / 2 + 1, 41978, 0x7FFF, 0x8000, 0xFFFF, 0x10000)
        for (k in 2..16) edges += k * q
        for (s in 17 until 31) {
            edges += 1 shl s
            edges += (1 shl s) - 1
        }
        edges += Int.MAX_VALUE
        val all = edges.flatMap { listOf(it, -it) }.distinct()
        for (a in all) for (b in all) check(a, b)
        // Products at the edge of the domain.
        val bound = (q.toLong() shl 31) - 1
        for (a in listOf(q, 9 * q, 1 shl 20, 1 shl 23, (1 shl 31) - 1)) {
            val b = (bound / a).toInt()
            for (sa in listOf(a, -a)) for (sb in listOf(b, -b, b - 1, -b + 1)) check(sa, sb)
        }
    }

    @Test
    fun zetasTimesCoefficients() {
        // The NTT's products: every zeta against coefficients up to 9q in magnitude.
        val random = Random(204)
        for (z in MlDsaPoly.ZETAS) {
            repeat(200) { check(z, random.nextInt(-9 * q, 9 * q + 1)) }
            check(z, 9 * q)
            check(z, -9 * q)
        }
    }

    @Test
    fun randomValues() {
        val random = Random(0x6d6f6e74)
        repeat(200_000) {
            check(random.nextInt(-q, q), random.nextInt(-q, q))
            check(random.nextInt(-(1 shl 26), 1 shl 26), random.nextInt(-(1 shl 26), 1 shl 26))
            check(random.nextInt(), random.nextInt(-256, 257))
        }
    }

    @Test
    fun everyIntPair() {
        val random = Random(0x66756c6c)
        repeat(200_000) { checkAnyInts(random.nextInt(), random.nextInt()) }
        // The extremes: products up to 2^62, t * m at its largest, and their signs.
        val edges = listOf(0, 1, -1, 2, -2, q, -q, Int.MAX_VALUE, Int.MIN_VALUE, Int.MAX_VALUE - 1, Int.MIN_VALUE + 1, 1 shl 30, -(1 shl 30), 0x7FFF, 0x10000, -0x10000)
        for (a in edges) for (b in edges) checkAnyInts(a, b)
    }

    private fun referenceNtt(a: IntArray) {
        var k = 0
        var len = 128
        while (len > 0) {
            var start = 0
            while (start < MlDsaPoly.N) {
                val zeta = MlDsaPoly.ZETAS[++k]
                for (j in start until start + len) {
                    val t = reference(zeta, a[j + len])
                    a[j + len] = a[j] - t
                    a[j] = a[j] + t
                }
                start += 2 * len
            }
            len = len shr 1
        }
    }

    private fun referenceInvNtt(a: IntArray) {
        var k = 256
        var len = 1
        while (len < MlDsaPoly.N) {
            var start = 0
            while (start < MlDsaPoly.N) {
                val zeta = -MlDsaPoly.ZETAS[--k]
                for (j in start until start + len) {
                    val t = a[j]
                    a[j] = t + a[j + len]
                    a[j + len] = t - a[j + len]
                    a[j + len] = reference(zeta, a[j + len])
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until MlDsaPoly.N) a[j] = reference(41978, a[j])
    }

    @Test
    fun nttAndInverseMatchTheReferenceProduct() {
        // Unreduced inputs: coefficients up to 9q (the NTT's bound) and up to 2^26 (past it).
        val random = Random(0x6e7474)
        repeat(1_000) { n ->
            val bound = if (n % 2 == 0) 9 * q else 1 shl 26
            val p = IntArray(MlDsaPoly.N) { random.nextInt(-bound, bound + 1) }
            val expected = p.copyOf()
            val actual = p.copyOf()
            referenceNtt(expected)
            MlDsaPoly.ntt(actual)
            assertContentEquals(expected, actual, "ntt, polynomial $n")
            referenceInvNtt(expected)
            MlDsaPoly.invNttToMont(actual)
            assertContentEquals(expected, actual, "invNttToMont, polynomial $n")
        }
    }
}
