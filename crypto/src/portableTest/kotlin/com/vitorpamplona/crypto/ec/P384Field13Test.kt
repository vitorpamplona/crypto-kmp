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

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Kotlin/JS's P-384 field against the 28-bit one, which P384JcaTest holds to BigInteger. */
class P384Field13Test {
    private val p = P384Field28.modulus

    /** p - 2^bit, 2^bit and 2^bit - 1 around the limbs' ends, 0, and random values. */
    private val values: List<ByteArray> =
        buildList {
            add(ByteArray(48))
            for (bit in listOf(0, 1, 12, 13, 25, 26, 32, 96, 128, 129, 376, 377, 383)) {
                val power = ByteArray(48).also { it[47 - bit / 8] = (1 shl (bit % 8)).toByte() }
                add(power)
                add(minus(power, ByteArray(48).also { it[47] = 1 }))
                add(minus(p, power))
            }
            val random = Random(13)
            repeat(12) { add(random.nextBytes(48).also { it[0] = (it[0].toInt() and 0x7f).toByte() }) }
        }

    private fun minus(
        a: ByteArray,
        b: ByteArray,
    ): ByteArray {
        val out = ByteArray(48)
        var borrow = 0
        for (i in 47 downTo 0) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF) - borrow
            out[i] = d.toByte()
            borrow = (d shr 8) and 1
        }
        return out
    }

    /** What [operation] gives for [a] and [b] in [field], in and out of its Montgomery domain. */
    private fun run(
        field: EcField<IntArray>,
        a: ByteArray,
        b: ByteArray,
        operation: EcField<IntArray>.(IntArray, IntArray, IntArray) -> Unit,
    ): ByteArray {
        val fa = field.fromBytes(a, 0).also { field.toMontgomery(it, it) }
        val fb = field.fromBytes(b, 0).also { field.toMontgomery(it, it) }
        val out = field.zero()
        field.operation(out, fa, fb)
        field.fromMontgomery(out, out)
        return ByteArray(48).also { field.toBytes(out, it, 0) }
    }

    private fun same(
        a: ByteArray,
        b: ByteArray,
        operation: EcField<IntArray>.(IntArray, IntArray, IntArray) -> Unit,
    ) = assertContentEquals(run(P384Field28, a, b, operation), run(P384Field13, a, b, operation))

    @Test
    fun sameArithmeticAsTheOtherLimbs() {
        for (a in values) {
            same(a, a) { out, x, _ -> sqr(out, x) }
            same(a, a) { out, x, _ -> invert(out, x) }
            for (b in values) {
                same(a, b) { out, x, y -> mul(out, x, y) }
                same(a, b) { out, x, y -> add(out, x, y) }
                same(a, b) { out, x, y -> sub(out, x, y) }
                same(a, b) { out, x, y ->
                    // A negated operand has negative limbs.
                    negateIf(x, -1)
                    mul(out, x, y)
                }
            }
            assertContentEquals(if (a.all { it.toInt() == 0 }) byteArrayOf(1) else byteArrayOf(0), byteArrayOf(P384Field13.isZero(P384Field13.fromBytes(a, 0)).toByte()))
        }
    }

    /** All limbs as large as a reduced element's get, both signs: every column at its largest must still fit an Int. */
    @Test
    fun theLargestColumnsFit() {
        val largest = IntArray(30) { if (it == 29) 255 else 0x1FFF }
        val product = P384Field13.zero()
        val square = P384Field13.zero()
        P384Field13.mul(product, largest, largest)
        P384Field13.sqr(square, largest)
        assertContentEquals(product, square)
        assertTrue(product.dropLast(1).all { it in 0..0x1FFF })
        // (-a)·a = -(a·a), which an overflow in either would break.
        val negated = largest.copyOf().also { P384Field13.negateIf(it, -1) }
        P384Field13.mul(negated, negated, largest)
        P384Field13.add(negated, negated, product)
        assertEquals(1, P384Field13.isZero(negated))
        // And the same value with small limbs, through its encoding, gives the same product.
        val bytes = ByteArray(48).also { P384Field13.toBytes(largest.copyOf(), it, 0) }
        val small = P384Field13.fromBytes(bytes, 0)
        P384Field13.mul(small, small, small)
        P384Field13.sub(small, small, product)
        assertEquals(1, P384Field13.isZero(small))
    }
}
