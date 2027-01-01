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

import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * [EcCurve]'s formulas add and subtract field elements without carrying, as [P384Field28] does, and
 * reduce them only where needed. This runs the formulas over sizes in place of elements, to show
 * that no limb and no product overflows, whatever the points.
 */
class EcFormulaBoundsTest {
    /**
     * An "element" is how large a [P384Field28] one can be: its limbs in -a[0]·2^28..a[1]·2^28, and its
     * value in -a[2]·p/1000..a[3]·p/1000.
     */
    private object Sizes : EcField<LongArray> {
        var products = 0

        override val size = 48
        override val one get() = reduced()
        override val modulus = ByteArray(48)

        fun reduced() = longArrayOf(0, 1, 1, 1001)

        /** A product is less than p above |a·b| / R, R being above 255p. */
        private fun product(
            out: LongArray,
            a: LongArray,
            b: LongArray,
        ) {
            val limbs = maxOf(a[0], a[1]) * maxOf(b[0], b[1])
            assertTrue(limbs <= 9, "limbs of ${a.toList()} times ${b.toList()}")
            val value = maxOf(a[2], a[3]) * maxOf(b[2], b[3]) / (255 * 1000) + 1
            assertTrue(value < 1000, "the value of ${a.toList()} times ${b.toList()}")
            longArrayOf(0, 1, value, 1000 + value).copyInto(out)
            products++
        }

        private fun sum(
            out: LongArray,
            sizes: LongArray,
        ) {
            assertTrue(sizes[0] <= 7 && sizes[1] <= 7, "limbs ${sizes.toList()} in an Int")
            sizes.copyInto(out)
        }

        override fun mul(
            out: LongArray,
            a: LongArray,
            b: LongArray,
        ) = product(out, a, b)

        override fun sqr(
            out: LongArray,
            a: LongArray,
        ) = product(out, a, a)

        override fun add(
            out: LongArray,
            a: LongArray,
            b: LongArray,
        ) = sum(out, LongArray(4) { a[it] + b[it] })

        override fun sub(
            out: LongArray,
            a: LongArray,
            b: LongArray,
        ) = sum(out, LongArray(4) { a[it] + b[it xor 1] })

        override fun reduce(a: LongArray) {
            reduced().copyInto(a)
        }

        override fun isZero(a: LongArray): Int = 0

        override fun setOneIf(
            a: LongArray,
            mask: Int,
        ) = Unit

        override fun zero() = LongArray(4)

        override fun copy(
            out: LongArray,
            to: Int,
            source: LongArray,
            from: Int,
        ) {
            source.copyInto(out)
        }

        override fun wipe(a: LongArray) = Unit

        override fun table(count: Int) = error("no tables here")

        override fun select(
            out: LongArray,
            table: LongArray,
            index: Int,
        ) = error("no tables here")

        override fun negateIf(
            a: LongArray,
            mask: Int,
        ) = error("no secrets here")

        override fun freeze(a: LongArray) = error("no values here")

        override fun toMontgomery(
            out: LongArray,
            a: LongArray,
        ) = error("no values here")

        override fun fromMontgomery(
            out: LongArray,
            a: LongArray,
        ) = error("no values here")

        override fun invert(
            out: LongArray,
            a: LongArray,
        ) = error("no values here")

        override fun fromBytes(
            bytes: ByteArray,
            offset: Int,
        ) = error("no values here")

        override fun toBytes(
            a: LongArray,
            out: ByteArray,
            offset: Int,
        ) = error("no values here")
    }

    @Test
    fun nothingOverflowsInTheFormulas() {
        val curve = EcCurve("sizes", Sizes, Sizes.reduced(), Sizes.reduced(), Sizes.reduced(), "00".repeat(48))

        fun point() = EcPoint(Sizes, Sizes.reduced(), Sizes.reduced(), Sizes.reduced())
        // A table entry with its Y negated or not.
        val entry = EcPoint(Sizes, Sizes.reduced(), longArrayOf(1, 1, 1001, 1001), Sizes.reduced())
        // What comes out goes in again, often enough that a size that grew with every round would fail.
        var q = point()
        repeat(100) { round ->
            curve.add(q, q, entry)
            if (round % 3 == 0) curve.double(q, q, 1 + round % 7)
            if (round % 5 == 0) curve.add(q, q, q)
        }
        curve.double(q, q, 1000)
        curve.add(q, entry, q)
        curve.isOnCurve(Sizes.reduced(), Sizes.reduced())
        assertTrue(Sizes.products > 1000)

        // The cost the formulas are chosen for: 14 products an addition, 8 a doubling and 5 around a run.
        q = point()
        Sizes.products = 0
        curve.add(q, q, entry)
        assertTrue(Sizes.products == 14)
        Sizes.products = 0
        curve.double(q, q, 5)
        assertTrue(Sizes.products == 5 * 8 + 5, "${Sizes.products}")
    }
}
