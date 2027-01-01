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
package com.vitorpamplona.crypto.kdf

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * [Argon2Memory32] against [Argon2Memory64], the reference, on random and extreme blocks. Runs on
 * every portable target (Linux, JS, Wasm), whichever of the two its [Argon2Memory] is.
 */
class Argon2Memory32Test {
    private val a = Argon2Memory64(4)
    private val b = Argon2Memory32(4)

    private fun load(
        block: Int,
        bytes: ByteArray,
    ) {
        a.load(block, bytes)
        b.load(block, bytes)
    }

    private fun assertSame(label: String) {
        val expected = ByteArray(1024)
        val actual = ByteArray(1024)
        for (block in 0 until 4) {
            a.store(block, expected)
            b.store(block, actual)
            assertContentEquals(expected, actual, "$label, block $block")
        }
    }

    @Test
    fun compressMatchesOnRandomBlocks() {
        val random = Random(9106)
        for (block in 0 until 4) load(block, random.nextBytes(1024))
        repeat(500) { n ->
            // Any three blocks, the output on top of an input among them.
            val x = random.nextInt(4)
            val y = random.nextInt(4)
            val out = random.nextInt(4)
            val accumulate = random.nextBoolean()
            a.compress(x, y, out, accumulate)
            b.compress(x, y, out, accumulate)
            // Two equal blocks make a zero one; keep the inputs random.
            if (n % 10 == 0) load(random.nextInt(4), random.nextBytes(1024))
            assertSame("compress $n: $x, $y to $out")
        }
    }

    @Test
    fun compressMatchesOnExtremeWords() {
        // Every carry and none: words of all zeros, all ones, only the top bit, only the low one.
        val words = listOf(0L, -1L, Long.MIN_VALUE, 1L, 0xFFFFFFFFL, -0x100000000L, 0x80000000L, Long.MAX_VALUE)
        val random = Random(13)
        repeat(300) { n ->
            val fixed = if (n < words.size) words[n] else null
            val bytes = ByteArray(1024)
            for (i in 0 until 128) {
                val word = fixed ?: words[random.nextInt(words.size)]
                for (j in 0 until 8) bytes[8 * i + j] = (word ushr (8 * j)).toByte()
            }
            load(0, bytes)
            load(1, ByteArray(1024))
            a.compress(0, 1, 2, false)
            b.compress(0, 1, 2, false)
            assertSame("words $n")
        }
    }

    @Test
    fun wordsAndXorMatch() {
        val random = Random(5)
        for (block in 0 until 4) load(block, random.nextBytes(1024))
        a.xor(1, 2)
        b.xor(1, 2)
        for (value in intArrayOf(0, 1, Int.MAX_VALUE)) {
            a.set(3, value and 127, value)
            b.set(3, value and 127, value)
        }
        assertSame("set and xor")
        for (block in 0 until 4) {
            for (i in 0 until 128) {
                assertEquals(a.low(block, i), b.low(block, i))
                assertEquals(a.high(block, i), b.high(block, i))
            }
        }
        a.wipe()
        b.wipe()
        assertSame("wiped")
        assertContentEquals(ByteArray(1024), ByteArray(1024) { 1 }.also { b.store(0, it) })
    }
}
