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
package com.vitorpamplona.crypto.sha3

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * [Keccak32] against [Keccak64], the reference: the permutation on random states and the sponge
 * on random inputs, cut into random pieces. Runs on every portable target (Linux, JS, Wasm),
 * whichever of the two its [Keccak] is.
 */
class Keccak32Test {
    private fun interleave(lanes: LongArray): IntArray {
        val s = IntArray(50)
        for (i in 0 until 25) {
            val l = Keccak32.unshuffle(lanes[i].toInt())
            val h = Keccak32.unshuffle((lanes[i] ushr 32).toInt())
            s[2 * i] = (l and 0xFFFF) or (h shl 16)
            s[2 * i + 1] = (l ushr 16) or (h and -0x10000)
        }
        return s
    }

    private fun deinterleave(s: IntArray): LongArray =
        LongArray(25) { i ->
            val lo = Keccak32.shuffle((s[2 * i] and 0xFFFF) or (s[2 * i + 1] shl 16))
            val hi = Keccak32.shuffle((s[2 * i] ushr 16) or (s[2 * i + 1] and -0x10000))
            (hi.toLong() shl 32) or (lo.toLong() and 0xFFFFFFFFL)
        }

    @Test
    fun shuffleInvertsUnshuffle() {
        val random = Random(7)
        repeat(10_000) {
            val x = random.nextInt()
            assertEquals(x, Keccak32.shuffle(Keccak32.unshuffle(x)))
            assertEquals(x, Keccak32.unshuffle(Keccak32.shuffle(x)))
        }
        // Bit 2j goes to bit j, bit 2j + 1 to bit 16 + j.
        for (j in 0 until 16) {
            assertEquals(1 shl j, Keccak32.unshuffle(1 shl (2 * j)))
            assertEquals(1 shl (16 + j), Keccak32.unshuffle(1 shl (2 * j + 1)))
        }
    }

    @Test
    fun permutationMatchesTheLongLanes() {
        val random = Random(1600)
        repeat(2_000) {
            val lanes = LongArray(25) { random.nextLong() }
            val s = interleave(lanes)
            Keccak64.keccakF(lanes)
            Keccak32.keccakF(s)
            assertContentEquals(lanes, deinterleave(s))
        }
    }

    @Test
    fun permutationMatchesOverALongChain() {
        // The zero state, permuted 5000 times: every round constant and rotation, many times over.
        val lanes = LongArray(25)
        val s = IntArray(50)
        repeat(5_000) {
            Keccak64.keccakF(lanes)
            Keccak32.keccakF(s)
        }
        assertContentEquals(lanes, deinterleave(s))
    }

    @Test
    fun spongeMatchesTheLongLanes() {
        val random = Random(202)
        val params = listOf(SHA3_256_RATE to SHA3_SUFFIX, SHA3_512_RATE to SHA3_SUFFIX, SHAKE128_RATE to SHAKE_SUFFIX, SHAKE256_RATE to SHAKE_SUFFIX)
        repeat(400) { n ->
            val (rate, suffix) = params[n % params.size]
            val data = random.nextBytes(random.nextInt(0, 3 * rate + 9))
            val a = Keccak64(rate, suffix)
            val b = Keccak32(rate, suffix)
            // The same random cuts for both: single bytes, short and long pieces.
            var i = 0
            while (i < data.size) {
                when (random.nextInt(3)) {
                    0 -> {
                        a.absorb(data[i].toInt())
                        b.absorb(data[i].toInt())
                        i++
                    }

                    else -> {
                        val end = minOf(data.size, i + random.nextInt(0, 2 * rate))
                        a.absorb(data, i, end)
                        b.absorb(data, i, end)
                        i = end
                    }
                }
            }
            val outLength = random.nextInt(0, 3 * rate + 9)
            val outA = ByteArray(outLength)
            val outB = ByteArray(outLength)
            var o = 0
            while (o < outLength) {
                val end = minOf(outLength, o + random.nextInt(0, rate + 17))
                a.squeeze(outA, o, end)
                b.squeeze(outB, o, end)
                o = end
            }
            assertContentEquals(outA, outB, "rate $rate, ${data.size} bytes in, $outLength out")
        }
    }

    @Test
    fun resetZeroesTheState() {
        val b = Keccak32(SHAKE256_RATE, SHAKE_SUFFIX)
        b.absorb(ByteArray(200) { it.toByte() })
        b.squeeze(10)
        b.reset()
        assertContentEquals(Keccak64(SHAKE256_RATE, SHAKE_SUFFIX).squeeze(64), b.squeeze(64))
    }
}
