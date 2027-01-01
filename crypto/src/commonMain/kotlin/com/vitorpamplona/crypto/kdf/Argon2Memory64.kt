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

import com.vitorpamplona.crypto.mul64
import com.vitorpamplona.crypto.sha3.Keccak64

/**
 * [Argon2Memory] on one `LongArray`, the `actual` on every target with 64-bit integers (JVM,
 * Android, Apple, Linux, Wasm).
 *
 * G is additions, XORs, rotations by constants and 32x32-bit products through [mul64], the same
 * steps for every value. Which blocks it works on is the caller's, see [Argon2id].
 */
internal class Argon2Memory64(
    blocks: Int,
) {
    private val words = LongArray(blocks * WORDS)
    private val z = LongArray(WORDS)

    fun load(
        block: Int,
        bytes: ByteArray,
    ) {
        val at = block * WORDS
        for (i in 0 until WORDS) words[at + i] = Keccak64.readLongLe(bytes, i shl 3)
    }

    fun store(
        block: Int,
        out: ByteArray,
    ) {
        val at = block * WORDS
        for (i in 0 until WORDS * 8) out[i] = (words[at + (i ushr 3)] ushr ((i and 7) shl 3)).toByte()
    }

    fun low(
        block: Int,
        index: Int,
    ): Int = words[block * WORDS + index].toInt()

    fun high(
        block: Int,
        index: Int,
    ): Int = (words[block * WORDS + index] ushr 32).toInt()

    fun set(
        block: Int,
        index: Int,
        value: Int,
    ) {
        words[block * WORDS + index] = value.toLong()
    }

    fun compress(
        x: Int,
        y: Int,
        out: Int,
        accumulate: Boolean,
    ) {
        val m = words
        val z = z
        val xAt = x * WORDS
        val yAt = y * WORDS
        val outAt = out * WORDS
        for (i in 0 until WORDS) z[i] = m[xAt + i] xor m[yAt + i]
        // Z is an 8x8 matrix of 16-byte registers: P on each row, then on each column.
        for (i in 0 until 8) permute(z, 16 * i, 2)
        for (i in 0 until 8) permute(z, 2 * i, 16)
        // Z xor R, R being X xor Y again: word by word, so out may be x or y.
        if (accumulate) {
            for (i in 0 until WORDS) m[outAt + i] = m[outAt + i] xor z[i] xor m[xAt + i] xor m[yAt + i]
        } else {
            for (i in 0 until WORDS) m[outAt + i] = z[i] xor m[xAt + i] xor m[yAt + i]
        }
    }

    fun xor(
        target: Int,
        source: Int,
    ) {
        val to = target * WORDS
        val from = source * WORDS
        for (i in 0 until WORDS) words[to + i] = words[to + i] xor words[from + i]
    }

    fun wipe() {
        words.fill(0)
        z.fill(0)
    }

    companion object {
        private const val WORDS = 128
        private const val LOW = 0xFFFFFFFFL

        /**
         * RFC 9106 §3.6's P on the eight 16-byte registers of [z] that start at [base] and lie
         * [step] words apart: BLAKE2b's round, unrolled, with each a + b made
         * a + b + 2 * low32(a) * low32(b).
         */
        private fun permute(
            z: LongArray,
            base: Int,
            step: Int,
        ) {
            var v00 = z[base]
            var v01 = z[base + 1]
            var v02 = z[base + step]
            var v03 = z[base + step + 1]
            var v04 = z[base + 2 * step]
            var v05 = z[base + 2 * step + 1]
            var v06 = z[base + 3 * step]
            var v07 = z[base + 3 * step + 1]
            var v08 = z[base + 4 * step]
            var v09 = z[base + 4 * step + 1]
            var v10 = z[base + 5 * step]
            var v11 = z[base + 5 * step + 1]
            var v12 = z[base + 6 * step]
            var v13 = z[base + 6 * step + 1]
            var v14 = z[base + 7 * step]
            var v15 = z[base + 7 * step + 1]

            v00 = v00 + v04 + (mul64(v00 and LOW, v04 and LOW) shl 1)
            v12 = (v12 xor v00).rotateRight(32)
            v08 = v08 + v12 + (mul64(v08 and LOW, v12 and LOW) shl 1)
            v04 = (v04 xor v08).rotateRight(24)
            v00 = v00 + v04 + (mul64(v00 and LOW, v04 and LOW) shl 1)
            v12 = (v12 xor v00).rotateRight(16)
            v08 = v08 + v12 + (mul64(v08 and LOW, v12 and LOW) shl 1)
            v04 = (v04 xor v08).rotateRight(63)

            v01 = v01 + v05 + (mul64(v01 and LOW, v05 and LOW) shl 1)
            v13 = (v13 xor v01).rotateRight(32)
            v09 = v09 + v13 + (mul64(v09 and LOW, v13 and LOW) shl 1)
            v05 = (v05 xor v09).rotateRight(24)
            v01 = v01 + v05 + (mul64(v01 and LOW, v05 and LOW) shl 1)
            v13 = (v13 xor v01).rotateRight(16)
            v09 = v09 + v13 + (mul64(v09 and LOW, v13 and LOW) shl 1)
            v05 = (v05 xor v09).rotateRight(63)

            v02 = v02 + v06 + (mul64(v02 and LOW, v06 and LOW) shl 1)
            v14 = (v14 xor v02).rotateRight(32)
            v10 = v10 + v14 + (mul64(v10 and LOW, v14 and LOW) shl 1)
            v06 = (v06 xor v10).rotateRight(24)
            v02 = v02 + v06 + (mul64(v02 and LOW, v06 and LOW) shl 1)
            v14 = (v14 xor v02).rotateRight(16)
            v10 = v10 + v14 + (mul64(v10 and LOW, v14 and LOW) shl 1)
            v06 = (v06 xor v10).rotateRight(63)

            v03 = v03 + v07 + (mul64(v03 and LOW, v07 and LOW) shl 1)
            v15 = (v15 xor v03).rotateRight(32)
            v11 = v11 + v15 + (mul64(v11 and LOW, v15 and LOW) shl 1)
            v07 = (v07 xor v11).rotateRight(24)
            v03 = v03 + v07 + (mul64(v03 and LOW, v07 and LOW) shl 1)
            v15 = (v15 xor v03).rotateRight(16)
            v11 = v11 + v15 + (mul64(v11 and LOW, v15 and LOW) shl 1)
            v07 = (v07 xor v11).rotateRight(63)

            v00 = v00 + v05 + (mul64(v00 and LOW, v05 and LOW) shl 1)
            v15 = (v15 xor v00).rotateRight(32)
            v10 = v10 + v15 + (mul64(v10 and LOW, v15 and LOW) shl 1)
            v05 = (v05 xor v10).rotateRight(24)
            v00 = v00 + v05 + (mul64(v00 and LOW, v05 and LOW) shl 1)
            v15 = (v15 xor v00).rotateRight(16)
            v10 = v10 + v15 + (mul64(v10 and LOW, v15 and LOW) shl 1)
            v05 = (v05 xor v10).rotateRight(63)

            v01 = v01 + v06 + (mul64(v01 and LOW, v06 and LOW) shl 1)
            v12 = (v12 xor v01).rotateRight(32)
            v11 = v11 + v12 + (mul64(v11 and LOW, v12 and LOW) shl 1)
            v06 = (v06 xor v11).rotateRight(24)
            v01 = v01 + v06 + (mul64(v01 and LOW, v06 and LOW) shl 1)
            v12 = (v12 xor v01).rotateRight(16)
            v11 = v11 + v12 + (mul64(v11 and LOW, v12 and LOW) shl 1)
            v06 = (v06 xor v11).rotateRight(63)

            v02 = v02 + v07 + (mul64(v02 and LOW, v07 and LOW) shl 1)
            v13 = (v13 xor v02).rotateRight(32)
            v08 = v08 + v13 + (mul64(v08 and LOW, v13 and LOW) shl 1)
            v07 = (v07 xor v08).rotateRight(24)
            v02 = v02 + v07 + (mul64(v02 and LOW, v07 and LOW) shl 1)
            v13 = (v13 xor v02).rotateRight(16)
            v08 = v08 + v13 + (mul64(v08 and LOW, v13 and LOW) shl 1)
            v07 = (v07 xor v08).rotateRight(63)

            v03 = v03 + v04 + (mul64(v03 and LOW, v04 and LOW) shl 1)
            v14 = (v14 xor v03).rotateRight(32)
            v09 = v09 + v14 + (mul64(v09 and LOW, v14 and LOW) shl 1)
            v04 = (v04 xor v09).rotateRight(24)
            v03 = v03 + v04 + (mul64(v03 and LOW, v04 and LOW) shl 1)
            v14 = (v14 xor v03).rotateRight(16)
            v09 = v09 + v14 + (mul64(v09 and LOW, v14 and LOW) shl 1)
            v04 = (v04 xor v09).rotateRight(63)

            z[base] = v00
            z[base + 1] = v01
            z[base + step] = v02
            z[base + step + 1] = v03
            z[base + 2 * step] = v04
            z[base + 2 * step + 1] = v05
            z[base + 3 * step] = v06
            z[base + 3 * step + 1] = v07
            z[base + 4 * step] = v08
            z[base + 4 * step + 1] = v09
            z[base + 5 * step] = v10
            z[base + 5 * step + 1] = v11
            z[base + 6 * step] = v12
            z[base + 6 * step + 1] = v13
            z[base + 7 * step] = v14
            z[base + 7 * step + 1] = v15
        }
    }
}
