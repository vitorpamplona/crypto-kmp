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

import com.vitorpamplona.crypto.mulHiUnsigned

/**
 * [Argon2Memory] on one `IntArray`, the `actual` for Kotlin/JS: word i of a block is its low half
 * at 2i and its high half at 2i + 1. On JS an `Int` is a JS number and an `IntArray` a typed
 * array, while each `Long` of [Argon2Memory64] is an object, in the memory as well as in the
 * arithmetic.
 *
 * Constant time as [Argon2Memory64] is: `Math.imul` products, additions with the carry worked out
 * from the top bits, XORs and shifts by constants, with no branch on the values. A test checks
 * the two against each other on random blocks.
 */
internal class Argon2Memory32(
    blocks: Int,
) {
    private val words = IntArray(blocks * INTS)
    private val z = IntArray(INTS)

    fun load(
        block: Int,
        bytes: ByteArray,
    ) {
        val at = block * INTS
        for (i in 0 until INTS) {
            val b = i shl 2
            words[at + i] = (bytes[b].toInt() and 0xFF) or
                ((bytes[b + 1].toInt() and 0xFF) shl 8) or
                ((bytes[b + 2].toInt() and 0xFF) shl 16) or
                (bytes[b + 3].toInt() shl 24)
        }
    }

    fun store(
        block: Int,
        out: ByteArray,
    ) {
        val at = block * INTS
        for (i in 0 until INTS * 4) out[i] = (words[at + (i ushr 2)] ushr ((i and 3) shl 3)).toByte()
    }

    fun low(
        block: Int,
        index: Int,
    ): Int = words[block * INTS + 2 * index]

    fun high(
        block: Int,
        index: Int,
    ): Int = words[block * INTS + 2 * index + 1]

    fun set(
        block: Int,
        index: Int,
        value: Int,
    ) {
        words[block * INTS + 2 * index] = value
        words[block * INTS + 2 * index + 1] = 0
    }

    fun compress(
        x: Int,
        y: Int,
        out: Int,
        accumulate: Boolean,
    ) {
        val m = words
        val z = z
        val xAt = x * INTS
        val yAt = y * INTS
        val outAt = out * INTS
        for (i in 0 until INTS) z[i] = m[xAt + i] xor m[yAt + i]
        // Z is an 8x8 matrix of 16-byte registers: P on each row, then on each column.
        for (i in 0 until 8) permute(z, 32 * i, 4)
        for (i in 0 until 8) permute(z, 4 * i, 32)
        // Z xor R, R being X xor Y again: word by word, so out may be x or y.
        if (accumulate) {
            for (i in 0 until INTS) m[outAt + i] = m[outAt + i] xor z[i] xor m[xAt + i] xor m[yAt + i]
        } else {
            for (i in 0 until INTS) m[outAt + i] = z[i] xor m[xAt + i] xor m[yAt + i]
        }
    }

    fun xor(
        target: Int,
        source: Int,
    ) {
        val to = target * INTS
        val from = source * INTS
        for (i in 0 until INTS) words[to + i] = words[to + i] xor words[from + i]
    }

    fun wipe() {
        words.fill(0)
        z.fill(0)
    }

    companion object {
        private const val INTS = 256

        /**
         * RFC 9106 §3.6's P on the eight 16-byte registers of [z] that start at [base] and lie
         * [step] `Int`s apart.
         */
        private fun permute(
            z: IntArray,
            base: Int,
            step: Int,
        ) {
            val v00 = base
            val v01 = base + 2
            val v02 = base + step
            val v03 = base + step + 2
            val v04 = base + 2 * step
            val v05 = base + 2 * step + 2
            val v06 = base + 3 * step
            val v07 = base + 3 * step + 2
            val v08 = base + 4 * step
            val v09 = base + 4 * step + 2
            val v10 = base + 5 * step
            val v11 = base + 5 * step + 2
            val v12 = base + 6 * step
            val v13 = base + 6 * step + 2
            val v14 = base + 7 * step
            val v15 = base + 7 * step + 2
            mix(z, v00, v04, v08, v12)
            mix(z, v01, v05, v09, v13)
            mix(z, v02, v06, v10, v14)
            mix(z, v03, v07, v11, v15)
            mix(z, v00, v05, v10, v15)
            mix(z, v01, v06, v11, v12)
            mix(z, v02, v07, v08, v13)
            mix(z, v03, v04, v09, v14)
        }

        /** The carry out of bit 31 of a + b = [sum]. */
        @Suppress("NOTHING_TO_INLINE")
        private inline fun carry(
            a: Int,
            b: Int,
            sum: Int,
        ): Int = ((a and b) or ((a or b) and sum.inv())) ushr 31

        /** §3.6's GB on the words of [z] whose low halves are at [a], [b], [c] and [d]. */
        private fun mix(
            z: IntArray,
            a: Int,
            b: Int,
            c: Int,
            d: Int,
        ) {
            var al = z[a]
            var ah = z[a + 1]
            var bl = z[b]
            var bh = z[b + 1]
            var cl = z[c]
            var ch = z[c + 1]
            var dl = z[d]
            var dh = z[d + 1]
            // The 64-bit product low32 * low32, its double, a partial sum's low half and a rotation's input.
            var pl: Int
            var ph: Int
            var sum: Int
            var tl: Int
            var th: Int

            // a = a + b + 2 * low32(a) * low32(b)
            pl = al * bl
            ph = (mulHiUnsigned(al, bl) shl 1) or (pl ushr 31)
            pl = pl shl 1
            sum = al + bl
            ah = ah + bh + carry(al, bl, sum) + ph
            al = sum + pl
            ah += carry(sum, pl, al)
            // d = (d xor a) rotated right by 32
            tl = dl xor al
            th = dh xor ah
            dl = th
            dh = tl

            // c = c + d + 2 * low32(c) * low32(d)
            pl = cl * dl
            ph = (mulHiUnsigned(cl, dl) shl 1) or (pl ushr 31)
            pl = pl shl 1
            sum = cl + dl
            ch = ch + dh + carry(cl, dl, sum) + ph
            cl = sum + pl
            ch += carry(sum, pl, cl)
            // b = (b xor c) rotated right by 24
            tl = bl xor cl
            th = bh xor ch
            bl = (tl ushr 24) or (th shl 8)
            bh = (th ushr 24) or (tl shl 8)

            // a = a + b + 2 * low32(a) * low32(b)
            pl = al * bl
            ph = (mulHiUnsigned(al, bl) shl 1) or (pl ushr 31)
            pl = pl shl 1
            sum = al + bl
            ah = ah + bh + carry(al, bl, sum) + ph
            al = sum + pl
            ah += carry(sum, pl, al)
            // d = (d xor a) rotated right by 16
            tl = dl xor al
            th = dh xor ah
            dl = (tl ushr 16) or (th shl 16)
            dh = (th ushr 16) or (tl shl 16)

            // c = c + d + 2 * low32(c) * low32(d)
            pl = cl * dl
            ph = (mulHiUnsigned(cl, dl) shl 1) or (pl ushr 31)
            pl = pl shl 1
            sum = cl + dl
            ch = ch + dh + carry(cl, dl, sum) + ph
            cl = sum + pl
            ch += carry(sum, pl, cl)
            // b = (b xor c) rotated right by 63
            tl = bl xor cl
            th = bh xor ch
            bl = (tl shl 1) or (th ushr 31)
            bh = (th shl 1) or (tl ushr 31)

            z[a] = al
            z[a + 1] = ah
            z[b] = bl
            z[b + 1] = bh
            z[c] = cl
            z[c + 1] = ch
            z[d] = dl
            z[d + 1] = dh
        }
    }
}
