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
package com.vitorpamplona.crypto.blake2

import com.vitorpamplona.crypto.sha3.Keccak64

/**
 * Unkeyed BLAKE2b (RFC 7693) with a [digestSize] of 1 to 64 bytes: the hash Argon2 is built on.
 * [update] with the input in any pieces, then [digestInto], which resets for the next message.
 *
 * Additions, XORs and rotations by constants on 64-bit words, with no table indexed by data, so it
 * is constant time by construction.
 */
internal class Blake2b(
    val digestSize: Int,
) {
    private val h = LongArray(8)
    private val v = LongArray(16)
    private val m = LongArray(16)
    private val buffer = ByteArray(BLOCK_SIZE)
    private var bufferLength = 0
    private var byteCount = 0L

    init {
        require(digestSize in 1..MAX_DIGEST_SIZE) { "BLAKE2b digest size must be 1 to $MAX_DIGEST_SIZE bytes, got $digestSize" }
        reset()
    }

    fun update(byte: Byte) {
        // A full buffer waits for the next byte: the last block is compressed with its own flag.
        if (bufferLength == BLOCK_SIZE) flush()
        buffer[bufferLength++] = byte
    }

    fun update(
        input: ByteArray,
        offset: Int = 0,
        length: Int = input.size - offset,
    ) {
        require(offset >= 0 && length >= 0 && length <= input.size - offset) {
            "range [$offset, $offset + $length) is outside an array of ${input.size}"
        }
        var pos = offset
        val end = offset + length
        while (pos < end) {
            if (bufferLength == BLOCK_SIZE) flush()
            val take = minOf(end - pos, BLOCK_SIZE - bufferLength)
            input.copyInto(buffer, bufferLength, pos, pos + take)
            bufferLength += take
            pos += take
        }
    }

    /** Appends [value] as four little-endian bytes, Argon2's LE32. */
    fun updateIntLe(value: Int) {
        update(value.toByte())
        update((value ushr 8).toByte())
        update((value ushr 16).toByte())
        update((value ushr 24).toByte())
    }

    /** Writes the digest into [out] at [offset] and resets, ready for a new message. */
    fun digestInto(
        out: ByteArray,
        offset: Int = 0,
    ) {
        require(offset >= 0 && digestSize <= out.size - offset) { "no room for a $digestSize-byte digest" }
        byteCount += bufferLength
        buffer.fill(0, bufferLength, BLOCK_SIZE)
        compress(last = true)
        for (i in 0 until digestSize) out[offset + i] = (h[i ushr 3] ushr ((i and 7) shl 3)).toByte()
        reset()
    }

    /** Back to the empty input, and a wipe of everything the last message left here. */
    fun reset() {
        IV.copyInto(h)
        // The parameter block: digest length, no key, fanout 1, depth 1.
        h[0] = h[0] xor (0x01010000L or digestSize.toLong())
        v.fill(0)
        m.fill(0)
        buffer.fill(0)
        bufferLength = 0
        byteCount = 0
    }

    private fun flush() {
        byteCount += BLOCK_SIZE
        compress(last = false)
        bufferLength = 0
    }

    private fun compress(last: Boolean) {
        for (i in 0 until 16) m[i] = Keccak64.readLongLe(buffer, i shl 3)
        for (i in 0 until 8) {
            v[i] = h[i]
            v[i + 8] = IV[i]
        }
        // The high word of the 128-bit byte counter stays 0: a Long counts past any input.
        v[12] = v[12] xor byteCount
        if (last) v[14] = v[14].inv()

        for (round in 0 until 12) {
            // Rounds 10 and 11 use the schedules of rounds 0 and 1.
            val s = (round % 10) shl 4
            mix(0, 4, 8, 12, m[SIGMA[s].toInt()], m[SIGMA[s + 1].toInt()])
            mix(1, 5, 9, 13, m[SIGMA[s + 2].toInt()], m[SIGMA[s + 3].toInt()])
            mix(2, 6, 10, 14, m[SIGMA[s + 4].toInt()], m[SIGMA[s + 5].toInt()])
            mix(3, 7, 11, 15, m[SIGMA[s + 6].toInt()], m[SIGMA[s + 7].toInt()])
            mix(0, 5, 10, 15, m[SIGMA[s + 8].toInt()], m[SIGMA[s + 9].toInt()])
            mix(1, 6, 11, 12, m[SIGMA[s + 10].toInt()], m[SIGMA[s + 11].toInt()])
            mix(2, 7, 8, 13, m[SIGMA[s + 12].toInt()], m[SIGMA[s + 13].toInt()])
            mix(3, 4, 9, 14, m[SIGMA[s + 14].toInt()], m[SIGMA[s + 15].toInt()])
        }

        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }

    /** RFC 7693 §3.1's G on four words of [v], with the message words [x] and [y]. */
    private fun mix(
        a: Int,
        b: Int,
        c: Int,
        d: Int,
        x: Long,
        y: Long,
    ) {
        var va = v[a]
        var vb = v[b]
        var vc = v[c]
        var vd = v[d]
        va = va + vb + x
        vd = (vd xor va).rotateRight(32)
        vc += vd
        vb = (vb xor vc).rotateRight(24)
        va = va + vb + y
        vd = (vd xor va).rotateRight(16)
        vc += vd
        vb = (vb xor vc).rotateRight(63)
        v[a] = va
        v[b] = vb
        v[c] = vc
        v[d] = vd
    }

    companion object {
        const val BLOCK_SIZE = 128
        const val MAX_DIGEST_SIZE = 64

        /** SHA-512's initial state, which BLAKE2b shares. */
        private val IV =
            longArrayOf(
                0x6A09E667F3BCC908L,
                0xBB67AE8584CAA73BUL.toLong(),
                0x3C6EF372FE94F82BL,
                0xA54FF53A5F1D36F1UL.toLong(),
                0x510E527FADE682D1L,
                0x9B05688C2B3E6C1FUL.toLong(),
                0x1F83D9ABFB41BD6BL,
                0x5BE0CD19137E2179L,
            )

        /** The message schedule of rounds 0 to 9 (RFC 7693 §2.7), sixteen word indices each, as hex digits. */
        private val SIGMA =
            (
                "0123456789abcdef" +
                    "ea489fd61c02b753" +
                    "b8c052fdae367194" +
                    "7931dcbe265a40f8" +
                    "905724afe1bc683d" +
                    "2c6a0b834d75fe19" +
                    "c51fed4a0763928b" +
                    "db7ec13950f4862a" +
                    "6fe9b308c2d714a5" +
                    "a2847615fb9e3cd0"
            ).let { digits -> ByteArray(digits.length) { digits[it].digitToInt(16).toByte() } }
    }
}
