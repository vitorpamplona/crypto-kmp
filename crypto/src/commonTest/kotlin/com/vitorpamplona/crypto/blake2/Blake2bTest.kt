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

import com.vitorpamplona.crypto.toHexKey
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** [Blake2b] against RFC 7693 Appendix A, the BLAKE2 authors' known answers and every digest size. */
class Blake2bTest {
    private fun hash(
        message: ByteArray,
        size: Int = 64,
    ): String {
        val hash = Blake2b(size)
        hash.update(message)
        return ByteArray(size).also { hash.digestInto(it) }.toHexKey()
    }

    private fun counting(size: Int) = ByteArray(size) { it.toByte() }

    @Test
    fun rfc7693AppendixA() {
        assertEquals(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            hash("abc".encodeToByteArray()),
        )
    }

    @Test
    fun knownAnswers() {
        BLAKE2B_512_VECTORS.forEachIndexed { n, digest -> assertEquals(digest, hash(counting(n)), "$n bytes") }
    }

    @Test
    fun everyDigestSize() {
        assertEquals(64, BLAKE2B_SIZE_VECTORS.size)
        BLAKE2B_SIZE_VECTORS.forEachIndexed { i, digest ->
            assertEquals(digest, hash(counting(4 * (i + 1)), i + 1), "digest of ${i + 1}")
        }
    }

    @Test
    fun anyPiecesGiveTheSameDigest() {
        val random = Random(7693)
        val reused = Blake2b(64)
        repeat(300) {
            val message = random.nextBytes(random.nextInt(0, 700))
            var i = 0
            while (i < message.size) {
                if (random.nextInt(3) == 0) {
                    reused.update(message[i++])
                } else {
                    val length = random.nextInt(0, minOf(message.size - i, 300) + 1)
                    reused.update(message, i, length)
                    i += length
                }
            }
            // The digest also resets, so one instance hashes them all.
            val out = ByteArray(70)
            reused.digestInto(out, 3)
            assertEquals("000000" + hash(message) + "000000", out.toHexKey(), "${message.size} bytes")
        }
    }

    @Test
    fun integersAreLittleEndian() {
        for (value in intArrayOf(0, 1, 0x01020304, -2, Int.MAX_VALUE, Int.MIN_VALUE)) {
            val a = Blake2b(32)
            a.updateIntLe(value)
            val digest = ByteArray(32).also { a.digestInto(it) }.toHexKey()
            assertEquals(hash(ByteArray(4) { (value ushr (8 * it)).toByte() }, 32), digest)
        }
    }

    @Test
    fun resetDropsTheMessage() {
        val hash = Blake2b(64)
        hash.update(counting(200))
        hash.reset()
        assertEquals(BLAKE2B_512_VECTORS[0], ByteArray(64).also { hash.digestInto(it) }.toHexKey())
    }

    @Test
    fun refusesWrongSizesAndRanges() {
        for (size in intArrayOf(Int.MIN_VALUE, -1, 0, 65, Int.MAX_VALUE)) assertFailsWith<IllegalArgumentException> { Blake2b(size) }
        val hash = Blake2b(32)
        val input = ByteArray(10)
        assertFailsWith<IllegalArgumentException> { hash.update(input, -1, 1) }
        assertFailsWith<IllegalArgumentException> { hash.update(input, 0, -1) }
        assertFailsWith<IllegalArgumentException> { hash.update(input, 0, 11) }
        assertFailsWith<IllegalArgumentException> { hash.update(input, 11) }
        assertFailsWith<IllegalArgumentException> { hash.update(input, 1, Int.MAX_VALUE) }
        assertFailsWith<IllegalArgumentException> { hash.digestInto(ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { hash.digestInto(ByteArray(40), 9) }
        assertFailsWith<IllegalArgumentException> { hash.digestInto(ByteArray(40), -1) }
        // None of them changed the state.
        assertEquals(hash(ByteArray(0), 32), ByteArray(32).also { hash.digestInto(it) }.toHexKey())
    }
}
