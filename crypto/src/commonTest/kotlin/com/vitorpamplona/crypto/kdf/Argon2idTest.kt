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

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

/**
 * [Argon2id] against RFC 9106 §5.3 (the memory after each pass included), the reference
 * implementation's, Go's and libsodium's published vectors, and the derived ones for what those
 * leave out. Every input either gives its one answer or throws [IllegalArgumentException].
 */
class Argon2idTest {
    private val password = "password".encodeToByteArray()
    private val salt = "somesaltsomesalt".encodeToByteArray()

    private fun derive(
        password: ByteArray = this.password,
        salt: ByteArray = this.salt,
        memoryKiB: Int = 32,
        iterations: Int = 1,
        parallelism: Int = 1,
        outputLength: Int = 32,
        secret: ByteArray = ByteArray(0),
        associatedData: ByteArray = ByteArray(0),
    ) = Argon2id.derive(password, salt, memoryKiB, iterations, parallelism, outputLength, secret, associatedData)

    private fun refused(block: () -> Unit) {
        assertFailsWith<IllegalArgumentException> { block() }
    }

    @Test
    fun publishedVectors() {
        assertEquals(20, ARGON2ID_VECTORS.size)
        for (row in ARGON2ID_VECTORS) Argon2idCase(row).check()
    }

    @Test
    fun derivedVectors() {
        for (row in ARGON2ID_DERIVED_VECTORS) Argon2idCase(row).check()
    }

    @Test
    fun rfc9106MemoryAfterEachPass() {
        val case = Argon2idCase(ARGON2ID_VECTORS.first { it.startsWith("rfc9106|") })
        val h0 =
            Argon2idFill.initialHash(
                case.password,
                case.salt,
                case.memoryKiB,
                case.iterations,
                case.parallelism,
                case.output.length / 2,
                case.secret,
                case.associatedData,
            )
        assertEquals(ARGON2ID_RFC_H0, h0.toHexKey())

        val fill = Argon2idFill(case.memoryKiB, case.iterations, case.parallelism)
        fill.start(h0)
        for (pass in 0 until case.iterations) {
            fill.pass(pass)
            // The words the RFC prints first: a failure names the pass and the block.
            for (row in ARGON2ID_RFC_WORDS) {
                val (inPass, block, index, value) = row.split("|")
                if (inPass.toInt() != pass) continue
                val high = fill.memory.high(block.toInt(), index.toInt())
                val low = fill.memory.low(block.toInt(), index.toInt())
                assertEquals(value, hex(high) + hex(low), "pass $pass, block $block, word $index")
            }
            assertEquals(ARGON2ID_RFC_MEMORY_SHA256[pass], sha256(memoryOf(fill)).toHexKey(), "memory after pass $pass")
        }
        val tag = ByteArray(case.output.length / 2)
        fill.finish(tag)
        assertEquals(case.output, tag.toHexKey())

        fill.wipe()
        assertContentEquals(ByteArray(fill.blocks * 1024), memoryOf(fill))
    }

    private fun hex(value: Int) = value.toUInt().toString(16).padStart(8, '0')

    private fun memoryOf(fill: Argon2idFill): ByteArray {
        val all = ByteArray(fill.blocks * 1024)
        val block = ByteArray(1024)
        for (i in 0 until fill.blocks) {
            fill.memory.store(i, block)
            block.copyInto(all, i * 1024)
        }
        return all
    }

    @Test
    fun passwordsAreUsedAsTheyAre() {
        // Nothing trimmed, normalised or cut at a zero byte: every one of these is its own password.
        val texts =
            listOf("", " ", "  ", "\t", "\n", "\r\n", "\u0000", "\u0000\u0000", "password", "Password", " password", "password ", "pass word", "password\u0000", "password\n") +
                // The same letter precomposed and as a letter with a combining mark.
                listOf("\u00e4", "a\u0308")
        val outputs = texts.map { derive(password = it.encodeToByteArray()).toHexKey() }
        assertEquals(texts.size, outputs.toSet().size)
    }

    @Test
    fun everyInputAndParameterChangesTheOutput() {
        fun flipped(bytes: ByteArray) = bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val one = ByteArray(1)
        val outputs =
            listOf(
                derive(),
                derive(password = flipped(password)),
                derive(salt = flipped(salt)),
                derive(memoryKiB = 33), // the same blocks as 32, but another H0
                derive(memoryKiB = 36),
                derive(iterations = 2),
                derive(parallelism = 2),
                derive(secret = one),
                derive(associatedData = one),
                derive(secret = one, associatedData = one),
                derive(outputLength = 33).copyOf(32), // not a longer version of the same bytes
            ).map { it.toHexKey() }
        assertEquals(outputs.size, outputs.toSet().size)
        // An input's bytes can't move to its neighbour: each is hashed with its length.
        assertNotEquals(
            derive(password = "ab".encodeToByteArray(), salt = "cdefghijk".encodeToByteArray()).toHexKey(),
            derive(password = "abc".encodeToByteArray(), salt = "defghijk".encodeToByteArray()).toHexKey(),
        )
    }

    @Test
    fun repeatedCallsAgree() {
        val first = derive()
        // A refused call in between leaves nothing behind.
        refused { derive(memoryKiB = 7) }
        assertContentEquals(first, derive())
        assertContentEquals(first, Argon2id.derive(password, salt, 32, 1, 1))
    }

    @Test
    fun oneArrayForEveryInput() {
        val shared = "0102030405060708".hexToByteArray()
        val separate = derive(shared.copyOf(), shared.copyOf(), secret = shared.copyOf(), associatedData = shared.copyOf())
        assertContentEquals(separate, derive(shared, shared, secret = shared, associatedData = shared))
    }

    @Test
    fun refusesShortSalts() {
        for (size in 0 until Argon2id.MIN_SALT_SIZE) refused { derive(salt = ByteArray(size)) }
        assertEquals(32, derive(salt = ByteArray(Argon2id.MIN_SALT_SIZE)).size)
    }

    @Test
    fun refusesOutputLengths() {
        for (length in intArrayOf(Int.MIN_VALUE, -1, 0, 1, 2, 3)) refused { derive(outputLength = length) }
        assertEquals(4, derive(outputLength = Argon2id.MIN_OUTPUT_LENGTH).size)
    }

    @Test
    fun refusesIterations() {
        for (iterations in intArrayOf(Int.MIN_VALUE, -1, 0)) refused { derive(iterations = iterations) }
    }

    @Test
    fun refusesParallelism() {
        for (lanes in intArrayOf(Int.MIN_VALUE, -1, 0, 1 shl 24, Int.MAX_VALUE)) {
            refused { derive(parallelism = lanes) }
            refused { derive(parallelism = lanes, memoryKiB = Argon2id.MAX_MEMORY_KIB) }
        }
        // In range, but with 8 KiB each more than the memory; 2^29 + 1 lanes would wrap to 8.
        refused { derive(parallelism = 0xFFFFFF, memoryKiB = Argon2id.MAX_MEMORY_KIB) }
        refused { derive(parallelism = (1 shl 29) + 1, memoryKiB = 8) }
    }

    @Test
    fun refusesMemory() {
        for (memory in intArrayOf(Int.MIN_VALUE, -8, -1, 0, 1, 7, Argon2id.MAX_MEMORY_KIB + 1, Int.MAX_VALUE)) refused { derive(memoryKiB = memory) }
        for (lanes in intArrayOf(2, 3, 4, 100)) {
            refused { derive(memoryKiB = 8 * lanes - 1, parallelism = lanes) }
            assertEquals(32, derive(memoryKiB = 8 * lanes, parallelism = lanes).size)
        }
    }
}
