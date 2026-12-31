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
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.assertEquals

/** One row of the Argon2id vectors: name|iterations|memoryKiB|parallelism|password|salt|secret|associatedData|output. */
internal class Argon2idCase(
    row: String,
) {
    private val fields = row.split("|").also { assertEquals(9, it.size, row) }
    val name = fields[0]
    val iterations = fields[1].toInt()
    val memoryKiB = fields[2].toInt()
    val parallelism = fields[3].toInt()
    val password = bytes(fields[4])
    val salt = bytes(fields[5])
    val secret = bytes(fields[6])
    val associatedData = bytes(fields[7])
    val output = fields[8]

    /** Runs [Argon2id.derive] on the row and compares, also that it left its inputs as they were. */
    fun check() {
        val inputs = listOf(password, salt, secret, associatedData)
        val before = inputs.map { it.copyOf() }
        val label = "$name: t=$iterations m=$memoryKiB p=$parallelism"
        val got = Argon2id.derive(password, salt, memoryKiB, iterations, parallelism, output.length / 2, secret, associatedData)
        assertEquals(output, got.toHexKey(), label)
        inputs.forEachIndexed { i, input -> assertEquals(true, before[i].contentEquals(input), "$label changed input $i") }
    }

    /** Hex, or `xx*n` for n times the byte xx. */
    private fun bytes(field: String): ByteArray {
        if ('*' !in field) return field.hexToByteArray()
        val (byte, count) = field.split("*")
        return ByteArray(count.toInt()).also { it.fill(byte.hexToByteArray()[0]) }
    }
}
