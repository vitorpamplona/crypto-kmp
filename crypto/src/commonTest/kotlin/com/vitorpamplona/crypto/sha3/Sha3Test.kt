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

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * FIPS 202 known answers: the NIST example values (empty, "abc", 200 bytes of 0xa3, a million
 * "a"), plus inputs around each sponge's rate, all checked against Python's hashlib (OpenSSL).
 */
class Sha3Test {
    private val a3 = ByteArray(200) { 0xa3.toByte() }

    private fun counting(n: Int) = ByteArray(n) { it.toByte() }

    @Test
    fun sha3256KnownAnswers() {
        assertEquals("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", sha3256(ByteArray(0)).toHexKey())
        assertEquals("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", sha3256("abc".encodeToByteArray()).toHexKey())
        assertEquals("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787", sha3256(a3).toHexKey())
        assertEquals("5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1", sha3256(ByteArray(1_000_000) { 'a'.code.toByte() }).toHexKey())
    }

    @Test
    fun sha3256AroundTheRate() {
        assertEquals("fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2", sha3256(counting(135)).toHexKey())
        assertEquals("cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5", sha3256(counting(136)).toHexKey())
        assertEquals("ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca", sha3256(counting(137)).toHexKey())
    }

    @Test
    fun sha3512KnownAnswers() {
        assertEquals(
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            sha3512("abc".encodeToByteArray()).toHexKey(),
        )
        assertEquals(
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
            sha3512(a3).toHexKey(),
        )
    }

    @Test
    fun shakeKnownAnswers() {
        assertEquals("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", shake128(ByteArray(0), 32).toHexKey())
        assertEquals(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
            shake256(ByteArray(0), 64).toHexKey(),
        )
        assertEquals("131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037", shake128(a3, 32).toHexKey())
        assertEquals("cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d", shake256(a3, 32).toHexKey())
    }

    @Test
    fun shake128LongOutputAroundTheRate() {
        val expected =
            mapOf(
                167 to "b5c4cca0319f9eea80474f57dc6e387b63b528b20b74ab3e85db6f3084ca2980",
                168 to "5ebf65e367c2c3dbdc4d4d9393a3636984d7c07b4d94dd06b0a229d3b9138ef2",
                169 to "b192340c813870ee001904f2750e7980ed8fe2513dc8cc7c667c93fdd075e5c6",
            )
        for ((n, hash) in expected) assertEquals(hash, sha256(shake128(counting(n), 500)).toHexKey(), "input of $n bytes")
    }

    @Test
    fun incrementalMatchesOneShot() {
        val data = counting(1000)
        for (split in listOf(0, 1, 71, 72, 135, 136, 137, 167, 168, 169, 999)) {
            val shake = Shake.shake256().update(data, 0, split)
            for (i in split until data.size) shake.update(data[i].toInt())
            // Squeezed in uneven pieces across several rate blocks.
            val out = ByteArray(700)
            var at = 0
            for (piece in listOf(1, 135, 136, 137, 291)) {
                shake.squeeze(out, at, piece)
                at += piece
            }
            assertContentEquals(shake256(data, 700), out, "split at $split")
        }
        val reused = Shake.shake128().update(data)
        reused.squeeze(10)
        reused.reset()
        assertContentEquals(shake128(data, 64), reused.update(data).squeeze(64))
    }
}
