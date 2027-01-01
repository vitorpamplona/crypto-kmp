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
package com.vitorpamplona.crypto.benchmark

import com.vitorpamplona.crypto.kdf.Argon2id
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * `Argon2id` against Bouncy Castle's on random inputs and parameters. It is here and not in
 * `:crypto` because JCA has no Argon2, and Bouncy Castle is a dependency of this module only.
 */
class Argon2idBouncyCastleTest {
    @Test
    fun matchesOnRandomInputs() {
        val random = Random(9106)
        repeat(1_000) { n ->
            val lanes = random.nextInt(1, 9)
            val memory = 8 * lanes + random.nextInt(0, 600)
            val iterations = random.nextInt(1, 5)
            val password = random.nextBytes(random.nextInt(0, 300))
            val salt = random.nextBytes(random.nextInt(8, 100))
            val secret = random.nextBytes(random.nextInt(0, 80))
            val associatedData = random.nextBytes(random.nextInt(0, 80))
            val expected = ByteArray(random.nextInt(4, 300))
            Argon2BytesGenerator().run {
                init(
                    Argon2Parameters
                        .Builder(Argon2Parameters.ARGON2_id)
                        .withSalt(salt)
                        .withMemoryAsKB(memory)
                        .withIterations(iterations)
                        .withParallelism(lanes)
                        .withSecret(secret)
                        .withAdditional(associatedData)
                        .build(),
                )
                generateBytes(password, expected)
            }
            val actual = Argon2id.derive(password, salt, memory, iterations, lanes, expected.size, secret, associatedData)
            assertContentEquals(expected, actual, "case $n: t=$iterations m=$memory p=$lanes, ${password.size}-byte password, ${expected.size} out")
        }
    }
}
