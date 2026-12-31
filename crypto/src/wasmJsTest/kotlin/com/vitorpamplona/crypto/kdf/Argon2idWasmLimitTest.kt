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

import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** A Wasm array of 1 GiB traps, which nothing in Kotlin catches: [Argon2id] has to refuse it before. */
class Argon2idWasmLimitTest {
    @Test
    fun refusesWhatNoWasmArrayHolds() {
        assertTrue(Argon2id.MAX_MEMORY_KIB < 1 shl 20)
        for (memoryKiB in intArrayOf(1 shl 20, 1 shl 21, (1 shl 23) - 4)) {
            assertFailsWith<IllegalArgumentException> { Argon2id.derive(ByteArray(8), ByteArray(16), memoryKiB, 1, 1) }
        }
    }
}
