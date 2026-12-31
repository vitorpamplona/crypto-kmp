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

/**
 * Argon2id (RFC 9106, version 0x13): a key or a hash from a password, slow and hungry for memory on
 * purpose, so that trying many passwords is expensive.
 *
 * Not constant time in one respect, which the algorithm itself prescribes: from the second half of
 * the first pass on, which memory blocks it reads depends on the password (RFC 9106 §3.4.1.3), so
 * code sharing the CPU's caches could learn something about the password from them. The first
 * half's addresses don't depend on it, which is what the "i" in the name adds over Argon2d. The
 * arithmetic on the blocks takes the same steps for every value.
 */
public object Argon2id {
    /** The shortest salt [derive] takes, in bytes. RFC 9106 recommends 16. */
    public const val MIN_SALT_SIZE: Int = 8

    /** The shortest output [derive] gives, in bytes. */
    public const val MIN_OUTPUT_LENGTH: Int = 4

    /**
     * The most memory [derive] takes, in KiB: just under 8 GiB, or just under 1 GiB on Wasm, where
     * V8 (Chrome, Node.js) makes no larger array. The memory is one array, so this is a limit of the platform.
     */
    public val MAX_MEMORY_KIB: Int = ARGON2_MAX_MEMORY_KIB

    /**
     * Derives [outputLength] bytes from [password].
     *
     * - [password] can be any bytes, none included, and is used as it is: nothing is trimmed or
     *   normalised, so encode text the same way every time.
     * - [salt] is at least [MIN_SALT_SIZE] bytes, random and new for every password.
     * - [memoryKiB] is the memory to fill, at least 8 per lane and at most [MAX_MEMORY_KIB].
     *   [iterations], at least 1, is the number of passes over it.
     * - [parallelism], from 1 to 2^24 - 1, is the number of lanes. They run one after the other
     *   here, so more of them don't make it faster; it is part of the result like the rest.
     * - [secret] (a "pepper") and [associatedData] are optional further inputs.
     *
     * RFC 9106 §4 recommends 2 GiB and one iteration, or 64 MiB and three, both with four lanes;
     * the first is more than Wasm can hold. Choose the parameters yourself: with ones an attacker
     * sends, a single call can take all the memory and run for hours. Memory the platform can't
     * provide fails with its own error, an `OutOfMemoryError` on the JVM.
     *
     * Throws [IllegalArgumentException] for anything outside these limits, before it allocates
     * the memory. The memory is wiped before it returns.
     */
    public fun derive(
        password: ByteArray,
        salt: ByteArray,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int,
        outputLength: Int = 32,
        secret: ByteArray = ByteArray(0),
        associatedData: ByteArray = ByteArray(0),
    ): ByteArray {
        require(salt.size >= MIN_SALT_SIZE) { "Argon2id salt must be at least $MIN_SALT_SIZE bytes, got ${salt.size}" }
        require(outputLength >= MIN_OUTPUT_LENGTH) { "Argon2id output must be at least $MIN_OUTPUT_LENGTH bytes, got $outputLength" }
        require(iterations >= 1) { "Argon2id needs at least one iteration, got $iterations" }
        require(parallelism in 1..MAX_PARALLELISM) { "Argon2id parallelism must be 1 to $MAX_PARALLELISM, got $parallelism" }
        require(memoryKiB <= MAX_MEMORY_KIB) { "Argon2id memory must be at most $MAX_MEMORY_KIB KiB, got $memoryKiB" }
        require(memoryKiB / 8 >= parallelism) { "Argon2id needs at least 8 KiB per lane, got $memoryKiB KiB for $parallelism" }

        val out = ByteArray(outputLength)
        val fill = Argon2idFill(memoryKiB, iterations, parallelism)
        val h0 = Argon2idFill.initialHash(password, salt, memoryKiB, iterations, parallelism, outputLength, secret, associatedData)
        try {
            fill.start(h0)
            for (pass in 0 until iterations) fill.pass(pass)
            fill.finish(out)
        } finally {
            h0.fill(0)
            fill.wipe()
        }
        return out
    }

    private const val MAX_PARALLELISM = 0xFFFFFF
}
