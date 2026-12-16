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

/** FIPS 202 SHA3-256 of [data]. */
public fun sha3256(data: ByteArray): ByteArray = sha3(SHA3_256_RATE, 32, data)

/** FIPS 202 SHA3-512 of [data]. */
public fun sha3512(data: ByteArray): ByteArray = sha3(SHA3_512_RATE, 64, data)

/** The first [outputLength] bytes of FIPS 202 SHAKE128 over [data]. */
public fun shake128(
    data: ByteArray,
    outputLength: Int,
): ByteArray = shake(SHAKE128_RATE, data, outputLength)

/** The first [outputLength] bytes of FIPS 202 SHAKE256 over [data]. */
public fun shake256(
    data: ByteArray,
    outputLength: Int,
): ByteArray = shake(SHAKE256_RATE, data, outputLength)

/**
 * SHA-3 over the concatenation of [parts], without building it, the sponge wiped afterwards:
 * for inputs that hold secrets (ML-KEM's G, X-Wing's combiner).
 */
internal fun sha3(
    rate: Int,
    outputLength: Int,
    vararg parts: ByteArray,
): ByteArray {
    val sponge = Keccak(rate, SHA3_SUFFIX)
    try {
        for (p in parts) sponge.absorb(p)
        return sponge.squeeze(outputLength)
    } finally {
        sponge.reset()
    }
}

private fun shake(
    rate: Int,
    data: ByteArray,
    outputLength: Int,
): ByteArray {
    require(outputLength >= 0) { "SHAKE output length must not be negative" }
    val sponge = Keccak(rate, SHAKE_SUFFIX)
    try {
        sponge.absorb(data)
        return sponge.squeeze(outputLength)
    } finally {
        sponge.reset()
    }
}

/**
 * A FIPS 202 SHAKE extendable-output function: [update] with the input, then [squeeze] as many
 * bytes as needed, over as many calls as needed (each call continues the stream). Updating after
 * the first squeeze throws [IllegalStateException]; [reset] starts over and wipes the state.
 */
public class Shake private constructor(
    rate: Int,
) {
    private val sponge = Keccak(rate, SHAKE_SUFFIX)

    public fun update(data: ByteArray): Shake {
        sponge.absorb(data)
        return this
    }

    public fun update(
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Shake {
        require(offset >= 0 && length >= 0 && length <= data.size - offset) { "range outside the array" }
        sponge.absorb(data, offset, offset + length)
        return this
    }

    /** Appends the single byte [b] (its low 8 bits). */
    public fun update(b: Int): Shake {
        sponge.absorb(b)
        return this
    }

    /** Fills [out] from [offset] for [length] bytes with the next output of the stream. */
    public fun squeeze(
        out: ByteArray,
        offset: Int = 0,
        length: Int = out.size - offset,
    ) {
        require(offset >= 0 && length >= 0 && length <= out.size - offset) { "range outside the array" }
        sponge.squeeze(out, offset, offset + length)
    }

    /** The next [length] bytes of the stream. Throws [IllegalArgumentException] for a negative [length]. */
    public fun squeeze(length: Int): ByteArray {
        require(length >= 0) { "SHAKE output length must not be negative" }
        return ByteArray(length).also { squeeze(it) }
    }

    /**
     * Back to the empty input, to hash something else, and the way to wipe this instance: it
     * zeroes the sponge state. Call it (in a `finally`) once done with a secret input, since
     * Keccak-f[1600] is a permutation and the state left after an input shorter than a block
     * gives that input back.
     */
    public fun reset() {
        sponge.reset()
    }

    public companion object {
        public fun shake128(): Shake = Shake(SHAKE128_RATE)

        public fun shake256(): Shake = Shake(SHAKE256_RATE)
    }
}

internal const val SHA3_SUFFIX = 0x06
internal const val SHAKE_SUFFIX = 0x1F
internal const val SHA3_256_RATE = 136
internal const val SHA3_512_RATE = 72
internal const val SHAKE128_RATE = 168
internal const val SHAKE256_RATE = 136
