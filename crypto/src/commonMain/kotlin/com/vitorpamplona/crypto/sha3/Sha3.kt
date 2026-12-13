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
public fun sha3256(data: ByteArray): ByteArray =
    Keccak(SHA3_256_RATE, SHA3_SUFFIX).run {
        absorb(data)
        squeeze(32)
    }

/** FIPS 202 SHA3-512 of [data]. */
public fun sha3512(data: ByteArray): ByteArray =
    Keccak(SHA3_512_RATE, SHA3_SUFFIX).run {
        absorb(data)
        squeeze(64)
    }

/** The first [outputLength] bytes of FIPS 202 SHAKE128 over [data]. */
public fun shake128(
    data: ByteArray,
    outputLength: Int,
): ByteArray =
    Shake.shake128().run {
        update(data)
        squeeze(outputLength)
    }

/** The first [outputLength] bytes of FIPS 202 SHAKE256 over [data]. */
public fun shake256(
    data: ByteArray,
    outputLength: Int,
): ByteArray =
    Shake.shake256().run {
        update(data)
        squeeze(outputLength)
    }

/**
 * A FIPS 202 SHAKE extendable-output function: [update] with the input, then [squeeze] as many
 * bytes as needed, over as many calls as needed (each call continues the stream). Updating after
 * the first squeeze throws [IllegalStateException].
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

    /** The next [length] bytes of the stream. */
    public fun squeeze(length: Int): ByteArray = ByteArray(length).also { squeeze(it) }

    /** Back to the empty input, to hash something else. */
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
