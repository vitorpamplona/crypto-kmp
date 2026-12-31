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

/** The most KiB one [Argon2Memory] holds on this platform, a multiple of the 4 slices of a lane. */
internal expect val ARGON2_MAX_MEMORY_KIB: Int

/** [ARGON2_MAX_MEMORY_KIB] where arrays are limited by their `Int` size: 2^30 `Long`s are 8 GiB. */
internal const val ARGON2_INT_INDEXED_MAX_KIB: Int = (1 shl 23) - 4

/**
 * Argon2's working memory, [blocks] blocks of 1024 bytes, and the compression function G over
 * them (RFC 9106 §3.5). A block is 128 64-bit words, little-endian; a word's halves are read
 * apart, as that is how the indexing uses them.
 *
 * Two implementations give the same bytes: [Argon2Memory64], on a `LongArray`, on every target
 * with 64-bit integers, and `Argon2Memory32` (portableMain), on an `IntArray`, on Kotlin/JS, which
 * emulates `Long` with an object per value. Each target's `actual` is a typealias to one of them.
 */
internal expect class Argon2Memory(
    blocks: Int,
) {
    /** Sets [block] to the 1024 bytes of [bytes]. */
    fun load(
        block: Int,
        bytes: ByteArray,
    )

    /** Writes the 1024 bytes of [block] into [out]. */
    fun store(
        block: Int,
        out: ByteArray,
    )

    /** The low 32 bits of word [index] of [block]. */
    fun low(
        block: Int,
        index: Int,
    ): Int

    /** The high 32 bits of word [index] of [block]. */
    fun high(
        block: Int,
        index: Int,
    ): Int

    /** Sets word [index] of [block] to [value], which is not negative. */
    fun set(
        block: Int,
        index: Int,
        value: Int,
    )

    /**
     * [out] = G([x], [y]), or [out] xor G([x], [y]) when [accumulate], as every pass after the
     * first does. [out] may be [x] or [y].
     */
    fun compress(
        x: Int,
        y: Int,
        out: Int,
        accumulate: Boolean,
    )

    /** [target] = [target] xor [source]. */
    fun xor(
        target: Int,
        source: Int,
    )

    /** Zeroes the whole memory and the scratch space. */
    fun wipe()
}
