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

/**
 * The Keccak-f[1600] sponge of FIPS 202: what SHA3-256, SHA3-512, SHAKE128 and SHAKE256 share.
 * [rate] is in bytes (136 for SHA3-256 and SHAKE256, 168 for SHAKE128, 72 for SHA3-512) and
 * [suffix] the domain bits FIPS 202 appends before the pad10*1 padding, as a byte: 0x06 for
 * SHA-3, 0x1F for SHAKE.
 *
 * Two implementations give the same bytes: [Keccak64], on 25 `Long` lanes, on every target with
 * 64-bit integers, and `Keccak32` (portableMain), on 50 `Int` halves in bit-interleaved form,
 * on Kotlin/JS, which emulates `Long` with an object per value. Each target's `actual` is a
 * typealias to one of them, so the choice costs no call.
 */
internal expect class Keccak(
    rate: Int,
    suffix: Int,
) {
    fun absorb(data: ByteArray)

    fun absorb(
        data: ByteArray,
        from: Int,
        to: Int,
    )

    /** Appends the single byte [b] (its low 8 bits). */
    fun absorb(b: Int)

    fun squeeze(out: ByteArray)

    /** Fills [out] from [from] to [to] with the next output bytes; the first call pads. */
    fun squeeze(
        out: ByteArray,
        from: Int,
        to: Int,
    )

    fun squeeze(length: Int): ByteArray

    /**
     * Back to the empty input, and a wipe: Keccak-f[1600] is a permutation, so the state left
     * after a secret input of less than a block gives that input back. Zeroes the whole state.
     */
    fun reset()
}
