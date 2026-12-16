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
 * The Keccak-f[1600] sponge of FIPS 202, over 25 64-bit lanes: what SHA3-256, SHA3-512,
 * SHAKE128 and SHAKE256 share. [rate] is in bytes (136 for SHA3-256 and SHAKE256, 168 for
 * SHAKE128, 72 for SHA3-512) and [suffix] the domain bits FIPS 202 appends before the pad10*1
 * padding, as a byte: 0x06 for SHA-3, 0x1F for SHAKE.
 *
 * The permutation is lane-wise XOR, AND, NOT and rotations by constants, so it takes the same
 * steps for every input, on Kotlin/JS too (its emulated Long has branch-free bitwise ops and
 * constant shifts).
 */
internal class Keccak(
    private val rate: Int,
    private val suffix: Int,
) {
    private val state = LongArray(25)
    private var offset = 0
    private var squeezing = false

    fun absorb(
        data: ByteArray,
        from: Int = 0,
        to: Int = data.size,
    ) {
        check(!squeezing) { "absorb after squeeze" }
        var i = from
        while (i < to) {
            // Whole lanes when aligned: eight bytes at a time.
            if (offset and 7 == 0 && to - i >= 8 && offset + 8 <= rate) {
                state[offset ushr 3] = state[offset ushr 3] xor readLongLe(data, i)
                offset += 8
                i += 8
            } else {
                xorByte(offset, data[i].toInt())
                offset++
                i++
            }
            if (offset == rate) {
                keccakF(state)
                offset = 0
            }
        }
    }

    fun absorb(b: Int) {
        check(!squeezing) { "absorb after squeeze" }
        xorByte(offset, b)
        offset++
        if (offset == rate) {
            keccakF(state)
            offset = 0
        }
    }

    /** Fills [out] from [from] to [to] with the next output bytes; the first call pads. */
    fun squeeze(
        out: ByteArray,
        from: Int = 0,
        to: Int = out.size,
    ) {
        if (!squeezing) {
            xorByte(offset, suffix)
            xorByte(rate - 1, 0x80)
            keccakF(state)
            offset = 0
            squeezing = true
        }
        var i = from
        while (i < to) {
            if (offset == rate) {
                keccakF(state)
                offset = 0
            }
            // Whole lanes when aligned, as in absorb: the branch is on the public offset and length.
            if (offset and 7 == 0 && to - i >= 8 && offset + 8 <= rate) {
                val lane = state[offset ushr 3]
                val lo = lane.toInt()
                val hi = (lane ushr 32).toInt()
                out[i] = lo.toByte()
                out[i + 1] = (lo ushr 8).toByte()
                out[i + 2] = (lo ushr 16).toByte()
                out[i + 3] = (lo ushr 24).toByte()
                out[i + 4] = hi.toByte()
                out[i + 5] = (hi ushr 8).toByte()
                out[i + 6] = (hi ushr 16).toByte()
                out[i + 7] = (hi ushr 24).toByte()
                offset += 8
                i += 8
            } else {
                out[i] = (state[offset ushr 3] ushr ((offset and 7) shl 3)).toByte()
                offset++
                i++
            }
        }
    }

    fun squeeze(length: Int): ByteArray {
        require(length >= 0) { "output length must not be negative" }
        return ByteArray(length).also { squeeze(it) }
    }

    /**
     * Back to the empty input, and a wipe: Keccak-f[1600] is a permutation, so the state left
     * after a secret input of less than a block gives that input back. Zeroes all 25 lanes.
     */
    fun reset() {
        state.fill(0)
        offset = 0
        squeezing = false
    }

    private fun xorByte(
        position: Int,
        b: Int,
    ) {
        val lane = position ushr 3
        state[lane] = state[lane] xor ((b and 0xFF).toLong() shl ((position and 7) shl 3))
    }

    companion object {
        fun readLongLe(
            b: ByteArray,
            off: Int,
        ): Long =
            (b[off].toInt() and 0xFF).toLong() or
                ((b[off + 1].toInt() and 0xFF).toLong() shl 8) or
                ((b[off + 2].toInt() and 0xFF).toLong() shl 16) or
                ((b[off + 3].toInt() and 0xFF).toLong() shl 24) or
                ((b[off + 4].toInt() and 0xFF).toLong() shl 32) or
                ((b[off + 5].toInt() and 0xFF).toLong() shl 40) or
                ((b[off + 6].toInt() and 0xFF).toLong() shl 48) or
                ((b[off + 7].toInt() and 0xFF).toLong() shl 56)

        private val RC =
            longArrayOf(
                0x0000000000000001UL.toLong(),
                0x0000000000008082UL.toLong(),
                0x800000000000808AUL.toLong(),
                0x8000000080008000UL.toLong(),
                0x000000000000808BUL.toLong(),
                0x0000000080000001UL.toLong(),
                0x8000000080008081UL.toLong(),
                0x8000000000008009UL.toLong(),
                0x000000000000008AUL.toLong(),
                0x0000000000000088UL.toLong(),
                0x0000000080008009UL.toLong(),
                0x000000008000000AUL.toLong(),
                0x000000008000808BUL.toLong(),
                0x800000000000008BUL.toLong(),
                0x8000000000008089UL.toLong(),
                0x8000000000008003UL.toLong(),
                0x8000000000008002UL.toLong(),
                0x8000000000000080UL.toLong(),
                0x000000000000800AUL.toLong(),
                0x800000008000000AUL.toLong(),
                0x8000000080008081UL.toLong(),
                0x8000000000008080UL.toLong(),
                0x0000000080000001UL.toLong(),
                0x8000000080008008UL.toLong(),
            )

        /** Keccak-f[1600] on [a], in place: 24 rounds of theta, rho, pi, chi and iota. */
        fun keccakF(a: LongArray) {
            var a00 = a[0]
            var a01 = a[1]
            var a02 = a[2]
            var a03 = a[3]
            var a04 = a[4]
            var a05 = a[5]
            var a06 = a[6]
            var a07 = a[7]
            var a08 = a[8]
            var a09 = a[9]
            var a10 = a[10]
            var a11 = a[11]
            var a12 = a[12]
            var a13 = a[13]
            var a14 = a[14]
            var a15 = a[15]
            var a16 = a[16]
            var a17 = a[17]
            var a18 = a[18]
            var a19 = a[19]
            var a20 = a[20]
            var a21 = a[21]
            var a22 = a[22]
            var a23 = a[23]
            var a24 = a[24]

            for (round in 0 until 24) {
                // theta
                val c0 = a00 xor a05 xor a10 xor a15 xor a20
                val c1 = a01 xor a06 xor a11 xor a16 xor a21
                val c2 = a02 xor a07 xor a12 xor a17 xor a22
                val c3 = a03 xor a08 xor a13 xor a18 xor a23
                val c4 = a04 xor a09 xor a14 xor a19 xor a24
                val d0 = c4 xor c1.rotateLeft(1)
                val d1 = c0 xor c2.rotateLeft(1)
                val d2 = c1 xor c3.rotateLeft(1)
                val d3 = c2 xor c4.rotateLeft(1)
                val d4 = c3 xor c0.rotateLeft(1)

                // rho and pi: b[y][2x+3y] = rot(a[x][y] xor d[x], r[x][y])
                val b00 = a00 xor d0
                val b10 = (a01 xor d1).rotateLeft(1)
                val b20 = (a02 xor d2).rotateLeft(62)
                val b05 = (a03 xor d3).rotateLeft(28)
                val b15 = (a04 xor d4).rotateLeft(27)
                val b16 = (a05 xor d0).rotateLeft(36)
                val b01 = (a06 xor d1).rotateLeft(44)
                val b11 = (a07 xor d2).rotateLeft(6)
                val b21 = (a08 xor d3).rotateLeft(55)
                val b06 = (a09 xor d4).rotateLeft(20)
                val b07 = (a10 xor d0).rotateLeft(3)
                val b17 = (a11 xor d1).rotateLeft(10)
                val b02 = (a12 xor d2).rotateLeft(43)
                val b12 = (a13 xor d3).rotateLeft(25)
                val b22 = (a14 xor d4).rotateLeft(39)
                val b23 = (a15 xor d0).rotateLeft(41)
                val b08 = (a16 xor d1).rotateLeft(45)
                val b18 = (a17 xor d2).rotateLeft(15)
                val b03 = (a18 xor d3).rotateLeft(21)
                val b13 = (a19 xor d4).rotateLeft(8)
                val b14 = (a20 xor d0).rotateLeft(18)
                val b24 = (a21 xor d1).rotateLeft(2)
                val b09 = (a22 xor d2).rotateLeft(61)
                val b19 = (a23 xor d3).rotateLeft(56)
                val b04 = (a24 xor d4).rotateLeft(14)

                // chi
                a00 = b00 xor (b01.inv() and b02)
                a01 = b01 xor (b02.inv() and b03)
                a02 = b02 xor (b03.inv() and b04)
                a03 = b03 xor (b04.inv() and b00)
                a04 = b04 xor (b00.inv() and b01)
                a05 = b05 xor (b06.inv() and b07)
                a06 = b06 xor (b07.inv() and b08)
                a07 = b07 xor (b08.inv() and b09)
                a08 = b08 xor (b09.inv() and b05)
                a09 = b09 xor (b05.inv() and b06)
                a10 = b10 xor (b11.inv() and b12)
                a11 = b11 xor (b12.inv() and b13)
                a12 = b12 xor (b13.inv() and b14)
                a13 = b13 xor (b14.inv() and b10)
                a14 = b14 xor (b10.inv() and b11)
                a15 = b15 xor (b16.inv() and b17)
                a16 = b16 xor (b17.inv() and b18)
                a17 = b17 xor (b18.inv() and b19)
                a18 = b18 xor (b19.inv() and b15)
                a19 = b19 xor (b15.inv() and b16)
                a20 = b20 xor (b21.inv() and b22)
                a21 = b21 xor (b22.inv() and b23)
                a22 = b22 xor (b23.inv() and b24)
                a23 = b23 xor (b24.inv() and b20)
                a24 = b24 xor (b20.inv() and b21)

                // iota
                a00 = a00 xor RC[round]
            }

            a[0] = a00
            a[1] = a01
            a[2] = a02
            a[3] = a03
            a[4] = a04
            a[5] = a05
            a[6] = a06
            a[7] = a07
            a[8] = a08
            a[9] = a09
            a[10] = a10
            a[11] = a11
            a[12] = a12
            a[13] = a13
            a[14] = a14
            a[15] = a15
            a[16] = a16
            a[17] = a17
            a[18] = a18
            a[19] = a19
            a[20] = a20
            a[21] = a21
            a[22] = a22
            a[23] = a23
            a[24] = a24
        }
    }
}
