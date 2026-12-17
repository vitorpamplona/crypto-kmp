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
 * [Keccak] on 50 32-bit words, the `actual` for Kotlin/JS: each 64-bit lane is two `Int`s in
 * bit-interleaved form, its even bits in one word and its odd bits in the other, so a rotation of
 * the lane by r is two 32-bit rotations (by r/2 each when r is even; by (r+1)/2 and (r-1)/2, the
 * halves swapped, when it is odd) and XOR, AND and NOT work on each word alone. On JS an `Int` is
 * a JS number kept in a register, while each emulated `Long` operation of [Keccak64] builds a
 * new object.
 *
 * Bit interleaving is the Keccak team's technique for 32-bit processors (the "Keccak
 * implementation overview", section 2.1), the form of XKCP's `inplace32BI` code and of other
 * 32-bit implementations. This permutation was generated from [Keccak64.keccakF]'s
 * round (the same rho offsets and pi order), not copied from either; a test checks the two
 * against each other on random states. The bit (un)shuffles that convert to and from the
 * interleaved form are the delta swaps of Hacker's Delight, section 7-2.
 *
 * Constant time: the permutation and the conversions are XOR, AND, NOT, OR and shifts by
 * constants on `Int`s, which Kotlin/JS compiles to the same JS operators on 32-bit values for
 * every input; the only branches and indices are on the public offset and lengths, and the round
 * constants are indexed by the round number.
 *
 * The state is [state]: word 2i holds lane i's even bits, word 2i + 1 its odd bits, lane i being
 * x + 5y as in FIPS 202. Lane bytes are little-endian: of a lane's low 32 bits (bytes 0-3), the
 * even bits are its even word's low 16 bits and the odd bits its odd word's low 16 bits.
 */
internal class Keccak32(
    private val rate: Int,
    private val suffix: Int,
) {
    private val state = IntArray(50)
    private var offset = 0
    private var squeezing = false

    fun absorb(data: ByteArray): Unit = absorb(data, 0, data.size)

    fun absorb(
        data: ByteArray,
        from: Int,
        to: Int,
    ) {
        check(!squeezing) { "absorb after squeeze" }
        var i = from
        while (i < to) {
            if (offset == 0 && to - i >= rate) {
                // A whole block: every lane of the rate, then the permutation.
                var lane = 0
                while (lane < rate ushr 3) {
                    xorLane(lane, readIntLe(data, i), readIntLe(data, i + 4))
                    lane++
                    i += 8
                }
                keccakF(state)
                continue
            }
            // Whole lanes when aligned: eight bytes at a time.
            if (offset and 7 == 0 && to - i >= 8 && offset + 8 <= rate) {
                xorLane(offset ushr 3, readIntLe(data, i), readIntLe(data, i + 4))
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

    fun squeeze(out: ByteArray): Unit = squeeze(out, 0, out.size)

    fun squeeze(
        out: ByteArray,
        from: Int,
        to: Int,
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
                val e = state[offset ushr 2]
                val o = state[(offset ushr 2) + 1]
                val lo = shuffle((e and 0xFFFF) or (o shl 16))
                val hi = shuffle((e ushr 16) or (o and HIGH_16))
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
                out[i] = byteAt(offset)
                offset++
                i++
            }
        }
    }

    fun squeeze(length: Int): ByteArray {
        require(length >= 0) { "output length must not be negative" }
        return ByteArray(length).also { squeeze(it) }
    }

    fun reset() {
        state.fill(0)
        offset = 0
        squeezing = false
    }

    /** XORs the 64-bit lane [lo] + [hi] * 2^32 into lane [lane], interleaving its bits. */
    private fun xorLane(
        lane: Int,
        lo: Int,
        hi: Int,
    ) {
        val l = unshuffle(lo)
        val h = unshuffle(hi)
        state[2 * lane] = state[2 * lane] xor ((l and 0xFFFF) or (h shl 16))
        state[2 * lane + 1] = state[2 * lane + 1] xor ((l ushr 16) or (h and HIGH_16))
    }

    /** XORs the byte [b] in at byte [position]: its four even bits into the even word, its odd into the odd. */
    private fun xorByte(
        position: Int,
        b: Int,
    ) {
        var x = b and 0xFF
        var t = (x xor (x ushr 1)) and 0x22
        x = x xor t xor (t shl 1)
        t = (x xor (x ushr 2)) and 0x0C
        x = x xor t xor (t shl 2)
        // x is now the even bits in its low nibble and the odd bits in its high nibble.
        val word = position ushr 2 and 0x7FFFFFFE
        val shift = (position and 7) shl 2
        state[word] = state[word] xor ((x and 0xF) shl shift)
        state[word + 1] = state[word + 1] xor ((x ushr 4) shl shift)
    }

    /** The output byte at [position]: [xorByte]'s nibbles back together. */
    private fun byteAt(position: Int): Byte {
        val word = position ushr 2 and 0x7FFFFFFE
        val shift = (position and 7) shl 2
        var x = ((state[word] ushr shift) and 0xF) or (((state[word + 1] ushr shift) and 0xF) shl 4)
        var t = (x xor (x ushr 2)) and 0x0C
        x = x xor t xor (t shl 2)
        t = (x xor (x ushr 1)) and 0x22
        x = x xor t xor (t shl 1)
        return x.toByte()
    }

    internal companion object {
        private const val HIGH_16 = -0x10000 // 0xFFFF0000

        fun readIntLe(
            b: ByteArray,
            off: Int,
        ): Int =
            (b[off].toInt() and 0xFF) or
                ((b[off + 1].toInt() and 0xFF) shl 8) or
                ((b[off + 2].toInt() and 0xFF) shl 16) or
                ((b[off + 3].toInt() and 0xFF) shl 24)

        /** [x]'s even bits to its low 16 bits and its odd bits to its high 16, in order. */
        fun unshuffle(x: Int): Int {
            var v = x
            var t = (v xor (v ushr 1)) and 0x22222222
            v = v xor t xor (t shl 1)
            t = (v xor (v ushr 2)) and 0x0C0C0C0C
            v = v xor t xor (t shl 2)
            t = (v xor (v ushr 4)) and 0x00F000F0
            v = v xor t xor (t shl 4)
            t = (v xor (v ushr 8)) and 0x0000FF00
            v = v xor t xor (t shl 8)
            return v
        }

        /** The inverse of [unshuffle]: the same delta swaps in reverse order. */
        fun shuffle(x: Int): Int {
            var v = x
            var t = (v xor (v ushr 8)) and 0x0000FF00
            v = v xor t xor (t shl 8)
            t = (v xor (v ushr 4)) and 0x00F000F0
            v = v xor t xor (t shl 4)
            t = (v xor (v ushr 2)) and 0x0C0C0C0C
            v = v xor t xor (t shl 2)
            t = (v xor (v ushr 1)) and 0x22222222
            v = v xor t xor (t shl 1)
            return v
        }

        /** Keccak-f[1600] on the interleaved state [s], in place: 24 rounds of theta, rho, pi, chi and iota. */
        fun keccakF(s: IntArray) {
            var ae00 = s[0]
            var ao00 = s[1]
            var ae01 = s[2]
            var ao01 = s[3]
            var ae02 = s[4]
            var ao02 = s[5]
            var ae03 = s[6]
            var ao03 = s[7]
            var ae04 = s[8]
            var ao04 = s[9]
            var ae05 = s[10]
            var ao05 = s[11]
            var ae06 = s[12]
            var ao06 = s[13]
            var ae07 = s[14]
            var ao07 = s[15]
            var ae08 = s[16]
            var ao08 = s[17]
            var ae09 = s[18]
            var ao09 = s[19]
            var ae10 = s[20]
            var ao10 = s[21]
            var ae11 = s[22]
            var ao11 = s[23]
            var ae12 = s[24]
            var ao12 = s[25]
            var ae13 = s[26]
            var ao13 = s[27]
            var ae14 = s[28]
            var ao14 = s[29]
            var ae15 = s[30]
            var ao15 = s[31]
            var ae16 = s[32]
            var ao16 = s[33]
            var ae17 = s[34]
            var ao17 = s[35]
            var ae18 = s[36]
            var ao18 = s[37]
            var ae19 = s[38]
            var ao19 = s[39]
            var ae20 = s[40]
            var ao20 = s[41]
            var ae21 = s[42]
            var ao21 = s[43]
            var ae22 = s[44]
            var ao22 = s[45]
            var ae23 = s[46]
            var ao23 = s[47]
            var ae24 = s[48]
            var ao24 = s[49]

            for (round in 0 until 24) {
                // theta
                val ce0 = ae00 xor ae05 xor ae10 xor ae15 xor ae20
                val co0 = ao00 xor ao05 xor ao10 xor ao15 xor ao20
                val ce1 = ae01 xor ae06 xor ae11 xor ae16 xor ae21
                val co1 = ao01 xor ao06 xor ao11 xor ao16 xor ao21
                val ce2 = ae02 xor ae07 xor ae12 xor ae17 xor ae22
                val co2 = ao02 xor ao07 xor ao12 xor ao17 xor ao22
                val ce3 = ae03 xor ae08 xor ae13 xor ae18 xor ae23
                val co3 = ao03 xor ao08 xor ao13 xor ao18 xor ao23
                val ce4 = ae04 xor ae09 xor ae14 xor ae19 xor ae24
                val co4 = ao04 xor ao09 xor ao14 xor ao19 xor ao24
                val de0 = ce4 xor ((co1 shl 1) or (co1 ushr 31))
                val do0 = co4 xor ce1
                val de1 = ce0 xor ((co2 shl 1) or (co2 ushr 31))
                val do1 = co0 xor ce2
                val de2 = ce1 xor ((co3 shl 1) or (co3 ushr 31))
                val do2 = co1 xor ce3
                val de3 = ce2 xor ((co4 shl 1) or (co4 ushr 31))
                val do3 = co2 xor ce4
                val de4 = ce3 xor ((co0 shl 1) or (co0 ushr 31))
                val do4 = co3 xor ce0

                // rho and pi
                val be00 = (ae00 xor de0)
                val bo00 = (ao00 xor do0)
                val te10 = (ae01 xor de1)
                val to10 = (ao01 xor do1)
                val be10 = ((to10 shl 1) or (to10 ushr 31))
                val bo10 = te10
                val te20 = (ae02 xor de2)
                val to20 = (ao02 xor do2)
                val be20 = ((te20 shl 31) or (te20 ushr 1))
                val bo20 = ((to20 shl 31) or (to20 ushr 1))
                val te05 = (ae03 xor de3)
                val to05 = (ao03 xor do3)
                val be05 = ((te05 shl 14) or (te05 ushr 18))
                val bo05 = ((to05 shl 14) or (to05 ushr 18))
                val te15 = (ae04 xor de4)
                val to15 = (ao04 xor do4)
                val be15 = ((to15 shl 14) or (to15 ushr 18))
                val bo15 = ((te15 shl 13) or (te15 ushr 19))
                val te16 = (ae05 xor de0)
                val to16 = (ao05 xor do0)
                val be16 = ((te16 shl 18) or (te16 ushr 14))
                val bo16 = ((to16 shl 18) or (to16 ushr 14))
                val te01 = (ae06 xor de1)
                val to01 = (ao06 xor do1)
                val be01 = ((te01 shl 22) or (te01 ushr 10))
                val bo01 = ((to01 shl 22) or (to01 ushr 10))
                val te11 = (ae07 xor de2)
                val to11 = (ao07 xor do2)
                val be11 = ((te11 shl 3) or (te11 ushr 29))
                val bo11 = ((to11 shl 3) or (to11 ushr 29))
                val te21 = (ae08 xor de3)
                val to21 = (ao08 xor do3)
                val be21 = ((to21 shl 28) or (to21 ushr 4))
                val bo21 = ((te21 shl 27) or (te21 ushr 5))
                val te06 = (ae09 xor de4)
                val to06 = (ao09 xor do4)
                val be06 = ((te06 shl 10) or (te06 ushr 22))
                val bo06 = ((to06 shl 10) or (to06 ushr 22))
                val te07 = (ae10 xor de0)
                val to07 = (ao10 xor do0)
                val be07 = ((to07 shl 2) or (to07 ushr 30))
                val bo07 = ((te07 shl 1) or (te07 ushr 31))
                val te17 = (ae11 xor de1)
                val to17 = (ao11 xor do1)
                val be17 = ((te17 shl 5) or (te17 ushr 27))
                val bo17 = ((to17 shl 5) or (to17 ushr 27))
                val te02 = (ae12 xor de2)
                val to02 = (ao12 xor do2)
                val be02 = ((to02 shl 22) or (to02 ushr 10))
                val bo02 = ((te02 shl 21) or (te02 ushr 11))
                val te12 = (ae13 xor de3)
                val to12 = (ao13 xor do3)
                val be12 = ((to12 shl 13) or (to12 ushr 19))
                val bo12 = ((te12 shl 12) or (te12 ushr 20))
                val te22 = (ae14 xor de4)
                val to22 = (ao14 xor do4)
                val be22 = ((to22 shl 20) or (to22 ushr 12))
                val bo22 = ((te22 shl 19) or (te22 ushr 13))
                val te23 = (ae15 xor de0)
                val to23 = (ao15 xor do0)
                val be23 = ((to23 shl 21) or (to23 ushr 11))
                val bo23 = ((te23 shl 20) or (te23 ushr 12))
                val te08 = (ae16 xor de1)
                val to08 = (ao16 xor do1)
                val be08 = ((to08 shl 23) or (to08 ushr 9))
                val bo08 = ((te08 shl 22) or (te08 ushr 10))
                val te18 = (ae17 xor de2)
                val to18 = (ao17 xor do2)
                val be18 = ((to18 shl 8) or (to18 ushr 24))
                val bo18 = ((te18 shl 7) or (te18 ushr 25))
                val te03 = (ae18 xor de3)
                val to03 = (ao18 xor do3)
                val be03 = ((to03 shl 11) or (to03 ushr 21))
                val bo03 = ((te03 shl 10) or (te03 ushr 22))
                val te13 = (ae19 xor de4)
                val to13 = (ao19 xor do4)
                val be13 = ((te13 shl 4) or (te13 ushr 28))
                val bo13 = ((to13 shl 4) or (to13 ushr 28))
                val te14 = (ae20 xor de0)
                val to14 = (ao20 xor do0)
                val be14 = ((te14 shl 9) or (te14 ushr 23))
                val bo14 = ((to14 shl 9) or (to14 ushr 23))
                val te24 = (ae21 xor de1)
                val to24 = (ao21 xor do1)
                val be24 = ((te24 shl 1) or (te24 ushr 31))
                val bo24 = ((to24 shl 1) or (to24 ushr 31))
                val te09 = (ae22 xor de2)
                val to09 = (ao22 xor do2)
                val be09 = ((to09 shl 31) or (to09 ushr 1))
                val bo09 = ((te09 shl 30) or (te09 ushr 2))
                val te19 = (ae23 xor de3)
                val to19 = (ao23 xor do3)
                val be19 = ((te19 shl 28) or (te19 ushr 4))
                val bo19 = ((to19 shl 28) or (to19 ushr 4))
                val te04 = (ae24 xor de4)
                val to04 = (ao24 xor do4)
                val be04 = ((te04 shl 7) or (te04 ushr 25))
                val bo04 = ((to04 shl 7) or (to04 ushr 25))

                // chi
                ae00 = be00 xor (be01.inv() and be02)
                ao00 = bo00 xor (bo01.inv() and bo02)
                ae01 = be01 xor (be02.inv() and be03)
                ao01 = bo01 xor (bo02.inv() and bo03)
                ae02 = be02 xor (be03.inv() and be04)
                ao02 = bo02 xor (bo03.inv() and bo04)
                ae03 = be03 xor (be04.inv() and be00)
                ao03 = bo03 xor (bo04.inv() and bo00)
                ae04 = be04 xor (be00.inv() and be01)
                ao04 = bo04 xor (bo00.inv() and bo01)
                ae05 = be05 xor (be06.inv() and be07)
                ao05 = bo05 xor (bo06.inv() and bo07)
                ae06 = be06 xor (be07.inv() and be08)
                ao06 = bo06 xor (bo07.inv() and bo08)
                ae07 = be07 xor (be08.inv() and be09)
                ao07 = bo07 xor (bo08.inv() and bo09)
                ae08 = be08 xor (be09.inv() and be05)
                ao08 = bo08 xor (bo09.inv() and bo05)
                ae09 = be09 xor (be05.inv() and be06)
                ao09 = bo09 xor (bo05.inv() and bo06)
                ae10 = be10 xor (be11.inv() and be12)
                ao10 = bo10 xor (bo11.inv() and bo12)
                ae11 = be11 xor (be12.inv() and be13)
                ao11 = bo11 xor (bo12.inv() and bo13)
                ae12 = be12 xor (be13.inv() and be14)
                ao12 = bo12 xor (bo13.inv() and bo14)
                ae13 = be13 xor (be14.inv() and be10)
                ao13 = bo13 xor (bo14.inv() and bo10)
                ae14 = be14 xor (be10.inv() and be11)
                ao14 = bo14 xor (bo10.inv() and bo11)
                ae15 = be15 xor (be16.inv() and be17)
                ao15 = bo15 xor (bo16.inv() and bo17)
                ae16 = be16 xor (be17.inv() and be18)
                ao16 = bo16 xor (bo17.inv() and bo18)
                ae17 = be17 xor (be18.inv() and be19)
                ao17 = bo17 xor (bo18.inv() and bo19)
                ae18 = be18 xor (be19.inv() and be15)
                ao18 = bo18 xor (bo19.inv() and bo15)
                ae19 = be19 xor (be15.inv() and be16)
                ao19 = bo19 xor (bo15.inv() and bo16)
                ae20 = be20 xor (be21.inv() and be22)
                ao20 = bo20 xor (bo21.inv() and bo22)
                ae21 = be21 xor (be22.inv() and be23)
                ao21 = bo21 xor (bo22.inv() and bo23)
                ae22 = be22 xor (be23.inv() and be24)
                ao22 = bo22 xor (bo23.inv() and bo24)
                ae23 = be23 xor (be24.inv() and be20)
                ao23 = bo23 xor (bo24.inv() and bo20)
                ae24 = be24 xor (be20.inv() and be21)
                ao24 = bo24 xor (bo20.inv() and bo21)

                // iota
                ae00 = ae00 xor RC_E[round]
                ao00 = ao00 xor RC_O[round]
            }

            s[0] = ae00
            s[1] = ao00
            s[2] = ae01
            s[3] = ao01
            s[4] = ae02
            s[5] = ao02
            s[6] = ae03
            s[7] = ao03
            s[8] = ae04
            s[9] = ao04
            s[10] = ae05
            s[11] = ao05
            s[12] = ae06
            s[13] = ao06
            s[14] = ae07
            s[15] = ao07
            s[16] = ae08
            s[17] = ao08
            s[18] = ae09
            s[19] = ao09
            s[20] = ae10
            s[21] = ao10
            s[22] = ae11
            s[23] = ao11
            s[24] = ae12
            s[25] = ao12
            s[26] = ae13
            s[27] = ao13
            s[28] = ae14
            s[29] = ao14
            s[30] = ae15
            s[31] = ao15
            s[32] = ae16
            s[33] = ao16
            s[34] = ae17
            s[35] = ao17
            s[36] = ae18
            s[37] = ao18
            s[38] = ae19
            s[39] = ao19
            s[40] = ae20
            s[41] = ao20
            s[42] = ae21
            s[43] = ao21
            s[44] = ae22
            s[45] = ao22
            s[46] = ae23
            s[47] = ao23
            s[48] = ae24
            s[49] = ao24
        }

        private val RC_E =
            intArrayOf(
                1,
                0,
                0,
                0,
                1,
                1,
                1,
                1,
                0,
                0,
                1,
                0,
                1,
                1,
                1,
                1,
                0,
                0,
                0,
                0,
                1,
                0,
                1,
                0,
            )

        private val RC_O =
            intArrayOf(
                0,
                137,
                -2147483509,
                -2147450752,
                139,
                32768,
                -2147450744,
                -2147483518,
                11,
                10,
                32898,
                32771,
                32907,
                -2147483637,
                -2147483510,
                -2147483519,
                -2147483519,
                -2147483640,
                131,
                -2147450877,
                -2147450744,
                -2147483512,
                32768,
                -2147450750,
            )
    }
}
