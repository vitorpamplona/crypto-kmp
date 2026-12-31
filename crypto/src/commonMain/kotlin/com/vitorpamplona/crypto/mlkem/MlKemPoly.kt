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
package com.vitorpamplona.crypto.mlkem

import com.vitorpamplona.crypto.mulHi
import com.vitorpamplona.crypto.sha3.Shake

/*
 * The ring arithmetic of FIPS 203 (ML-KEM), ported from the CRYSTALS-Kyber reference
 * implementation (github.com/pq-crystals/kyber, ref/, public domain / CC0), including its
 * post-KyberSlash compression code: coefficients are Int holding int16 values, products are
 * reduced with Montgomery and Barrett reduction, and nothing branches on or indexes by a
 * coefficient. Only the matrix sampling (from the public seed) rejects values in a loop.
 */
internal object MlKemPoly {
    const val N = 256
    const val Q = 3329
    private const val QINV = -3327 // q^-1 mod 2^16, as int16
    const val POLY_BYTES = 384

    /** 17^bitrev7(i) * 2^16 mod q, centred: the reference's zetas table, computed. */
    val ZETAS: IntArray =
        IntArray(128).also { z ->
            var r = 1L
            val powers = LongArray(128)
            for (i in 0 until 128) {
                powers[i] = r
                r = (r * 17) % Q
            }
            for (i in 0 until 128) {
                var br = 0
                for (b in 0 until 7) br = br or (((i ushr b) and 1) shl (6 - b))
                var v = ((powers[br] * 65536) % Q).toInt()
                if (v > Q / 2) v -= Q
                z[i] = v
            }
        }

    /** a * 2^-16 mod q, for |a| < q * 2^15, in (-q, q). */
    fun montgomeryReduce(a: Int): Int {
        val t = (a * QINV).toShort().toInt()
        return (a - t * Q) shr 16
    }

    /** a mod q, centred in [-(q-1)/2, (q-1)/2], for int16 a. */
    fun barrettReduce(a: Int): Int {
        val v = ((1 shl 26) + Q / 2) / Q
        val t = ((v * a + (1 shl 25)) shr 26) * Q
        return (a - t).toShort().toInt()
    }

    fun fqmul(
        a: Int,
        b: Int,
    ): Int = montgomeryReduce(a * b)

    /** Forward NTT in place; output in bit-reversed order, coefficients bounded by 7q. */
    fun ntt(r: IntArray) {
        var k = 1
        var len = 128
        while (len >= 2) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[k++]
                for (j in start until start + len) {
                    val t = fqmul(zeta, r[j + len])
                    r[j + len] = (r[j] - t).toShort().toInt()
                    r[j] = (r[j] + t).toShort().toInt()
                }
                start += 2 * len
            }
            len = len shr 1
        }
        reduce(r)
    }

    /** Inverse NTT in place, multiplying by the Montgomery factor 2^16 as the reference does. */
    fun invNttToMont(r: IntArray) {
        val f = 1441 // mont^2 / 128
        var k = 127
        var len = 2
        while (len <= 128) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[k--]
                for (j in start until start + len) {
                    val t = r[j]
                    r[j] = barrettReduce(t + r[j + len])
                    r[j + len] = (r[j + len] - t).toShort().toInt()
                    r[j + len] = fqmul(zeta, r[j + len])
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until N) r[j] = fqmul(r[j], f)
    }

    /** Multiplication in Z_q[X]/(X^2 - zeta), on coefficients [i] and [i + 1]. */
    private fun basemul(
        r: IntArray,
        ro: Int,
        a: IntArray,
        b: IntArray,
        o: Int,
        zeta: Int,
    ) {
        r[ro] = fqmul(fqmul(a[o + 1], b[o + 1]), zeta) + fqmul(a[o], b[o])
        r[ro + 1] = fqmul(a[o], b[o + 1]) + fqmul(a[o + 1], b[o])
    }

    /** r = a * b in the NTT domain, times 2^-16. */
    fun baseMulMontgomery(
        r: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N / 4) {
            basemul(r, 4 * i, a, b, 4 * i, ZETAS[64 + i])
            basemul(r, 4 * i + 2, a, b, 4 * i + 2, -ZETAS[64 + i])
        }
    }

    /** r += a * b in the NTT domain, times 2^-16: [baseMulMontgomery] accumulated in place. */
    private fun baseMulAdd(
        r: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N / 4) {
            val zeta = ZETAS[64 + i]
            val o = 4 * i
            r[o] += fqmul(fqmul(a[o + 1], b[o + 1]), zeta) + fqmul(a[o], b[o])
            r[o + 1] += fqmul(a[o], b[o + 1]) + fqmul(a[o + 1], b[o])
            r[o + 2] += fqmul(fqmul(a[o + 3], b[o + 3]), -zeta) + fqmul(a[o + 2], b[o + 2])
            r[o + 3] += fqmul(a[o + 2], b[o + 3]) + fqmul(a[o + 3], b[o + 2])
        }
    }

    /** r = sum a[i] * b[i] in the NTT domain, times 2^-16, reduced. */
    fun vecBaseMulAcc(
        r: IntArray,
        a: Array<IntArray>,
        b: Array<IntArray>,
    ) {
        baseMulMontgomery(r, a[0], b[0])
        for (i in 1 until a.size) baseMulAdd(r, a[i], b[i])
        reduce(r)
    }

    fun toMont(r: IntArray) {
        val f = ((1L shl 32) % Q).toInt()
        for (j in 0 until N) r[j] = montgomeryReduce(r[j] * f)
    }

    fun reduce(r: IntArray) {
        for (j in 0 until N) r[j] = barrettReduce(r[j])
    }

    fun add(
        r: IntArray,
        b: IntArray,
    ) {
        for (j in 0 until N) r[j] += b[j]
    }

    fun sub(
        r: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (j in 0 until N) r[j] = a[j] - b[j]
    }

    /** a in [0, q) from a centred representative: add q when negative, without a branch. */
    private fun csubToPositive(a: Int): Int = a + ((a shr 15) and Q)

    /** ByteEncode_12 of a reduced polynomial into [out] at [off]. */
    fun toBytes(
        out: ByteArray,
        off: Int,
        a: IntArray,
    ) {
        for (i in 0 until N / 2) {
            val t0 = csubToPositive(a[2 * i])
            val t1 = csubToPositive(a[2 * i + 1])
            out[off + 3 * i] = t0.toByte()
            out[off + 3 * i + 1] = ((t0 ushr 8) or (t1 shl 4)).toByte()
            out[off + 3 * i + 2] = (t1 ushr 4).toByte()
        }
    }

    /** ByteDecode_12: 12-bit values, which may be up to 4095 (the modulus check is separate). */
    fun fromBytes(
        r: IntArray,
        a: ByteArray,
        off: Int,
    ) {
        for (i in 0 until N / 2) {
            val b0 = a[off + 3 * i].toInt() and 0xFF
            val b1 = a[off + 3 * i + 1].toInt() and 0xFF
            val b2 = a[off + 3 * i + 2].toInt() and 0xFF
            r[2 * i] = (b0 or (b1 shl 8)) and 0xFFF
            r[2 * i + 1] = ((b1 ushr 4) or (b2 shl 4)) and 0xFFF
        }
    }

    /** The message as a polynomial: bit 1 to (q+1)/2, bit 0 to 0, by mask. */
    fun fromMsg(
        r: IntArray,
        msg: ByteArray,
    ) {
        for (i in 0 until N / 8) {
            val m = msg[i].toInt()
            for (j in 0 until 8) {
                val mask = -((m ushr j) and 1)
                r[8 * i + j] = mask and ((Q + 1) / 2)
            }
        }
    }

    /** Compress_1: each coefficient rounds to the nearer of 0 and q/2. */
    fun toMsg(
        msg: ByteArray,
        a: IntArray,
    ) {
        for (i in 0 until N / 8) {
            var byte = 0
            for (j in 0 until 8) {
                var t = csubToPositive(a[8 * i + j])
                // t = (((t << 1) + q/2) / q) & 1, by multiplication (no division on a secret).
                t = t shl 1
                t += 1665
                t *= 80635
                t = t ushr 28
                t = t and 1
                byte = byte or (t shl j)
            }
            msg[i] = byte.toByte()
        }
    }

    /** Compress_4 (dv for ML-KEM-512 and -768) into 128 bytes. */
    fun compress4(
        out: ByteArray,
        off: Int,
        a: IntArray,
    ) {
        // Two coefficients per output byte, low nibble first.
        for (i in 0 until N / 2) {
            out[off + i] = (compress4(a[2 * i]) or (compress4(a[2 * i + 1]) shl 4)).toByte()
        }
    }

    /** Compress_4 of one coefficient: ((x << 4) + q/2) / q mod 16, by multiplication. */
    private fun compress4(x: Int): Int {
        var d0 = csubToPositive(x)
        d0 = d0 shl 4
        d0 += 1665
        d0 *= 80635 // wraps mod 2^32; the bits kept below survive the wrap
        d0 = d0 ushr 28
        return d0 and 0xF
    }

    fun decompress4(
        r: IntArray,
        a: ByteArray,
        off: Int,
    ) {
        for (i in 0 until N / 2) {
            val b = a[off + i].toInt() and 0xFF
            r[2 * i] = ((b and 15) * Q + 8) ushr 4
            r[2 * i + 1] = ((b ushr 4) * Q + 8) ushr 4
        }
    }

    /** Compress_5 (dv for ML-KEM-1024) into 160 bytes. */
    fun compress5(
        out: ByteArray,
        off: Int,
        a: IntArray,
    ) {
        for (j in 0 until N / 8) {
            val t0 = compress5(a[8 * j])
            val t1 = compress5(a[8 * j + 1])
            val t2 = compress5(a[8 * j + 2])
            val t3 = compress5(a[8 * j + 3])
            val t4 = compress5(a[8 * j + 4])
            val t5 = compress5(a[8 * j + 5])
            val t6 = compress5(a[8 * j + 6])
            val t7 = compress5(a[8 * j + 7])
            val o = off + 5 * j
            out[o] = (t0 or (t1 shl 5)).toByte()
            out[o + 1] = ((t1 ushr 3) or (t2 shl 2) or (t3 shl 7)).toByte()
            out[o + 2] = ((t3 ushr 1) or (t4 shl 4)).toByte()
            out[o + 3] = ((t4 ushr 4) or (t5 shl 1) or (t6 shl 6)).toByte()
            out[o + 4] = ((t6 ushr 2) or (t7 shl 3)).toByte()
        }
    }

    /** Compress_5 of one coefficient: ((x << 5) + q/2) / q mod 32, by multiplication. */
    private fun compress5(x: Int): Int {
        var d0 = csubToPositive(x)
        d0 = d0 shl 5
        d0 += 1664
        d0 *= 40318 // wraps mod 2^32; the bits kept below survive the wrap
        return d0 ushr 27
    }

    fun decompress5(
        r: IntArray,
        a: ByteArray,
        off: Int,
    ) {
        for (j in 0 until N / 8) {
            val o = off + 5 * j
            val b0 = a[o].toInt() and 0xFF
            val b1 = a[o + 1].toInt() and 0xFF
            val b2 = a[o + 2].toInt() and 0xFF
            val b3 = a[o + 3].toInt() and 0xFF
            val b4 = a[o + 4].toInt() and 0xFF
            r[8 * j] = ((b0 and 31) * Q + 16) ushr 5
            r[8 * j + 1] = ((((b0 ushr 5) or (b1 shl 3)) and 31) * Q + 16) ushr 5
            r[8 * j + 2] = (((b1 ushr 2) and 31) * Q + 16) ushr 5
            r[8 * j + 3] = ((((b1 ushr 7) or (b2 shl 1)) and 31) * Q + 16) ushr 5
            r[8 * j + 4] = ((((b2 ushr 4) or (b3 shl 4)) and 31) * Q + 16) ushr 5
            r[8 * j + 5] = (((b3 ushr 1) and 31) * Q + 16) ushr 5
            r[8 * j + 6] = ((((b3 ushr 6) or (b4 shl 2)) and 31) * Q + 16) ushr 5
            r[8 * j + 7] = ((b4 ushr 3) * Q + 16) ushr 5
        }
    }

    /** Compress_10 (du for ML-KEM-768) into 320 bytes. */
    fun compress10(
        out: ByteArray,
        off: Int,
        a: IntArray,
    ) {
        for (j in 0 until N / 4) {
            val t0 = compress10(a[4 * j])
            val t1 = compress10(a[4 * j + 1])
            val t2 = compress10(a[4 * j + 2])
            val t3 = compress10(a[4 * j + 3])
            val o = off + 5 * j
            out[o] = t0.toByte()
            out[o + 1] = ((t0 ushr 8) or (t1 shl 2)).toByte()
            out[o + 2] = ((t1 ushr 6) or (t2 shl 4)).toByte()
            out[o + 3] = ((t2 ushr 4) or (t3 shl 6)).toByte()
            out[o + 4] = (t3 ushr 2).toByte()
        }
    }

    /** Compress_10 of one coefficient: ((x << 10) + q/2) / q mod 1024. */
    private fun compress10(x: Int): Int {
        val u = csubToPositive(x)
        // By the high half of a 64-bit product (no division on a secret): d0 < 2^22 and
        // 1290167 < 2^21, so the product is non-negative.
        val d0 = (u shl 10) + 1665
        return mulHi(d0, 1290167) and 0x3FF
    }

    fun decompress10(
        r: IntArray,
        a: ByteArray,
        off: Int,
    ) {
        for (j in 0 until N / 4) {
            val o = off + 5 * j
            val b0 = a[o].toInt() and 0xFF
            val b1 = a[o + 1].toInt() and 0xFF
            val b2 = a[o + 2].toInt() and 0xFF
            val b3 = a[o + 3].toInt() and 0xFF
            val b4 = a[o + 4].toInt() and 0xFF
            val t0 = (b0 or (b1 shl 8)) and 0x3FF
            val t1 = ((b1 ushr 2) or (b2 shl 6)) and 0x3FF
            val t2 = ((b2 ushr 4) or (b3 shl 4)) and 0x3FF
            val t3 = ((b3 ushr 6) or (b4 shl 2)) and 0x3FF
            r[4 * j] = (t0 * Q + 512) ushr 10
            r[4 * j + 1] = (t1 * Q + 512) ushr 10
            r[4 * j + 2] = (t2 * Q + 512) ushr 10
            r[4 * j + 3] = (t3 * Q + 512) ushr 10
        }
    }

    /** Compress_11 (du for ML-KEM-1024) into 352 bytes. */
    fun compress11(
        out: ByteArray,
        off: Int,
        a: IntArray,
    ) {
        for (j in 0 until N / 8) {
            val t0 = compress11(a[8 * j])
            val t1 = compress11(a[8 * j + 1])
            val t2 = compress11(a[8 * j + 2])
            val t3 = compress11(a[8 * j + 3])
            val t4 = compress11(a[8 * j + 4])
            val t5 = compress11(a[8 * j + 5])
            val t6 = compress11(a[8 * j + 6])
            val t7 = compress11(a[8 * j + 7])
            val o = off + 11 * j
            out[o] = t0.toByte()
            out[o + 1] = ((t0 ushr 8) or (t1 shl 3)).toByte()
            out[o + 2] = ((t1 ushr 5) or (t2 shl 6)).toByte()
            out[o + 3] = (t2 ushr 2).toByte()
            out[o + 4] = ((t2 ushr 10) or (t3 shl 1)).toByte()
            out[o + 5] = ((t3 ushr 7) or (t4 shl 4)).toByte()
            out[o + 6] = ((t4 ushr 4) or (t5 shl 7)).toByte()
            out[o + 7] = (t5 ushr 1).toByte()
            out[o + 8] = ((t5 ushr 9) or (t6 shl 2)).toByte()
            out[o + 9] = ((t6 ushr 6) or (t7 shl 5)).toByte()
            out[o + 10] = (t7 ushr 3).toByte()
        }
    }

    /** Compress_11 of one coefficient: ((x << 11) + q/2) / q mod 2048. */
    private fun compress11(x: Int): Int {
        val u = csubToPositive(x)
        // As compress10: d0 < 2^23 and 1290168 < 2^21, so the product is non-negative. (The
        // reference multiplies by 645084 and shifts by 31: the same quotient.)
        val d0 = (u shl 11) + 1664
        return mulHi(d0, 1290168) and 0x7FF
    }

    fun decompress11(
        r: IntArray,
        a: ByteArray,
        off: Int,
    ) {
        for (j in 0 until N / 8) {
            val o = off + 11 * j
            val b0 = a[o].toInt() and 0xFF
            val b1 = a[o + 1].toInt() and 0xFF
            val b2 = a[o + 2].toInt() and 0xFF
            val b3 = a[o + 3].toInt() and 0xFF
            val b4 = a[o + 4].toInt() and 0xFF
            val b5 = a[o + 5].toInt() and 0xFF
            val b6 = a[o + 6].toInt() and 0xFF
            val b7 = a[o + 7].toInt() and 0xFF
            val b8 = a[o + 8].toInt() and 0xFF
            val b9 = a[o + 9].toInt() and 0xFF
            val b10 = a[o + 10].toInt() and 0xFF
            val t0 = (b0 or (b1 shl 8)) and 0x7FF
            val t1 = ((b1 ushr 3) or (b2 shl 5)) and 0x7FF
            val t2 = ((b2 ushr 6) or (b3 shl 2) or (b4 shl 10)) and 0x7FF
            val t3 = ((b4 ushr 1) or (b5 shl 7)) and 0x7FF
            val t4 = ((b5 ushr 4) or (b6 shl 4)) and 0x7FF
            val t5 = ((b6 ushr 7) or (b7 shl 1) or (b8 shl 9)) and 0x7FF
            val t6 = ((b8 ushr 2) or (b9 shl 6)) and 0x7FF
            val t7 = ((b9 ushr 5) or (b10 shl 3)) and 0x7FF
            r[8 * j] = (t0 * Q + 1024) ushr 11
            r[8 * j + 1] = (t1 * Q + 1024) ushr 11
            r[8 * j + 2] = (t2 * Q + 1024) ushr 11
            r[8 * j + 3] = (t3 * Q + 1024) ushr 11
            r[8 * j + 4] = (t4 * Q + 1024) ushr 11
            r[8 * j + 5] = (t5 * Q + 1024) ushr 11
            r[8 * j + 6] = (t6 * Q + 1024) ushr 11
            r[8 * j + 7] = (t7 * Q + 1024) ushr 11
        }
    }

    /** SamplePolyCBD_2 from 128 bytes of PRF output. */
    fun cbd2(
        r: IntArray,
        buf: ByteArray,
    ) {
        for (i in 0 until N / 8) {
            val t =
                (buf[4 * i].toInt() and 0xFF) or
                    ((buf[4 * i + 1].toInt() and 0xFF) shl 8) or
                    ((buf[4 * i + 2].toInt() and 0xFF) shl 16) or
                    ((buf[4 * i + 3].toInt() and 0xFF) shl 24)
            var d = t and 0x55555555
            d += (t ushr 1) and 0x55555555
            for (j in 0 until 8) {
                val a = (d ushr (4 * j)) and 0x3
                val b = (d ushr (4 * j + 2)) and 0x3
                r[8 * i + j] = a - b
            }
        }
    }

    /** The PRF output [cbd2] reads: 2 * eta * N / 8 bytes for eta = 2. */
    const val NOISE_BYTES = 2 * N / 4

    /** SHAKE128's block, what [sampleNtt] reads at a time. */
    const val XOF_BLOCK_BYTES = 168

    /** PRF_2(s, b) = SHAKE256(s || b, 128) into SamplePolyCBD_2. */
    fun getNoiseEta2(
        r: IntArray,
        seed: ByteArray,
        nonce: Int,
    ) {
        val buf = ByteArray(NOISE_BYTES)
        try {
            getNoiseEta2(r, seed, nonce, buf)
        } finally {
            buf.fill(0)
        }
    }

    /**
     * [getNoiseEta2] into the caller's [NOISE_BYTES]-byte [buf], so the several calls of one
     * operation allocate it once (on Node.js a new array over 64 bytes costs 1-2 µs in a loop of
     * them). [buf] holds PRF output afterwards: the caller wipes it when done. The sponge, which
     * held the seed, is still made and wiped per call.
     */
    fun getNoiseEta2(
        r: IntArray,
        seed: ByteArray,
        nonce: Int,
        buf: ByteArray,
    ) {
        val prf = Shake.shake256()
        try {
            prf.update(seed).update(nonce).squeeze(buf, 0, NOISE_BYTES)
            cbd2(r, buf)
        } finally {
            prf.reset()
        }
    }

    /** SampleNTT(rho || x || y) from SHAKE128, by rejection: public input only. */
    fun sampleNtt(
        r: IntArray,
        rho: ByteArray,
        x: Int,
        y: Int,
    ): Unit = sampleNtt(r, rho, x, y, ByteArray(XOF_BLOCK_BYTES))

    /** [sampleNtt] reading through the caller's [XOF_BLOCK_BYTES]-byte [buf], so A's k * k polynomials allocate it once. */
    fun sampleNtt(
        r: IntArray,
        rho: ByteArray,
        x: Int,
        y: Int,
        buf: ByteArray,
    ) {
        val xof =
            Shake
                .shake128()
                .update(rho)
                .update(x)
                .update(y)
        var ctr = 0
        while (ctr < N) {
            xof.squeeze(buf, 0, XOF_BLOCK_BYTES)
            var pos = 0
            while (ctr < N && pos + 3 <= XOF_BLOCK_BYTES) {
                val b0 = buf[pos].toInt() and 0xFF
                val b1 = buf[pos + 1].toInt() and 0xFF
                val b2 = buf[pos + 2].toInt() and 0xFF
                pos += 3
                val v0 = (b0 or (b1 shl 8)) and 0xFFF
                val v1 = ((b1 ushr 4) or (b2 shl 4)) and 0xFFF
                if (v0 < Q) r[ctr++] = v0
                if (ctr < N && v1 < Q) r[ctr++] = v1
            }
        }
    }
}
