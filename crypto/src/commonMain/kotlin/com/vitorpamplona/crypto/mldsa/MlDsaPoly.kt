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
package com.vitorpamplona.crypto.mldsa

import com.vitorpamplona.crypto.montgomeryMul
import com.vitorpamplona.crypto.sha3.Shake

/*
 * The ring arithmetic of FIPS 204 (ML-DSA), ported from the CRYSTALS-Dilithium reference
 * implementation (github.com/pq-crystals/dilithium, ref/, public domain / CC0). Coefficients
 * are Int, and the only wide product, Montgomery multiplication's, goes through
 * [montgomeryMul] (the reference's 64-bit form off Kotlin/JS, 32-bit pieces with no `Long` on
 * it), so the arithmetic takes no branch on a value on any target.
 * The rejection loops (matrix, secret and challenge sampling, the signing restarts) are FIPS
 * 204's own: what they leak is independent of the key.
 */
internal object MlDsaPoly {
    const val N = 256
    const val Q = 8380417
    const val D = 13
    private const val QINV = 58728449 // q^-1 mod 2^32

    /** The widest field [packBits] and [unpackBits] take, so that an Int holds their accumulator. */
    private const val MAX_PACK_BITS = 24

    /** 1753^bitrev8(i) * 2^32 mod q, centred; [0] is unused (the reference's zetas table, computed). */
    val ZETAS: IntArray =
        IntArray(N).also { z ->
            val powers = LongArray(N)
            var r = 1L
            for (i in 0 until N) {
                powers[i] = r
                r = (r * 1753) % Q
            }
            val mont = (1L shl 32) % Q
            for (i in 0 until N) {
                var br = 0
                for (b in 0 until 8) br = br or (((i ushr b) and 1) shl (7 - b))
                var v = ((powers[br] * mont) % Q).toInt()
                if (v > Q / 2) v -= Q
                z[i] = v
            }
            z[0] = 0
        }

    /** a * b * 2^-32 mod q in (-q, q), for |a * b| < q * 2^31: montgomery_reduce(a * b). */
    fun mulMont(
        a: Int,
        b: Int,
    ): Int = montgomeryMul(a, b, Q, QINV)

    /** a mod q in (-6283009, 6283007], for a <= 2^31 - 2^22 - 1. */
    fun reduce32(a: Int): Int {
        val t = (a + (1 shl 22)) shr 23
        return a - t * Q
    }

    fun caddq(a: Int): Int = a + ((a shr 31) and Q)

    fun ntt(a: IntArray) {
        var k = 0
        var len = 128
        while (len > 0) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[++k]
                for (j in start until start + len) {
                    val t = mulMont(zeta, a[j + len])
                    a[j + len] = a[j] - t
                    a[j] = a[j] + t
                }
                start += 2 * len
            }
            len = len shr 1
        }
    }

    fun invNttToMont(a: IntArray) {
        val f = 41978 // mont^2 / 256
        var k = 256
        var len = 1
        while (len < N) {
            var start = 0
            while (start < N) {
                val zeta = -ZETAS[--k]
                for (j in start until start + len) {
                    val t = a[j]
                    a[j] = t + a[j + len]
                    a[j + len] = t - a[j + len]
                    a[j + len] = mulMont(zeta, a[j + len])
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until N) a[j] = mulMont(f, a[j])
    }

    fun pointwise(
        c: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N) c[i] = mulMont(a[i], b[i])
    }

    /** c = sum a[i] * b[i], pointwise in the NTT domain. */
    fun pointwiseAcc(
        c: IntArray,
        a: Array<IntArray>,
        b: Array<IntArray>,
    ) {
        pointwise(c, a[0], b[0])
        for (i in 1 until a.size) {
            val ai = a[i]
            val bi = b[i]
            for (j in 0 until N) c[j] += mulMont(ai[j], bi[j])
        }
    }

    /** c -= a * b, pointwise in the NTT domain: [pointwise] into a scratch polynomial and [sub], without the scratch. */
    fun subPointwise(
        c: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N) c[i] -= mulMont(a[i], b[i])
    }

    fun reduce(a: IntArray) {
        for (i in 0 until N) a[i] = reduce32(a[i])
    }

    fun caddq(a: IntArray) {
        for (i in 0 until N) a[i] = caddq(a[i])
    }

    fun add(
        c: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N) c[i] = a[i] + b[i]
    }

    fun sub(
        c: IntArray,
        a: IntArray,
        b: IntArray,
    ) {
        for (i in 0 until N) c[i] = a[i] - b[i]
    }

    fun shiftl(a: IntArray) {
        for (i in 0 until N) a[i] = a[i] shl D
    }

    /**
     * True when some coefficient has |a| >= [bound] (centred). As in the reference, which
     * coefficient fails may leak, its sign may not: the absolute value is taken by mask.
     */
    fun exceedsNorm(
        a: IntArray,
        bound: Int,
    ): Boolean {
        if (bound > (Q - 1) / 8) return true
        for (i in 0 until N) {
            var t = a[i] shr 31
            t = a[i] - (t and (2 * a[i]))
            if (t >= bound) return true
        }
        return false
    }

    /** SHAKE128's block, what [uniform] reads at a time. */
    const val SHAKE128_BLOCK_BYTES = 168

    /** SHAKE256's block, what [uniformEta2] reads at a time. */
    const val SHAKE256_BLOCK_BYTES = 136

    /** RejNTTPoly(rho || nonce): coefficients below q from SHAKE128, public input only. */
    fun uniform(
        a: IntArray,
        rho: ByteArray,
        nonce: Int,
    ): Unit = uniform(a, rho, nonce, Shake.shake128(), ByteArray(SHAKE128_BLOCK_BYTES))

    /**
     * [uniform] on the caller's SHAKE128 [xof] (reset first) and [SHAKE128_BLOCK_BYTES]-byte [buf],
     * so the k * l polynomials of A allocate them once (on Node.js an array over 64 bytes costs
     * 1-2 µs).
     */
    fun uniform(
        a: IntArray,
        rho: ByteArray,
        nonce: Int,
        xof: Shake,
        buf: ByteArray,
    ) {
        xof.reset()
        xof
            .update(rho)
            .update(nonce and 0xFF)
            .update(nonce ushr 8)
        var ctr = 0
        while (ctr < N) {
            xof.squeeze(buf, 0, SHAKE128_BLOCK_BYTES)
            var pos = 0
            while (ctr < N && pos + 3 <= SHAKE128_BLOCK_BYTES) {
                val t =
                    ((buf[pos].toInt() and 0xFF) or ((buf[pos + 1].toInt() and 0xFF) shl 8) or ((buf[pos + 2].toInt() and 0xFF) shl 16)) and
                        0x7FFFFF
                pos += 3
                if (t < Q) a[ctr++] = t
            }
        }
    }

    /** RejBoundedPoly for eta = 2 from SHAKE256(rho' || nonce). */
    fun uniformEta2(
        a: IntArray,
        rhoPrime: ByteArray,
        nonce: Int,
    ) {
        val xof = Shake.shake256()
        val buf = ByteArray(SHAKE256_BLOCK_BYTES)
        try {
            uniformEta2(a, rhoPrime, nonce, xof, buf)
        } finally {
            xof.reset()
            buf.fill(0)
        }
    }

    /**
     * [uniformEta2] on the caller's SHAKE256 [xof] (reset first) and [SHAKE256_BLOCK_BYTES]-byte
     * [buf]. Both hold secrets afterwards: the caller resets and wipes them when done.
     */
    fun uniformEta2(
        a: IntArray,
        rhoPrime: ByteArray,
        nonce: Int,
        xof: Shake,
        buf: ByteArray,
    ) {
        xof.reset()
        xof
            .update(rhoPrime)
            .update(nonce and 0xFF)
            .update(nonce ushr 8)
        var ctr = 0
        while (ctr < N) {
            xof.squeeze(buf, 0, SHAKE256_BLOCK_BYTES)
            var pos = 0
            while (ctr < N && pos < SHAKE256_BLOCK_BYTES) {
                var t0 = buf[pos].toInt() and 0x0F
                var t1 = (buf[pos].toInt() and 0xFF) ushr 4
                pos++
                if (t0 < 15) {
                    t0 -= ((205 * t0) ushr 10) * 5
                    a[ctr++] = 2 - t0
                }
                if (t1 < 15 && ctr < N) {
                    t1 -= ((205 * t1) ushr 10) * 5
                    a[ctr++] = 2 - t1
                }
            }
        }
    }

    /** SampleInBall(c~): tau coefficients of +-1, the rest 0. c~ is public. */
    fun challenge(
        c: IntArray,
        seed: ByteArray,
        tau: Int,
    ) {
        val xof = Shake.shake256().update(seed)
        // The first 64 bits, little-endian, are the signs: bit k for the k-th coefficient set.
        val signs = xof.squeeze(8)
        c.fill(0)
        val one = ByteArray(1)
        for (i in N - tau until N) {
            var b: Int
            do {
                xof.squeeze(one)
                b = one[0].toInt() and 0xFF
            } while (b > i)
            val k = i - (N - tau)
            c[i] = c[b]
            c[b] = 1 - 2 * ((signs[k ushr 3].toInt() ushr (k and 7)) and 1)
        }
    }

    /** Power2Round: a = a1 * 2^d + a0 with a0 in (-2^12, 2^12], for a in [0, q). */
    fun power2round(
        a1: IntArray,
        a0: IntArray,
        a: IntArray,
    ) {
        for (i in 0 until N) {
            val hi = (a[i] + (1 shl (D - 1)) - 1) shr D
            a0[i] = a[i] - (hi shl D)
            a1[i] = hi
        }
    }

    /**
     * Decompose for gamma2 = (q - 1) / 88: a = a1 * 2 * gamma2 + a0, a1 in [0, 43]. Each a[i]
     * is read before a1[i] and a0[i] are written, so [a1] may be [a] itself.
     */
    fun decompose88(
        a1: IntArray,
        a0: IntArray,
        a: IntArray,
    ) {
        for (i in 0 until N) {
            val x = a[i]
            val hi = highBits88(x)
            a0[i] = lowBits88(x, hi)
            a1[i] = hi
        }
    }

    private const val GAMMA2_88 = (Q - 1) / 88

    /** Decompose's a1 for gamma2 = (q - 1) / 88, for a in [0, q), by multiplication and mask. */
    private fun highBits88(a: Int): Int {
        var hi = (a + 127) shr 7
        hi = (hi * 11275 + (1 shl 23)) shr 24
        return hi xor (((43 - hi) shr 31) and hi)
    }

    /** Decompose's a0 given a1 = [hi], centred, by mask. */
    private fun lowBits88(
        a: Int,
        hi: Int,
    ): Int {
        val lo = a - hi * 2 * GAMMA2_88
        return lo - ((((Q - 1) / 2 - lo) shr 31) and Q)
    }

    /** [decompose88] for gamma2 = (q - 1) / 32: a1 in [0, 15]. */
    fun decompose32(
        a1: IntArray,
        a0: IntArray,
        a: IntArray,
    ) {
        for (i in 0 until N) {
            val x = a[i]
            val hi = highBits32(x)
            a0[i] = lowBits32(x, hi)
            a1[i] = hi
        }
    }

    private const val GAMMA2_32 = (Q - 1) / 32

    /** Decompose's a1 for gamma2 = (q - 1) / 32, for a in [0, q), by multiplication and mask. */
    private fun highBits32(a: Int): Int {
        val hi = (a + 127) shr 7
        return ((hi * 1025 + (1 shl 21)) shr 22) and 15
    }

    /** Decompose's a0 given a1 = [hi], centred, by mask. */
    private fun lowBits32(
        a: Int,
        hi: Int,
    ): Int {
        val lo = a - hi * 2 * GAMMA2_32
        return lo - ((((Q - 1) / 2 - lo) shr 31) and Q)
    }

    /** MakeHint for either [gamma2], by mask; returns how many hints are set. */
    fun makeHint(
        h: IntArray,
        a0: IntArray,
        a1: IntArray,
        gamma2: Int,
    ): Int {
        var count = 0
        for (i in 0 until N) {
            // 1 when a0 > gamma2, a0 < -gamma2, or (a0 == -gamma2 and a1 != 0).
            val above = (gamma2 - a0[i]) ushr 31
            val below = (a0[i] + gamma2) ushr 31
            val eq = isZero(a0[i] + gamma2)
            val a1nz = 1 - isZero(a1[i])
            val hint = above or below or (eq and a1nz)
            h[i] = hint
            count += hint
        }
        return count
    }

    /** 1 when [x] is zero, else 0, without a branch. */
    private fun isZero(x: Int): Int = ((x or -x) ushr 31) xor 1

    /**
     * UseHint for gamma2 = (q - 1) / 88 (verification only: public data). Reads each a[i]
     * before writing b[i], so [b] may be [a] itself.
     */
    fun useHint88(
        b: IntArray,
        a: IntArray,
        h: IntArray,
    ) {
        for (i in 0 until N) {
            val a1 = highBits88(a[i])
            b[i] =
                if (h[i] == 0) {
                    a1
                } else if (lowBits88(a[i], a1) > 0) {
                    if (a1 == 43) 0 else a1 + 1
                } else {
                    if (a1 == 0) 43 else a1 - 1
                }
        }
    }

    /** [useHint88] for gamma2 = (q - 1) / 32, whose a1 counts modulo 16. */
    fun useHint32(
        b: IntArray,
        a: IntArray,
        h: IntArray,
    ) {
        for (i in 0 until N) {
            val a1 = highBits32(a[i])
            b[i] =
                if (h[i] == 0) {
                    a1
                } else if (lowBits32(a[i], a1) > 0) {
                    (a1 + 1) and 15
                } else {
                    (a1 - 1) and 15
                }
        }
    }

    /** SimpleBitPack / BitPack: the low [bits] of each of [values], as a little-endian bit string. */
    fun packBits(
        out: ByteArray,
        off: Int,
        values: IntArray,
        bits: Int,
    ) {
        // An Int accumulator: it holds at most 7 + bits <= 31 bits.
        require(bits <= MAX_PACK_BITS) { "bit width $bits over $MAX_PACK_BITS: the Int accumulator would overflow" }
        var acc = 0
        var accBits = 0
        var o = off
        val mask = (1 shl bits) - 1
        for (v in values) {
            acc = acc or ((v and mask) shl accBits)
            accBits += bits
            while (accBits >= 8) {
                out[o++] = acc.toByte()
                acc = acc ushr 8
                accBits -= 8
            }
        }
    }

    /** [packBits] for 4 bits (ML-DSA-87's w1, whose values are in [0, 15]): two values into every byte. */
    fun pack4(
        out: ByteArray,
        off: Int,
        v: IntArray,
    ) {
        for (i in 0 until N / 2) out[off + i] = (v[2 * i] or (v[2 * i + 1] shl 4)).toByte()
    }

    /** [packBits] for 6 bits (ML-DSA-44's w1, whose values are in [0, 43]): four values into every three bytes. */
    fun pack6(
        out: ByteArray,
        off: Int,
        v: IntArray,
    ) {
        for (i in 0 until N / 4) {
            val o = off + 3 * i
            val v0 = v[4 * i]
            val v1 = v[4 * i + 1]
            val v2 = v[4 * i + 2]
            val v3 = v[4 * i + 3]
            out[o] = (v0 or (v1 shl 6)).toByte()
            out[o + 1] = ((v1 ushr 2) or (v2 shl 4)).toByte()
            out[o + 2] = ((v2 ushr 4) or (v3 shl 2)).toByte()
        }
    }

    /** [unpackBits] for 20 bits (ML-DSA-87's z and mask y): two values from every five bytes. */
    fun unpack20(
        values: IntArray,
        input: ByteArray,
        off: Int,
    ) {
        for (i in 0 until N / 2) {
            val o = off + 5 * i
            val b0 = input[o].toInt() and 0xFF
            val b1 = input[o + 1].toInt() and 0xFF
            val b2 = input[o + 2].toInt() and 0xFF
            val b3 = input[o + 3].toInt() and 0xFF
            val b4 = input[o + 4].toInt() and 0xFF
            values[2 * i] = (b0 or (b1 shl 8) or (b2 shl 16)) and 0xFFFFF
            values[2 * i + 1] = (b2 ushr 4) or (b3 shl 4) or (b4 shl 12)
        }
    }

    /** [unpackBits] for 18 bits (ML-DSA-44's z and mask y): four values from every nine bytes. */
    fun unpack18(
        values: IntArray,
        input: ByteArray,
        off: Int,
    ) {
        for (i in 0 until N / 4) {
            val o = off + 9 * i
            val b0 = input[o].toInt() and 0xFF
            val b1 = input[o + 1].toInt() and 0xFF
            val b2 = input[o + 2].toInt() and 0xFF
            val b3 = input[o + 3].toInt() and 0xFF
            val b4 = input[o + 4].toInt() and 0xFF
            val b5 = input[o + 5].toInt() and 0xFF
            val b6 = input[o + 6].toInt() and 0xFF
            val b7 = input[o + 7].toInt() and 0xFF
            val b8 = input[o + 8].toInt() and 0xFF
            values[4 * i] = (b0 or (b1 shl 8) or (b2 shl 16)) and 0x3FFFF
            values[4 * i + 1] = ((b2 ushr 2) or (b3 shl 6) or (b4 shl 14)) and 0x3FFFF
            values[4 * i + 2] = ((b4 ushr 4) or (b5 shl 4) or (b6 shl 12)) and 0x3FFFF
            values[4 * i + 3] = ((b6 ushr 6) or (b7 shl 2) or (b8 shl 10)) and 0x3FFFF
        }
    }

    /** The inverse of [packBits]: [N] values of [bits] bits each, unsigned. */
    fun unpackBits(
        values: IntArray,
        input: ByteArray,
        off: Int,
        bits: Int,
    ) {
        // An Int accumulator: it holds at most 7 + bits <= 31 bits.
        require(bits <= MAX_PACK_BITS) { "bit width $bits over $MAX_PACK_BITS: the Int accumulator would overflow" }
        var acc = 0
        var accBits = 0
        var o = off
        val mask = (1 shl bits) - 1
        for (i in 0 until N) {
            while (accBits < bits) {
                acc = acc or ((input[o++].toInt() and 0xFF) shl accBits)
                accBits += 8
            }
            values[i] = acc and mask
            acc = acc ushr bits
            accBits -= bits
        }
    }
}
