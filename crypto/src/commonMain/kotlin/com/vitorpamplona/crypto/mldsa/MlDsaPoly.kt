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

import com.vitorpamplona.crypto.mul64
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.toUnsignedLong

/*
 * The ring arithmetic of FIPS 204 (ML-DSA), ported from the CRYSTALS-Dilithium reference
 * implementation (github.com/pq-crystals/dilithium, ref/, public domain / CC0). Coefficients
 * are Int; 64-bit products go through [mul64] (a plain multiply off Kotlin/JS) and signed
 * widening through [widen], so the arithmetic takes no branch on a value on any target.
 * The rejection loops (matrix, secret and challenge sampling, the signing restarts) are FIPS
 * 204's own: what they leak is independent of the key.
 */
internal object MlDsaPoly {
    const val N = 256
    const val Q = 8380417
    const val D = 13
    private const val QINV = 58728449 // q^-1 mod 2^32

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

    /** [x] sign-extended to a Long, with no branch on its sign (Kotlin/JS's toLong() has one). */
    fun widen(x: Int): Long = x.toUnsignedLong() - ((x ushr 31).toLong() shl 32)

    /** a * 2^-32 mod q in (-q, q), for |a| < q * 2^31. */
    fun montgomeryReduce(a: Long): Int {
        val t = a.toInt() * QINV
        return ((a - mul64(widen(t), Q.toLong())) ushr 32).toInt()
    }

    fun mulMont(
        a: Int,
        b: Int,
    ): Int = montgomeryReduce(mul64(widen(a), widen(b)))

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
        val t = IntArray(N)
        pointwise(c, a[0], b[0])
        for (i in 1 until a.size) {
            pointwise(t, a[i], b[i])
            for (j in 0 until N) c[j] += t[j]
        }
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

    /** RejNTTPoly(rho || nonce): coefficients below q from SHAKE128, public input only. */
    fun uniform(
        a: IntArray,
        rho: ByteArray,
        nonce: Int,
    ) {
        val xof =
            Shake
                .shake128()
                .update(rho)
                .update(nonce and 0xFF)
                .update(nonce ushr 8)
        val buf = ByteArray(168)
        var ctr = 0
        while (ctr < N) {
            xof.squeeze(buf)
            var pos = 0
            while (ctr < N && pos + 3 <= buf.size) {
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
        val buf = ByteArray(136)
        try {
            xof
                .update(rhoPrime)
                .update(nonce and 0xFF)
                .update(nonce ushr 8)
            var ctr = 0
            while (ctr < N) {
                xof.squeeze(buf)
                var pos = 0
                while (ctr < N && pos < buf.size) {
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
        } finally {
            xof.reset()
            buf.fill(0)
        }
    }

    /** SampleInBall(c~): tau coefficients of +-1, the rest 0. c~ is public. */
    fun challenge(
        c: IntArray,
        seed: ByteArray,
        tau: Int,
    ) {
        val xof = Shake.shake256().update(seed)
        val first = xof.squeeze(8)
        var signs = 0L
        for (i in 0 until 8) signs = signs or ((first[i].toInt() and 0xFF).toLong() shl (8 * i))
        c.fill(0)
        val one = ByteArray(1)
        for (i in N - tau until N) {
            var b: Int
            do {
                xof.squeeze(one)
                b = one[0].toInt() and 0xFF
            } while (b > i)
            c[i] = c[b]
            c[b] = 1 - 2 * (signs and 1L).toInt()
            signs = signs ushr 1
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

    /** Decompose for gamma2 = (q - 1) / 88: a = a1 * 2 * gamma2 + a0, a1 in [0, 43]. */
    fun decompose88(
        a1: IntArray,
        a0: IntArray,
        a: IntArray,
    ) {
        val gamma2 = (Q - 1) / 88
        for (i in 0 until N) {
            var hi = (a[i] + 127) shr 7
            hi = (hi * 11275 + (1 shl 23)) shr 24
            hi = hi xor (((43 - hi) shr 31) and hi)
            var lo = a[i] - hi * 2 * gamma2
            lo -= (((Q - 1) / 2 - lo) shr 31) and Q
            a0[i] = lo
            a1[i] = hi
        }
    }

    /** MakeHint for gamma2 = (q - 1) / 88, by mask; returns how many hints are set. */
    fun makeHint88(
        h: IntArray,
        a0: IntArray,
        a1: IntArray,
    ): Int {
        val gamma2 = (Q - 1) / 88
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

    /** UseHint for gamma2 = (q - 1) / 88 (verification only: public data). */
    fun useHint88(
        b: IntArray,
        a: IntArray,
        h: IntArray,
    ) {
        val a1 = IntArray(N)
        val a0 = IntArray(N)
        decompose88(a1, a0, a)
        for (i in 0 until N) {
            b[i] =
                if (h[i] == 0) {
                    a1[i]
                } else if (a0[i] > 0) {
                    if (a1[i] == 43) 0 else a1[i] + 1
                } else {
                    if (a1[i] == 0) 43 else a1[i] - 1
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
        var acc = 0L
        var accBits = 0
        var o = off
        val mask = (1L shl bits) - 1
        for (v in values) {
            acc = acc or ((v.toUnsignedLong() and mask) shl accBits)
            accBits += bits
            while (accBits >= 8) {
                out[o++] = acc.toByte()
                acc = acc ushr 8
                accBits -= 8
            }
        }
    }

    /** The inverse of [packBits]: [N] values of [bits] bits each, unsigned. */
    fun unpackBits(
        values: IntArray,
        input: ByteArray,
        off: Int,
        bits: Int,
    ) {
        var acc = 0L
        var accBits = 0
        var o = off
        val mask = (1L shl bits) - 1
        for (i in 0 until N) {
            while (accBits < bits) {
                acc = acc or ((input[o++].toInt() and 0xFF).toLong() shl accBits)
                accBits += 8
            }
            values[i] = (acc and mask).toInt()
            acc = acc ushr bits
            accBits -= bits
        }
    }
}
