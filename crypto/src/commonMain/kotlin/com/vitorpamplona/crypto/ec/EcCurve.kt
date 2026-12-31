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
package com.vitorpamplona.crypto.ec

import com.vitorpamplona.crypto.random.RandomInstance

/*
 * The group law follows Renes, Costello and Batina, "Complete addition formulas for prime
 * order elliptic curves" (EUROCRYPT 2016), Algorithms 4 and 6 for a = -3: complete, so the
 * same steps add any two points, equal ones and the identity included, with no branch that
 * could depend on a secret.
 */

/**
 * A curve y^2 = x^3 - 3x + b of prime order over [field], which [P256] and [P384] each hold one
 * of: the group law, the scalar multiplications and Diffie-Hellman with its checks. The public
 * objects document the operations. [b], [gx] and [gy] are in [field]'s Montgomery domain.
 */
internal class EcCurve(
    /** The curve's name, for messages. */
    private val name: String,
    private val field: EcField,
    private val b: LongArray,
    private val gx: LongArray,
    private val gy: LongArray,
    /** n, the order of the group G generates (SEC 2), in big-endian hex. */
    order: String,
) {
    /** The bytes of a private key, a coordinate and a shared secret. */
    private val size = field.size

    private val publicKeySize = 1 + 2 * size

    private val order = ByteArray(size) { order.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** A private scalar drawn uniformly from [1, n-1] by [RandomInstance], by rejection. */
    fun randomScalar(): ByteArray {
        while (true) {
            val privateKey = RandomInstance.bytes(size)
            if (isValidScalar(privateKey)) return privateKey
            privateKey.fill(0)
        }
    }

    fun publicFromPrivate(privateKey: ByteArray): ByteArray {
        requireScalar(privateKey)
        val point = generatorMult(privateKey)
        val out = ByteArray(publicKeySize)
        out[0] = 0x04
        toAffine(point, out, 1, withY = true)
        point.wipe()
        return out
    }

    fun dh(
        privateKey: ByteArray,
        peerPublicKey: ByteArray,
    ): ByteArray {
        requireScalar(privateKey)
        val peer = decodePoint(peerPublicKey)
        val shared = scalarMult(privateKey, peer)
        // Unreachable for a valid scalar and point (prime order), checked all the same.
        require(field.isZero(shared.z) == 0) { "$name shared point is the point at infinity" }
        val out = ByteArray(size)
        toAffine(shared, out, 0, withY = false)
        shared.wipe()
        return out
    }

    private fun requireScalar(privateKey: ByteArray) {
        require(privateKey.size == size) { "$name private key must be $size bytes, was ${privateKey.size}" }
        require(isValidScalar(privateKey)) { "$name private key must be in [1, n-1]" }
    }

    /**
     * Whether the big-endian [k] of [size] bytes is in [1, n-1]: k - n borrows, and k is not zero.
     * Computed over every byte, so the time says nothing about where k and n differ.
     */
    fun isValidScalar(k: ByteArray): Boolean {
        var borrow = 0
        var any = 0
        for (i in size - 1 downTo 0) {
            val ki = k[i].toInt() and 0xFF
            borrow = ((ki - (order[i].toInt() and 0xFF) - borrow) ushr 31) and 1
            any = any or ki
        }
        return (borrow and ((any or -any) ushr 31)) == 1
    }

    /** The point [encoded] holds, after RFC 8446 §4.2.8.2's checks; public data, so they may branch. */
    private fun decodePoint(encoded: ByteArray): EcPoint {
        require(encoded.size == publicKeySize) { "$name public key must be $publicKeySize bytes, was ${encoded.size}" }
        require(encoded[0] == 0x04.toByte()) { "$name public key must be an uncompressed point (0x04)" }
        require(belowP(encoded, 1) && belowP(encoded, 1 + size)) { "$name public key has a coordinate at or above p" }
        val x = field.fromBytes(encoded, 1)
        val y = field.fromBytes(encoded, 1 + size)
        field.toMontgomery(x, x)
        field.toMontgomery(y, y)
        require(isOnCurve(x, y)) { "$name public key is not on the curve" }
        return EcPoint(field, x, y, field.one.copyOf())
    }

    /** Whether the [size] big-endian bytes at [offset] are below p. */
    private fun belowP(
        bytes: ByteArray,
        offset: Int,
    ): Boolean {
        for (i in 0 until size) {
            val a = bytes[offset + i].toInt() and 0xFF
            val b = field.modulus[i].toInt() and 0xFF
            if (a != b) return a < b
        }
        return false
    }

    /** Writes x (and y, if [withY]) of the affine form of [point] into [out] at [offset]. */
    private fun toAffine(
        point: EcPoint,
        out: ByteArray,
        offset: Int,
        withY: Boolean,
    ) {
        val zInverse = field.zero()
        val coordinate = field.zero()
        field.invert(zInverse, point.z)
        field.mul(coordinate, point.x, zInverse)
        field.fromMontgomery(coordinate, coordinate)
        field.toBytes(coordinate, out, offset)
        if (withY) {
            field.mul(coordinate, point.y, zInverse)
            field.fromMontgomery(coordinate, coordinate)
            field.toBytes(coordinate, out, offset + size)
        }
        zInverse.fill(0)
        coordinate.fill(0)
    }

    /** The generator G. */
    fun generator() = EcPoint(field, gx.copyOf(), gy.copyOf(), field.one.copyOf())

    /** out = p + q, by RCB Algorithm 4. [out] may be [p] or [q]. */
    fun add(
        out: EcPoint,
        p: EcPoint,
        q: EcPoint,
    ) {
        val t0 = field.zero()
        val t1 = field.zero()
        val t2 = field.zero()
        val t3 = field.zero()
        val t4 = field.zero()
        val x3 = field.zero()
        val y3 = field.zero()
        val z3 = field.zero()
        field.mul(t0, p.x, q.x)
        field.mul(t1, p.y, q.y)
        field.mul(t2, p.z, q.z)
        field.add(t3, p.x, p.y)
        field.add(t4, q.x, q.y)
        field.mul(t3, t3, t4)
        field.add(t4, t0, t1)
        field.sub(t3, t3, t4)
        field.add(t4, p.y, p.z)
        field.add(x3, q.y, q.z)
        field.mul(t4, t4, x3)
        field.add(x3, t1, t2)
        field.sub(t4, t4, x3)
        field.add(x3, p.x, p.z)
        field.add(y3, q.x, q.z)
        field.mul(x3, x3, y3)
        field.add(y3, t0, t2)
        field.sub(y3, x3, y3)
        field.mul(z3, b, t2)
        field.sub(x3, y3, z3)
        field.add(z3, x3, x3)
        field.add(x3, x3, z3)
        field.sub(z3, t1, x3)
        field.add(x3, t1, x3)
        field.mul(y3, b, y3)
        field.add(t1, t2, t2)
        field.add(t2, t1, t2)
        field.sub(y3, y3, t2)
        field.sub(y3, y3, t0)
        field.add(t1, y3, y3)
        field.add(y3, t1, y3)
        field.add(t1, t0, t0)
        field.add(t0, t1, t0)
        field.sub(t0, t0, t2)
        field.mul(t1, t4, y3)
        field.mul(t2, t0, y3)
        field.mul(y3, x3, z3)
        field.add(y3, y3, t2)
        field.mul(x3, t3, x3)
        field.sub(x3, x3, t1)
        field.mul(z3, t4, z3)
        field.mul(t1, t3, t0)
        field.add(z3, z3, t1)
        x3.copyInto(out.x)
        y3.copyInto(out.y)
        z3.copyInto(out.z)
        wipe(t0, t1, t2, t3, t4, x3, y3, z3)
    }

    /** out = 2p, by RCB Algorithm 6. [out] may be [p]. */
    fun double(
        out: EcPoint,
        p: EcPoint,
    ) {
        val t0 = field.zero()
        val t1 = field.zero()
        val t2 = field.zero()
        val t3 = field.zero()
        val x3 = field.zero()
        val y3 = field.zero()
        val z3 = field.zero()
        field.sqr(t0, p.x)
        field.sqr(t1, p.y)
        field.sqr(t2, p.z)
        field.mul(t3, p.x, p.y)
        field.add(t3, t3, t3)
        field.mul(z3, p.x, p.z)
        field.add(z3, z3, z3)
        field.mul(y3, b, t2)
        field.sub(y3, y3, z3)
        field.add(x3, y3, y3)
        field.add(y3, x3, y3)
        field.sub(x3, t1, y3)
        field.add(y3, t1, y3)
        field.mul(y3, x3, y3)
        field.mul(x3, x3, t3)
        field.add(t3, t2, t2)
        field.add(t2, t2, t3)
        field.mul(z3, b, z3)
        field.sub(z3, z3, t2)
        field.sub(z3, z3, t0)
        field.add(t3, z3, z3)
        field.add(z3, z3, t3)
        field.add(t3, t0, t0)
        field.add(t0, t3, t0)
        field.sub(t0, t0, t2)
        field.mul(t0, t0, z3)
        field.add(y3, y3, t0)
        field.mul(t0, p.y, p.z)
        field.add(t0, t0, t0)
        field.mul(z3, t0, z3)
        field.sub(x3, x3, z3)
        field.mul(z3, t0, t1)
        field.add(z3, z3, z3)
        field.add(z3, z3, z3)
        x3.copyInto(out.x)
        y3.copyInto(out.y)
        z3.copyInto(out.z)
        wipe(t0, t1, t2, t3, x3, y3, z3)
    }

    private fun wipe(vararg temporaries: LongArray) {
        for (t in temporaries) t.fill(0)
    }

    /**
     * out = the [table] entry (an [EcPoint.toLimbs]) at the secret [index]: every entry is read,
     * under a mask that keeps only that one. One loop over all the limbs of a point, with no
     * call into [field]: this runs for every nibble of a scalar.
     */
    private fun select(
        out: EcPoint,
        table: Array<LongArray>,
        index: Int,
        scratch: LongArray,
    ) {
        scratch.fill(0)
        for (i in table.indices) {
            val entry = table[i]
            val mask = -equal(i, index).toLong()
            for (j in scratch.indices) scratch[j] = scratch[j] or (entry[j] and mask)
        }
        out.fromLimbs(scratch)
    }

    /**
     * [k]P for a big-endian scalar of [size] bytes, by a fixed 4-bit window: 4 doublings and one
     * addition of a table entry per nibble, the entry picked by reading all 16 under masks.
     * Every scalar takes the same steps; the identity at the start and nibbles of 0 are
     * handled by the complete formulas.
     */
    fun scalarMult(
        k: ByteArray,
        p: EcPoint,
    ): EcPoint {
        val q = EcPoint(field)
        val t = EcPoint(field)
        val table =
            Array(16) { i ->
                if (i > 0) add(t, t, p)
                t.toLimbs()
            }
        val scratch = LongArray(table[0].size)
        for (byte in k) {
            for (nibble in intArrayOf((byte.toInt() ushr 4) and 15, byte.toInt() and 15)) {
                double(q, q)
                double(q, q)
                double(q, q)
                double(q, q)
                select(t, table, nibble, scratch)
                add(q, q, t)
            }
        }
        t.wipe()
        scratch.fill(0)
        for (entry in table) entry.fill(0)
        return q
    }

    /**
     * The comb table for [generatorMult]: entry d is the sum of 2^(2·size·t)·G over the bits t
     * of d (0..3), so entry 0 is the identity. Public values, built once on first use and never
     * written after.
     */
    private val generatorComb: Array<LongArray> by lazy {
        val teeth = Array(4) { generator() }
        for (t in 1 until 4) {
            teeth[t].copyFrom(teeth[t - 1])
            repeat(2 * size) { double(teeth[t], teeth[t]) }
        }
        val table = Array(16) { EcPoint(field) }
        for (d in 1 until 16) {
            val top = 31 - d.countLeadingZeroBits()
            add(table[d], table[d xor (1 shl top)], teeth[top])
        }
        Array(16) { table[it].toLimbs() }
    }

    /**
     * [k]G for a big-endian scalar of [size] bytes, by a four-tooth comb over [generatorComb]: with
     * c = 2·size, a quarter of k's bits, bits i, i+c, i+2c and i+3c pick one entry for column i, so
     * c doublings and c additions replace [scalarMult]'s 4c and c. The entry is read under masks,
     * like [scalarMult]'s, and every scalar takes the same steps.
     */
    fun generatorMult(k: ByteArray): EcPoint {
        val table = generatorComb
        val columns = 2 * size
        val q = EcPoint(field)
        val t = EcPoint(field)
        val scratch = LongArray(table[0].size)
        for (i in columns - 1 downTo 0) {
            double(q, q)
            val digit = bit(k, i) or (bit(k, i + columns) shl 1) or (bit(k, i + 2 * columns) shl 2) or (bit(k, i + 3 * columns) shl 3)
            select(t, table, digit, scratch)
            add(q, q, t)
        }
        t.wipe()
        scratch.fill(0)
        return q
    }

    /** Bit [i] (0 the least significant) of the big-endian [k]: [i] is public. */
    private fun bit(
        k: ByteArray,
        i: Int,
    ): Int = (k[size - 1 - i / 8].toInt() ushr (i % 8)) and 1

    /** 1 when a == b, else 0, for a and b in 0..15. No branch. */
    private fun equal(
        a: Int,
        b: Int,
    ): Int = ((a xor b) - 1) ushr 31

    /** Whether affine (x, y), in the Montgomery domain, is on y^2 = x^3 - 3x + b. */
    fun isOnCurve(
        x: LongArray,
        y: LongArray,
    ): Boolean {
        val rhs = field.zero()
        val threeX = field.zero()
        field.sqr(rhs, x)
        field.mul(rhs, rhs, x)
        field.add(threeX, x, x)
        field.add(threeX, threeX, x)
        field.sub(rhs, rhs, threeX)
        field.add(rhs, rhs, b)
        val lhs = field.zero()
        field.sqr(lhs, y)
        return lhs.contentEquals(rhs)
    }
}

/**
 * A point of an [EcCurve] in projective coordinates (X:Y:Z), x = X/Z and y = Y/Z, each coordinate
 * in [field]'s Montgomery domain. The identity is (0:1:0).
 */
internal class EcPoint(
    field: EcField,
    val x: LongArray = field.zero(),
    val y: LongArray = field.one.copyOf(),
    val z: LongArray = field.zero(),
) {
    fun copyFrom(other: EcPoint) {
        other.x.copyInto(x)
        other.y.copyInto(y)
        other.z.copyInto(z)
    }

    fun wipe() {
        x.fill(0)
        y.fill(0)
        z.fill(0)
    }

    /** The limbs of X, Y and Z in one array, as [EcCurve] keeps its tables. */
    fun toLimbs(): LongArray = x + y + z

    /** This point from its [toLimbs]. */
    fun fromLimbs(limbs: LongArray) {
        limbs.copyInto(x, 0, 0, x.size)
        limbs.copyInto(y, 0, x.size, 2 * x.size)
        limbs.copyInto(z, 0, 2 * x.size, 3 * x.size)
    }
}
