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
 * The group law adds by Renes, Costello and Batina, "Complete addition formulas for prime order
 * elliptic curves" (EUROCRYPT 2016), Algorithm 4 for a = -3: complete, so the same steps add any
 * two points, equal ones and the identity included, with no branch that could depend on a secret.
 * Doublings, most of a scalar multiplication, run in Jacobian coordinates, 8 products each where
 * the paper's complete doubling takes 13. They are right for every point of a curve of odd order
 * but the identity, which [EcCurve.double] puts right under a mask.
 */

/**
 * A curve y^2 = x^3 - 3x + b of prime order over [field], which [P256] and [P384] each hold one
 * of: the group law, the scalar multiplications and Diffie-Hellman with its checks. The public
 * objects document the operations. [b], [gx] and [gy] are in [field]'s Montgomery domain.
 */
internal class EcCurve<E>(
    /** The curve's name, for messages. */
    private val name: String,
    private val field: EcField<E>,
    private val b: E,
    private val gx: E,
    private val gy: E,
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
    fun decodePoint(encoded: ByteArray): EcPoint<E> {
        require(encoded.size == publicKeySize) { "$name public key must be $publicKeySize bytes, was ${encoded.size}" }
        require(encoded[0] == 0x04.toByte()) { "$name public key must be an uncompressed point (0x04)" }
        require(belowP(encoded, 1) && belowP(encoded, 1 + size)) { "$name public key has a coordinate at or above p" }
        val x = field.fromBytes(encoded, 1)
        val y = field.fromBytes(encoded, 1 + size)
        field.toMontgomery(x, x)
        field.toMontgomery(y, y)
        require(isOnCurve(x, y)) { "$name public key is not on the curve" }
        return EcPoint(field, x, y, copyOf(field.one))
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
        point: EcPoint<E>,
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
        field.wipe(zInverse)
        field.wipe(coordinate)
    }

    private fun copyOf(a: E): E = field.zero().also { field.copy(it, 0, a, 0) }

    /** The generator G. */
    fun generator() = EcPoint(field, copyOf(gx), copyOf(gy), copyOf(field.one))

    /**
     * The eight field elements [add] and [double] work in: one set for a whole scalar
     * multiplication, which [wipe]s it at the end. What they hold on entry doesn't matter.
     */
    class Scratch<E>(
        private val field: EcField<E>,
    ) {
        val t0 = field.zero()
        val t1 = field.zero()
        val t2 = field.zero()
        val t3 = field.zero()
        val t4 = field.zero()
        val x = field.zero()
        val y = field.zero()
        val z = field.zero()

        fun wipe() {
            field.wipe(t0)
            field.wipe(t1)
            field.wipe(t2)
            field.wipe(t3)
            field.wipe(t4)
            field.wipe(x)
            field.wipe(y)
            field.wipe(z)
        }
    }

    /**
     * out = p + q, by RCB Algorithm 4. [out] may be [p] or [q]. The [EcField.reduce]s are where a sum
     * would outgrow the product it goes into.
     */
    fun add(
        out: EcPoint<E>,
        p: EcPoint<E>,
        q: EcPoint<E>,
        scratch: Scratch<E> = Scratch(field),
    ) {
        val t0 = scratch.t0
        val t1 = scratch.t1
        val t2 = scratch.t2
        val t3 = scratch.t3
        val t4 = scratch.t4
        val x3 = scratch.x
        val y3 = scratch.y
        val z3 = scratch.z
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
        field.reduce(x3)
        field.add(z3, x3, x3)
        field.add(x3, x3, z3)
        field.sub(z3, t1, x3)
        field.add(x3, t1, x3)
        field.reduce(x3)
        field.mul(y3, b, y3)
        field.add(t1, t2, t2)
        field.add(t2, t1, t2)
        field.sub(y3, y3, t2)
        field.sub(y3, y3, t0)
        field.reduce(y3)
        field.add(t1, y3, y3)
        field.add(y3, t1, y3)
        field.add(t1, t0, t0)
        field.add(t0, t1, t0)
        field.sub(t0, t0, t2)
        field.mul(t1, t4, y3)
        field.mul(t2, t0, y3)
        field.mul(out.y, x3, z3)
        field.add(out.y, out.y, t2)
        field.reduce(out.y)
        field.mul(out.x, t3, x3)
        field.sub(out.x, out.x, t1)
        field.mul(out.z, t4, z3)
        field.mul(t1, t3, t0)
        field.add(out.z, out.z, t1)
        field.reduce(out.z)
    }

    /**
     * out = 2^[times]·p. [out] may be [p].
     *
     * (X:Y:Z) is (XZ : YZ^2 : Z) in Jacobian coordinates, x = X/Z^2 and y = Y/Z^3, where a doubling
     * for a = -3 is, with A = 3(X - Z^2)(X + Z^2) and B = 4XY^2,
     * X' = A^2 - 2B, Y' = A(B - X') - 8Y^4, Z' = 2YZ. And (X:Y:Z) there is (XZ : Y : Z^3) here.
     *
     * No doubling of a point other than the identity gives the identity, the order being odd. The
     * identity (Z = 0) stays at Z = 0, and comes back as (0:0:0): its Y is then set to 1, by mask.
     */
    fun double(
        out: EcPoint<E>,
        p: EcPoint<E>,
        times: Int = 1,
        scratch: Scratch<E> = Scratch(field),
    ) {
        val zz = scratch.t0
        val yy = scratch.t1
        val b4 = scratch.t2
        val a = scratch.t3
        val t = scratch.t4
        val x = scratch.x
        val y = scratch.y
        val z = scratch.z
        field.sqr(zz, p.z)
        field.mul(x, p.x, p.z)
        field.mul(y, p.y, zz)
        field.copy(z, 0, p.z, 0)
        for (i in 0 until times) {
            if (i > 0) field.sqr(zz, z)
            field.sqr(yy, y)
            field.add(yy, yy, yy)
            field.mul(z, y, z)
            field.add(z, z, z)
            field.add(b4, x, x)
            field.mul(b4, b4, yy)
            field.sub(a, x, zz)
            field.add(t, x, zz)
            field.mul(a, a, t)
            field.add(t, a, a)
            field.add(a, t, a)
            field.sqr(x, a)
            field.sub(x, x, b4)
            field.sub(x, x, b4)
            field.sub(y, b4, x)
            field.mul(y, a, y)
            field.sqr(yy, yy)
            field.sub(y, y, yy)
            field.sub(y, y, yy)
        }
        field.sqr(zz, z)
        field.mul(out.x, x, z)
        field.mul(out.z, zz, z)
        field.copy(out.y, 0, y, 0)
        field.setOneIf(out.y, -field.isZero(z))
        field.reduce(out.y)
    }

    /** t = the [table] entry (see [put]) at the secret [index], read without revealing it. [row] is a [EcField.table] of 3. */
    private fun select(
        t: EcPoint<E>,
        table: E,
        index: Int,
        row: E,
    ) {
        field.select(row, table, index)
        field.copy(t.x, 0, row, 0)
        field.copy(t.y, 0, row, 1)
        field.copy(t.z, 0, row, 2)
    }

    /** Writes [p] to entry [index] of a [table] of points: X, Y and Z in a row. */
    private fun put(
        table: E,
        index: Int,
        p: EcPoint<E>,
    ) {
        field.copy(table, 3 * index, p.x, 0)
        field.copy(table, 3 * index + 1, p.y, 0)
        field.copy(table, 3 * index + 2, p.z, 0)
    }

    /**
     * [k]P for a big-endian scalar of [size] bytes, by a fixed window of [WINDOW] bits in signed
     * digits: k = sum d·2^([WINDOW]·i) with each d in -16..16, so a table of 0P to 16P holds them
     * all, negation being free. Each digit takes [WINDOW] doublings and one addition of a table
     * entry, picked by reading all 17 under masks and negated under one. Every scalar takes the same
     * steps; the identity at the start and digits of 0 are handled by the complete formulas.
     */
    fun scalarMult(
        k: ByteArray,
        p: EcPoint<E>,
    ): EcPoint<E> {
        val scratch = Scratch(field)
        val q = EcPoint(field)
        val t = EcPoint(field)
        val table = field.table(3 * (HALF_WINDOW + 1))
        for (i in 0..HALF_WINDOW) {
            if (i > 0) add(t, t, p, scratch)
            put(table, i, t)
        }
        val row = field.table(3)
        // One bit more than k has, so that the top digit is not negative.
        val digits = 8 * size / WINDOW + 1
        for (i in digits - 1 downTo 0) {
            if (i < digits - 1) double(q, q, WINDOW, scratch)
            // Booth's recoding: the digit's bits and the top one of the digit below, which carries.
            var bits = 0
            for (j in WINDOW downTo 0) bits = (bits shl 1) or bit(k, WINDOW * i + j - 1)
            val negative = -(bits ushr WINDOW)
            val magnitude = (((bits xor negative) and (2 * HALF_WINDOW - 1)) + 1) ushr 1
            select(t, table, magnitude, row)
            field.negateIf(t.y, negative)
            add(q, q, t, scratch)
        }
        t.wipe()
        scratch.wipe()
        field.wipe(row)
        field.wipe(table)
        return q
    }

    /** The columns of [generatorMult]'s comb: the bits of k between two of its teeth. */
    private val columns = (8 * size + TEETH - 1) / TEETH

    /** The columns each of the [COMBS] tables covers. */
    private val span = (columns + COMBS - 1) / COMBS

    /**
     * The tables for [generatorMult]: entry d of table j is the sum of 2^([columns]·t + [span]·j)·G over
     * the bits t of d, so entry 0 is the identity. Public values, built once on first use and never
     * written after: 4 tables of 32 points, 21 KiB for P-384.
     */
    private val generatorCombs: List<E> by lazy {
        val scratch = Scratch(field)
        // The powers of two of G that the tables add up, in increasing order.
        val powers = ArrayList<EcPoint<E>>(TEETH * COMBS)
        val power = generator()
        var exponent = 0
        for (t in 0 until TEETH) {
            for (j in 0 until COMBS) {
                val next = columns * t + span * j
                double(power, power, next - exponent, scratch)
                exponent = next
                powers += EcPoint(field).also { it.copyFrom(power) }
            }
        }
        List(COMBS) { j ->
            val points = Array(1 shl TEETH) { EcPoint(field) }
            val table = field.table(3 * points.size)
            for (d in points.indices) {
                if (d > 0) {
                    val top = 31 - d.countLeadingZeroBits()
                    add(points[d], points[d xor (1 shl top)], powers[COMBS * top + j], scratch)
                }
                put(table, d, points[d])
            }
            table
        }
    }

    /**
     * [k]G for a big-endian scalar of [size] bytes, by [COMBS] combs of [TEETH] teeth: the bits of k
     * that are [columns] apart pick one table entry, and columns [span] apart share their doublings.
     * So [span] doublings and [columns] additions, 20 and 77 for P-384, replace [scalarMult]'s 380 and 77.
     * The entry is read under masks, like [scalarMult]'s, and every scalar takes the same steps.
     */
    fun generatorMult(k: ByteArray): EcPoint<E> {
        val tables = generatorCombs
        val scratch = Scratch(field)
        val q = EcPoint(field)
        val t = EcPoint(field)
        val row = field.table(3)
        for (i in span - 1 downTo 0) {
            if (i < span - 1) double(q, q, 1, scratch)
            for (j in 0 until COMBS) {
                val column = i + span * j
                if (column >= columns) continue
                var digit = 0
                for (tooth in TEETH - 1 downTo 0) digit = (digit shl 1) or bit(k, column + columns * tooth)
                select(t, tables[j], digit, row)
                add(q, q, t, scratch)
            }
        }
        t.wipe()
        scratch.wipe()
        field.wipe(row)
        return q
    }

    /** Bit [i] (0 the least significant) of the big-endian [k], 0 outside it: [i] is public. */
    private fun bit(
        k: ByteArray,
        i: Int,
    ): Int = if (i < 0 || i >= 8 * size) 0 else (k[size - 1 - i / 8].toInt() ushr (i % 8)) and 1

    /** Whether affine (x, y), in the Montgomery domain, is on y^2 = x^3 - 3x + b: public data. */
    fun isOnCurve(
        x: E,
        y: E,
    ): Boolean {
        val rhs = field.zero()
        val threeX = field.zero()
        field.sqr(rhs, x)
        field.mul(rhs, rhs, x)
        field.add(threeX, x, x)
        field.add(threeX, threeX, x)
        field.sub(rhs, rhs, threeX)
        field.add(rhs, rhs, b)
        val difference = field.zero()
        field.sqr(difference, y)
        field.sub(difference, difference, rhs)
        return field.isZero(difference) == 1
    }

    private companion object {
        /** The bits of a digit in [scalarMult]. */
        const val WINDOW = 5

        /** The largest digit, 2^([WINDOW] - 1). */
        const val HALF_WINDOW = 16

        const val TEETH = 5
        const val COMBS = 4
    }
}

/**
 * A point of an [EcCurve] in projective coordinates (X:Y:Z), x = X/Z and y = Y/Z, each coordinate
 * in [field]'s Montgomery domain. The identity is (0:1:0).
 */
internal class EcPoint<E>(
    private val field: EcField<E>,
    val x: E = field.zero(),
    val y: E = field.zero().also { field.copy(it, 0, field.one, 0) },
    val z: E = field.zero(),
) {
    fun copyFrom(other: EcPoint<E>) {
        field.copy(x, 0, other.x, 0)
        field.copy(y, 0, other.y, 0)
        field.copy(z, 0, other.z, 0)
    }

    fun wipe() {
        field.wipe(x)
        field.wipe(y)
        field.wipe(z)
    }
}
