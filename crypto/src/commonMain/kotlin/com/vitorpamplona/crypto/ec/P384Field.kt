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

/** P-384's field as this platform computes it fastest: [P384Field28], or 13-bit limbs on Kotlin/JS. */
internal expect val p384Field: EcField<IntArray>

/**
 * Arithmetic modulo the P-384 prime p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (FIPS 186-5, SEC 2), in
 * constant time: no branch or array index depends on an element's value. This is all of it but
 * the multiplications, for [limbs] limbs of [limbBits] bits held in an `IntArray`; the limb size
 * is the subclass's choice, for what its target multiplies best.
 *
 * Limbs are signed and the value need not be below p. In a *reduced* element every limb is in
 * 0..2^[limbBits]-1 but the top one, which holds the sign and is a little wider, and the value is
 * between -2^369 and 2^384 + 2^369 (2^380 for 13-bit limbs).
 *
 * Multiplication is Montgomery's with R = 2^([limbs]·[limbBits]), which is above 2^384: that room
 * is why no product needs a conditional subtraction. For |a·b| < R·p, [mul] gives a·b·R^-1 plus
 * less than p, so a value in -p..2p.
 */
internal abstract class P384Field(
    private val limbs: Int,
    private val limbBits: Int,
    final override val one: IntArray,
    /** R^2 mod p, which [toMontgomery] multiplies by. */
    private val r2: IntArray,
) : EcField<IntArray> {
    private val mask = (1 shl limbBits) - 1
    private val top = limbs - 1

    /** Where bit 384 is in the top limb. */
    private val topBits = 384 - limbBits * top

    // Where the other powers of two of p are.
    private val limb32 = 32 / limbBits
    private val shift32 = 32 % limbBits
    private val limb96 = 96 / limbBits
    private val shift96 = 96 % limbBits
    private val limb128 = 128 / limbBits
    private val shift128 = 128 % limbBits

    final override val size: Int get() = 48

    final override val modulus: ByteArray =
        ByteArray(48) {
            when (it) {
                in 32..35, in 44..47 -> -1
                in 36..43 -> 0
                31 -> -2
                else -> -1
            }
        }

    /** p, least significant limb first. */
    private val p = fromBytes(modulus, 0)

    /** 1, outside the Montgomery domain: [fromMontgomery] multiplies by it. */
    private val plainOne = zero().also { it[0] = 1 }

    final override fun zero(): IntArray = IntArray(limbs)

    final override fun table(count: Int): IntArray = IntArray(count * limbs)

    final override fun copy(
        out: IntArray,
        to: Int,
        source: IntArray,
        from: Int,
    ) {
        source.copyInto(out, to * limbs, from * limbs, (from + 1) * limbs)
    }

    final override fun wipe(a: IntArray) = a.fill(0)

    final override fun select(
        out: IntArray,
        table: IntArray,
        index: Int,
    ) {
        val row = out.size
        out.fill(0)
        for (i in 0 until table.size / row) {
            // All ones when i == index: only then is (i xor index) - 1 negative.
            val keep = ((i xor index) - 1) shr 31
            val at = i * row
            for (j in 0 until row) out[j] = out[j] or (table[at + j] and keep)
        }
    }

    final override fun negateIf(
        a: IntArray,
        mask: Int,
    ) {
        for (i in 0 until limbs) a[i] = (a[i] xor mask) - mask
    }

    final override fun setOneIf(
        a: IntArray,
        mask: Int,
    ) {
        for (i in 0 until limbs) a[i] = a[i] xor ((a[i] xor one[i]) and mask)
    }

    /**
     * What is above bit 384, h·2^384 with a small signed h, goes back in as
     * h·(2^128 + 2^96 - 2^32 + 1), its value mod p; then one pass of carries.
     */
    final override fun reduce(a: IntArray) {
        val h = a[top] shr topBits
        a[top] -= h shl topBits
        a[0] += h
        a[limb32] -= h shl shift32
        a[limb96] += h shl shift96
        a[limb128] += h shl shift128
        var c = 0
        for (i in 0 until top) {
            val t = a[i] + c
            a[i] = t and mask
            c = t shr limbBits
        }
        a[top] += c
    }

    /** A reduced value is above -p and below 2p: p is added if it is negative, then taken off if that leaves p or more. */
    final override fun freeze(a: IntArray) {
        reduce(a)
        val negative = a[top] shr 31
        var c = 0
        for (i in 0 until top) {
            val t = a[i] + (p[i] and negative) + c
            a[i] = t and mask
            c = t shr limbBits
        }
        a[top] += (p[top] and negative) + c
        // A first pass finds whether a - p borrows, a second subtracts p unless it does.
        c = 0
        for (i in 0 until limbs) c = (a[i] - p[i] + c) shr limbBits
        val keep = (c shr 31).inv()
        c = 0
        for (i in 0 until limbs) {
            val t = a[i] - (p[i] and keep) + c
            a[i] = t and mask
            c = t shr limbBits
        }
    }

    final override fun isZero(a: IntArray): Int {
        freeze(a)
        var acc = 0
        for (i in 0 until limbs) acc = acc or a[i]
        // Limbs are below 2^28, so acc is too: acc - 1 is negative exactly when acc is 0.
        return (acc - 1) ushr 31
    }

    final override fun toMontgomery(
        out: IntArray,
        a: IntArray,
    ) = mul(out, a, r2)

    final override fun fromMontgomery(
        out: IntArray,
        a: IntArray,
    ) = mul(out, a, plainOne)

    /**
     * out = a^(p-2) (Fermat), in the Montgomery domain; 0 for 0. p - 2 is, from its top bit, 255 ones,
     * a zero, 32 ones, 64 zeros, 30 ones, a zero and a one: with x[n] = a^(2^n - 1) built up by
     * x[m+n] = x[m]^(2^n)·x[n], that is 383 squarings and 14 products, the same for every [a].
     */
    final override fun invert(
        out: IntArray,
        a: IntArray,
    ) {
        val x1 = a.copyOf()
        val x2 = zero()
        val x3 = zero()
        val x15 = zero()
        val x30 = zero()
        val x32 = zero()
        val r = zero()
        val t = zero()
        shiftAndMultiply(x2, x1, 1, x1)
        shiftAndMultiply(x3, x2, 1, x1)
        shiftAndMultiply(t, x3, 3, x3) // x6
        shiftAndMultiply(r, t, 6, t) // x12
        shiftAndMultiply(x15, r, 3, x3)
        shiftAndMultiply(x30, x15, 15, x15)
        shiftAndMultiply(x32, x30, 2, x2)
        shiftAndMultiply(t, x30, 30, x30) // x60
        shiftAndMultiply(r, t, 60, t) // x120
        shiftAndMultiply(t, r, 120, r) // x240
        shiftAndMultiply(r, t, 15, x15) // x255
        shiftAndMultiply(r, r, 1 + 32, x32)
        shiftAndMultiply(r, r, 64 + 30, x30)
        shiftAndMultiply(out, r, 2, x1)
        x1.fill(0)
        x2.fill(0)
        x3.fill(0)
        x15.fill(0)
        x30.fill(0)
        x32.fill(0)
        r.fill(0)
        t.fill(0)
    }

    /** out = a^(2^[squarings])·b. [out] may be [a], but not [b]. */
    private fun shiftAndMultiply(
        out: IntArray,
        a: IntArray,
        squarings: Int,
        b: IntArray,
    ) {
        sqr(out, a)
        for (i in 1 until squarings) sqr(out, out)
        mul(out, out, b)
    }

    final override fun fromBytes(
        bytes: ByteArray,
        offset: Int,
    ): IntArray {
        val out = IntArray(limbs)
        for (i in 0 until 48) {
            val byte = bytes[offset + 47 - i].toInt() and 0xFF
            val limb = 8 * i / limbBits
            val shift = 8 * i % limbBits
            out[limb] = out[limb] or ((byte shl shift) and mask)
            if (shift + 8 > limbBits) out[limb + 1] = byte ushr (limbBits - shift)
        }
        return out
    }

    final override fun toBytes(
        a: IntArray,
        out: ByteArray,
        offset: Int,
    ) {
        freeze(a)
        for (i in 0 until 48) {
            val limb = 8 * i / limbBits
            val shift = 8 * i % limbBits
            var byte = a[limb] ushr shift
            if (shift + 8 > limbBits) byte = byte or (a[limb + 1] shl (limbBits - shift))
            out[offset + 47 - i] = byte.toByte()
        }
    }
}
