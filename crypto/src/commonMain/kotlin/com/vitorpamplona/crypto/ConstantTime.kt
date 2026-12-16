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
package com.vitorpamplona.crypto

/**
 * Constant-time byte-array equality for MAC / authentication-tag comparison.
 *
 * Unlike [ByteArray.contentEquals], this does not short-circuit on the first
 * differing byte, so its running time does not depend on how many leading bytes
 * of a candidate MAC/tag are correct. Comparing MACs with an early-exit check
 * exposes a timing side channel that can, in principle, let an attacker recover a
 * valid tag byte-by-byte and forge messages (the classic Keyczar/XBox-360 class
 * of bug). Use this for every secret-dependent equality check (HMAC tags, Poly1305
 * tags, reset tokens); ordinary non-secret comparisons can keep `contentEquals`.
 *
 * The length check leaks only the (public, fixed) tag length, not its contents.
 */
public fun ByteArray.equalsConstantTime(other: ByteArray): Boolean {
    if (this.size != other.size) return false
    var diff = 0
    for (i in indices) {
        diff = diff or (this[i].toInt() xor other[i].toInt())
    }
    return diff == 0
}

/**
 * `a * b`, the low 64 bits, in time independent of the values: every product of secrets
 * (GHASH, Poly1305, the Curve25519 field and Ed25519's scalars) goes through here.
 *
 * Everywhere but Kotlin/JS this is the `*` operator, a single machine multiply. Kotlin/JS
 * has no 64-bit integers and emulates [Long] with two 32-bit halves, and its multiply
 * shortcuts zeros, negative values and operands under 2^24, so its time tells those cases
 * apart. The JS actual multiplies the halves with 32-bit operations that take no branch.
 */
internal expect fun mul64(
    a: Long,
    b: Long,
): Long

/**
 * This [Int] read as unsigned, as a [Long]: `toLong() and 0xFFFF_FFFFL` without the sign test.
 * Kotlin/JS's `Int.toLong()` fills the top half with `value < 0 ? -1 : 0`, which branches on
 * the value, so widening a secret has to start from a non-negative one, as both halves here
 * are. Bytes have [Byte.toUnsignedLong], for the same reason: never `b.toLong() and 0xFF`.
 */
internal fun Int.toUnsignedLong(): Long = ((this ushr 1).toLong() shl 1) or (this and 1).toLong()

/** This [Byte] read as unsigned, as a [Long], without the sign test: see [Int.toUnsignedLong]. */
internal fun Byte.toUnsignedLong(): Long = (toInt() and 0xFF).toLong()

/**
 * [x] sign-extended to a [Long] (`x.toLong()`) in time independent of its sign: the signed
 * widening ML-DSA's Montgomery arithmetic needs on secret coefficients.
 *
 * Everywhere but Kotlin/JS this is `toLong()`, one sign-extending machine instruction (JVM
 * `i2l`, Wasm `i64.extend_i32_s`, a native `movsxd`/`sxtw`). Kotlin/JS's `Int.toLong()` picks
 * the top half with `value < 0 ? -1 : 0`, which branches on the value, so its actual builds the
 * same result from [toUnsignedLong] and the sign bit, with no branch.
 */
internal expect fun widen(x: Int): Long
