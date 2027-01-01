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

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The pure-Kotlin P-384 against JCA's (SunEC) on random keys: the public key of a JCA private
 * key, ECDH both ways, and the field arithmetic underneath against BigInteger.
 */
class P384JcaTest {
    private val random = Random(5904)
    private val p = BigInteger("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16)

    private fun BigInteger.to48(): ByteArray {
        val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(48 - bytes.size) + bytes
    }

    private fun encode(w: ECPoint): ByteArray = byteArrayOf(4) + w.affineX.to48() + w.affineY.to48()

    @Test
    fun matchesJcaOnRandomKeys() {
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }
        val factory = KeyFactory.getInstance("EC")
        repeat(100) { round ->
            val a = generator.generateKeyPair()
            val b = generator.generateKeyPair()
            val aPrivate = (a.private as ECPrivateKey).s.to48()
            val bPublic = encode((b.public as ECPublicKey).w)
            assertContentEquals(encode((a.public as ECPublicKey).w), P384.publicFromPrivate(aPrivate), "round $round")

            val jca =
                KeyAgreement.getInstance("ECDH").run {
                    init(a.private)
                    doPhase(b.public, true)
                    generateSecret()
                }
            assertContentEquals(jca, P384.dh(aPrivate, bPublic), "round $round")

            // And the other way: this library's key pair, agreed with by JCA.
            val ours = P384.generateKeyPair()
            val ourPublic =
                factory.generatePublic(
                    ECPublicKeySpec(
                        ECPoint(BigInteger(1, ours.publicKey.copyOfRange(1, 49)), BigInteger(1, ours.publicKey.copyOfRange(49, 97))),
                        (b.public as ECPublicKey).params,
                    ),
                )
            val jcaSide =
                KeyAgreement.getInstance("ECDH").run {
                    init(b.private)
                    doPhase(ourPublic, true)
                    generateSecret()
                }
            assertContentEquals(jcaSide, P384.dh(ours.privateKey, bPublic), "round $round")
        }
    }

    private val field = P384Field28
    private val r = BigInteger.ONE.shiftLeft(392)
    private val rInverse = r.modInverse(p)

    @Test
    fun fieldArithmeticMatchesBigInteger() {
        repeat(2000) {
            val a = BigInteger(384, java.util.Random(random.nextLong())).mod(p)
            val b = if (it % 10 == 0) p.subtract(BigInteger.ONE) else BigInteger(384, java.util.Random(random.nextLong())).mod(p)
            checkField(a, limbs(a), b, limbs(b))
            // In place, as the point formulas call them.
            val aliased = limbs(a)
            field.mul(aliased, aliased, limbs(b))
            assertEquals(a.multiply(b).multiply(rInverse).mod(p), value(aliased))
            val other = limbs(b)
            field.mul(other, limbs(a), other)
            assertEquals(a.multiply(b).multiply(rInverse).mod(p), value(other))

            val ma = field.zero().also { m -> field.toMontgomery(m, limbs(a)) }
            assertEquals(a.multiply(r).mod(p), value(ma))
            val out = field.zero()
            field.fromMontgomery(out, ma)
            assertEquals(a, value(out))
            field.invert(out, ma)
            field.fromMontgomery(out, out)
            assertEquals(if (a.signum() == 0) a else a.modInverse(p), value(out))
        }
    }

    /** Every pair of the values where limbs are all ones or all zeros, and those next to 0, p and R. */
    @Test
    fun fieldArithmeticAtTheEdges() {
        val powers = (0..383).filter { it % 28 in listOf(0, 1, 27) || it % 32 in listOf(0, 31) }.map { BigInteger.ONE.shiftLeft(it) }
        val edges =
            (powers + powers.map { it - BigInteger.ONE } + powers.map { p - it } + listOf(BigInteger.ZERO, p - BigInteger.ONE, p.shiftRight(1), r.mod(p), p - r.mod(p)))
                .map { it.mod(p) }
                .distinct()
        for (a in edges) for (b in edges) checkField(a, limbs(a), b, limbs(b))
    }

    /**
     * The limbs the point formulas may hand to a product at their largest, in every mix of signs:
     * up to 3·2^28 in both, where the middle column comes nearest to overflowing.
     */
    @Test
    fun fieldArithmeticOnLooseLimbs() {
        val full = (1 shl 28) - 1
        val limits = listOf(0, full, 3 * full, -full, -3 * full)
        val loose =
            limits.flatMap { low -> limits.map { top -> IntArray(14) { if (it == 13) top / 4096 else low } } } +
                List(200) { IntArray(14) { if (it == 13) random.nextInt(-(1 shl 18), 1 shl 18) else random.nextInt(-3 * full, 3 * full) } }
        for (a in loose) for (b in loose.take(40)) checkField(integer(a), a, integer(b), b)
        for (a in loose) {
            val reduced = a.copyOf().also(field::reduce)
            assertEquals(integer(a).mod(p), integer(reduced).mod(p))
            assertTrue(reduced.dropLast(1).all { it in 0..full })
            assertTrue(integer(reduced).abs() < BigInteger.ONE.shiftLeft(384) + BigInteger.ONE.shiftLeft(369))
            assertEquals(integer(a).mod(p), integer(a.copyOf().also(field::freeze)))
        }
    }

    private fun checkField(
        a: BigInteger,
        fa: IntArray,
        b: BigInteger,
        fb: IntArray,
    ) {
        val out = field.zero()
        // mul is Montgomery's: a·b·R^-1.
        field.mul(out, fa, fb)
        assertEquals((a * b * rInverse).mod(p), value(out), "$a * $b")
        field.sqr(out, fa)
        assertEquals((a * a * rInverse).mod(p), value(out), "$a squared")
        field.add(out, fa, fb)
        assertEquals((a + b).mod(p), value(out), "$a + $b")
        field.sub(out, fa, fb)
        assertEquals((a - b).mod(p), value(out), "$a - $b")
        fa.copyInto(out)
        field.negateIf(out, 0)
        assertContentEquals(fa, out)
        field.negateIf(out, -1)
        assertEquals(a.negate().mod(p), value(out), "-$a")
        field.setOneIf(out, 0)
        assertEquals(a.negate().mod(p), value(out))
        field.setOneIf(out, -1)
        assertEquals(r.mod(p), value(out))
        assertEquals(if (a.mod(p).signum() == 0) 1 else 0, field.isZero(fa.copyOf()))
    }

    private fun limbs(x: BigInteger): IntArray = field.fromBytes(x.to48(), 0)

    /** The signed limbs' value, not reduced. */
    private fun integer(limbs: IntArray): BigInteger = limbs.foldRight(BigInteger.ZERO) { limb, high -> high.shiftLeft(28) + BigInteger.valueOf(limb.toLong()) }

    private fun value(limbs: IntArray): BigInteger = BigInteger(1, ByteArray(48).also { field.toBytes(limbs.copyOf(), it, 0) })
}
