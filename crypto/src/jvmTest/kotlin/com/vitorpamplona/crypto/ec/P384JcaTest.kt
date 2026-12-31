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

    @Test
    fun fieldArithmeticMatchesBigInteger() {
        val r = BigInteger.ONE.shiftLeft(392).mod(p)
        val rInverse = r.modInverse(p)
        repeat(2000) {
            val a = BigInteger(384, java.util.Random(random.nextLong())).mod(p)
            val b = if (it % 10 == 0) p.subtract(BigInteger.ONE) else BigInteger(384, java.util.Random(random.nextLong())).mod(p)
            val fa = P384Field.fromBytes(a.to48(), 0)
            val fb = P384Field.fromBytes(b.to48(), 0)
            val out = P384Field.zero()

            P384Field.add(out, fa, fb)
            assertEquals(a.add(b).mod(p), value(out))
            P384Field.sub(out, fa, fb)
            assertEquals(a.subtract(b).mod(p), value(out))
            // mul is Montgomery's: a·b·R^-1.
            P384Field.mul(out, fa, fb)
            assertEquals(a.multiply(b).multiply(rInverse).mod(p), value(out))
            P384Field.sqr(out, fa)
            assertEquals(a.multiply(a).multiply(rInverse).mod(p), value(out))
            // In place, as the point formulas call them.
            val aliased = fa.copyOf()
            P384Field.mul(aliased, aliased, fb)
            assertEquals(a.multiply(b).multiply(rInverse).mod(p), value(aliased))
            fb.copyInto(aliased)
            P384Field.mul(aliased, fa, aliased)
            assertEquals(a.multiply(b).multiply(rInverse).mod(p), value(aliased))

            val ma = P384Field.zero().also { P384Field.toMontgomery(it, fa) }
            assertEquals(a.multiply(r).mod(p), value(ma))
            P384Field.fromMontgomery(out, ma)
            assertEquals(a, value(out))
            if (a.signum() != 0) {
                P384Field.invert(out, ma)
                P384Field.fromMontgomery(out, out)
                assertEquals(a.modInverse(p), value(out))
            }
        }
    }

    /** Every pair of the values where limbs are all ones or all zeros, and those next to 0, p and R. */
    @Test
    fun fieldArithmeticAtTheEdges() {
        val r = BigInteger.ONE.shiftLeft(392)
        val rInverse = r.modInverse(p)
        val powers = (0..383).filter { it % 28 in listOf(0, 1, 27) || it % 32 in listOf(0, 31) }.map { BigInteger.ONE.shiftLeft(it) }
        val edges =
            (powers + powers.map { it - BigInteger.ONE } + powers.map { p - it } + listOf(BigInteger.ZERO, p - BigInteger.ONE, p.shiftRight(1), r.mod(p), p - r.mod(p)))
                .map { it.mod(p) }
                .distinct()
        val out = P384Field.zero()
        val limbs = edges.map { P384Field.fromBytes(it.to48(), 0) }
        for ((i, a) in edges.withIndex()) {
            assertEquals(a, value(limbs[i]))
            P384Field.sqr(out, limbs[i])
            assertEquals((a * a * rInverse).mod(p), value(out), "$a squared")
            for ((j, b) in edges.withIndex()) {
                P384Field.mul(out, limbs[i], limbs[j])
                assertEquals((a * b * rInverse).mod(p), value(out), "$a * $b")
                P384Field.add(out, limbs[i], limbs[j])
                assertEquals((a + b).mod(p), value(out), "$a + $b")
                P384Field.sub(out, limbs[i], limbs[j])
                assertEquals((a - b).mod(p), value(out), "$a - $b")
            }
        }
    }

    private fun value(limbs: LongArray): BigInteger = BigInteger(1, ByteArray(48).also { P384Field.toBytes(limbs, it, 0) })
}
