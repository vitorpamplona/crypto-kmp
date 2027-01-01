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

import com.vitorpamplona.crypto.curve25519.JcaX25519
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.curve25519.scalarMult
import com.vitorpamplona.crypto.hybrid.MlKem1024P384
import com.vitorpamplona.crypto.mldsa.JcaMlDsa44
import com.vitorpamplona.crypto.mldsa.JcaMlDsa87
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mldsa.sign
import com.vitorpamplona.crypto.mldsa.verify
import com.vitorpamplona.crypto.mlkem.JcaMlKem1024
import com.vitorpamplona.crypto.mlkem.JcaMlKem768
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.decapsulate
import com.vitorpamplona.crypto.mlkem.encapsulate
import com.vitorpamplona.crypto.xwing.XWing
import java.security.Security
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The JCA backends against the Kotlin code on random keys, messages and ciphertexts: OpenJDK's
 * ML-KEM and ML-DSA (whether or not this JDK selects them) and SunEC's X25519 (never selected on
 * a JVM, but the code path Android's Conscrypt takes), then the public API, which runs whichever
 * this JDK selected, against [KotlinOnly]. Skipped on a JDK without ML-KEM and ML-DSA.
 */
class PostQuantumJcaTest {
    private val random = Random(203)
    private val jdkHasPostQuantum = Security.getProvider("SunJCE")?.getService("KEM", "ML-KEM") != null

    private fun flipOne(bytes: ByteArray): ByteArray =
        bytes.copyOf().also {
            val i = random.nextInt(it.size)
            it[i] = (it[i].toInt() xor (1 shl random.nextInt(8))).toByte()
        }

    @Test
    fun mlKemMatchesKotlin() {
        if (!jdkHasPostQuantum) return
        val jca = assertNotNull(JcaMlKem768.forProvider(Security.getProvider("SunJCE")))
        repeat(40) { round ->
            val seed = random.nextBytes(MlKem768.SEED_SIZE)
            val pair = KotlinOnly.run { MlKem768.keyPairFromSeed(seed) }
            val m = random.nextBytes(32)
            val expected = KotlinOnly.run { MlKem768.encapsulate(pair.encapsulationKey, m) }
            val got = assertNotNull(jca.encapsulate(pair.encapsulationKey, m), "round $round")
            assertContentEquals(expected.ciphertext, got.ciphertext, "round $round")
            assertContentEquals(expected.sharedSecret, got.sharedSecret, "round $round")
            assertContentEquals(pair.encapsulationKey, jca.encapsulationKeyFromSeed(seed), "round $round")

            val fromSeed = assertNotNull(jca.decapsulationKeyFromSeed(seed))
            for (ct in listOf(expected.ciphertext, flipOne(expected.ciphertext), random.nextBytes(MlKem768.CIPHERTEXT_SIZE))) {
                val kotlin = KotlinOnly.run { MlKem768.decapsulate(pair.decapsulationKey, ct) }
                assertContentEquals(kotlin, jca.decapsulate(pair.decapsulationKey, ct), "round $round")
                assertContentEquals(kotlin, jca.decapsulate(fromSeed, ct), "round $round")
                assertContentEquals(kotlin, MlKem768.decapsulate(pair.decapsulationKey, ct), "round $round")
            }
            assertContentEquals(expected.ciphertext, MlKem768.encapsulate(pair.encapsulationKey, m).ciphertext)
        }
    }

    @Test
    fun mlKem1024MatchesKotlin() {
        if (!jdkHasPostQuantum) return
        val jca = assertNotNull(JcaMlKem1024.forProvider(Security.getProvider("SunJCE")))
        repeat(40) { round ->
            val seed = random.nextBytes(MlKem1024.SEED_SIZE)
            val pair = KotlinOnly.run { MlKem1024.keyPairFromSeed(seed) }
            val m = random.nextBytes(32)
            val expected = KotlinOnly.run { MlKem1024.encapsulate(pair.encapsulationKey, m) }
            val got = assertNotNull(jca.encapsulate(pair.encapsulationKey, m), "round $round")
            assertContentEquals(expected.ciphertext, got.ciphertext, "round $round")
            assertContentEquals(expected.sharedSecret, got.sharedSecret, "round $round")
            assertContentEquals(pair.encapsulationKey, jca.encapsulationKeyFromSeed(seed), "round $round")

            val fromSeed = assertNotNull(jca.decapsulationKeyFromSeed(seed))
            for (ct in listOf(expected.ciphertext, flipOne(expected.ciphertext), random.nextBytes(MlKem1024.CIPHERTEXT_SIZE))) {
                val kotlin = KotlinOnly.run { MlKem1024.decapsulate(pair.decapsulationKey, ct) }
                assertContentEquals(kotlin, KotlinOnly.run { MlKem1024.core.decapsulateFromSeed(seed, ct) }, "round $round")
                assertContentEquals(kotlin, jca.decapsulate(pair.decapsulationKey, ct), "round $round")
                assertContentEquals(kotlin, jca.decapsulate(fromSeed, ct), "round $round")
                assertContentEquals(kotlin, MlKem1024.decapsulate(pair.decapsulationKey, ct), "round $round")
                assertContentEquals(kotlin, MlKem1024.core.decapsulateFromSeed(seed, ct), "round $round")
            }
            assertContentEquals(expected.ciphertext, MlKem1024.encapsulate(pair.encapsulationKey, m).ciphertext)
        }
    }

    @Test
    fun mlKem1024PublicApiKeepsItsChecks() {
        val pair = MlKem1024.generateKeyPair()
        val badKey =
            pair.encapsulationKey.copyOf().also {
                it[0] = 0xff.toByte()
                it[1] = 0xff.toByte()
            }
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(badKey) }
        val badHash = pair.decapsulationKey.copyOf().also { it[3110] = (it[3110].toInt() xor 1).toByte() }
        val ct = MlKem1024.encapsulate(pair.encapsulationKey).ciphertext
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(badHash, ct) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(pair.decapsulationKey, ct.copyOf(100)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(pair.encapsulationKey, ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.core.decapsulateFromSeed(pair.seed, ct.copyOf(100)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.core.decapsulateFromSeed(pair.seed.copyOf(63), ct) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.core.encapsulationKeyFromSeed(pair.seed.copyOf(63)) }
    }

    @Test
    fun mlKem1024P384MatchesKotlin() {
        repeat(8) { round ->
            val sk = random.nextBytes(MlKem1024P384.PRIVATE_KEY_SIZE)
            val pk = KotlinOnly.run { MlKem1024P384.publicKey(sk) }
            assertContentEquals(pk, MlKem1024P384.publicKey(sk), "round $round")
            val eseed = random.nextBytes(MlKem1024P384.ENCAPSULATION_RANDOMNESS_SIZE)
            val expected = KotlinOnly.run { MlKem1024P384.encapsulate(pk, eseed) }
            val got = MlKem1024P384.encapsulate(pk, eseed)
            assertContentEquals(expected.ciphertext, got.ciphertext, "round $round")
            assertContentEquals(expected.sharedSecret, got.sharedSecret, "round $round")
            // The ciphertext as sent, and with its ML-KEM half one bit off.
            val tampered = expected.ciphertext.copyOf().also { it[round * 100] = (it[round * 100].toInt() xor 2).toByte() }
            for (ct in listOf(expected.ciphertext, tampered)) {
                assertContentEquals(KotlinOnly.run { MlKem1024P384.decapsulate(sk, ct) }, MlKem1024P384.decapsulate(sk, ct), "round $round")
            }
        }
    }

    @Test
    fun mlDsa87MatchesKotlin() {
        if (!jdkHasPostQuantum) return
        val jca = assertNotNull(JcaMlDsa87.forProvider(Security.getProvider("SUN")))
        repeat(20) { round ->
            val pair = KotlinOnly.run { MlDsa87.keyPairFromSeed(random.nextBytes(MlDsa87.SEED_SIZE)) }
            val message = random.nextBytes(random.nextInt(0, 3000))
            val rnd = if (round % 3 == 0) ByteArray(32) else random.nextBytes(32)
            val expected = KotlinOnly.run { MlDsa87.core.signInternal(pair.privateKey, byteArrayOf(0, 0) + message, rnd) }
            assertContentEquals(expected, jca.sign(MlDsa87.core, pair.privateKey, message, rnd), "round $round")
            // A key with an out-of-range s1 coefficient goes to the Kotlin code, which rejects it.
            val malformed = pair.privateKey.copyOf().also { it[128] = 0xff.toByte() }
            assertNull(jca.sign(MlDsa87.core, malformed, message, rnd))
            assertFailsWith<IllegalArgumentException> { MlDsa87.sign(malformed, message) }
            assertContentEquals(KotlinOnly.run { MlDsa87.sign(pair.privateKey, message, deterministic = true) }, MlDsa87.sign(pair.privateKey, message, deterministic = true))

            val other = message + 1.toByte()
            for ((msg, sig) in listOf(message to expected, message to flipOne(expected), other to expected)) {
                val kotlin = KotlinOnly.run { MlDsa87.verify(pair.publicKey, msg, sig) }
                // The key kept decoded takes another path through the Kotlin code.
                assertEquals(kotlin, MlDsa87.verify(MlDsa87.PublicKey.fromBytes(pair.publicKey), msg, sig), "round $round")
                // JCA may throw on a malformed signature (null), leaving the answer to Kotlin.
                jca.verify(pair.publicKey, msg, sig)?.let { assertEquals(kotlin, it, "round $round") }
                assertEquals(kotlin, MlDsa87.verify(pair.publicKey, msg, sig), "round $round")
            }
            // A context goes to the Kotlin code, which JCA can't be given one.
            val context = random.nextBytes(1 + random.nextInt(255))
            val withContext = MlDsa87.sign(pair.privateKey, message, context, deterministic = true)
            assertContentEquals(KotlinOnly.run { MlDsa87.sign(pair.privateKey, message, context, deterministic = true) }, withContext)
            assertEquals(true, MlDsa87.verify(pair.publicKey, message, withContext, context))
            assertEquals(false, MlDsa87.verify(pair.publicKey, message, withContext))
        }
    }

    @Test
    fun mlKemPublicApiKeepsItsChecks() {
        val pair = MlKem768.generateKeyPair()
        val badKey =
            pair.encapsulationKey.copyOf().also {
                it[0] = 0xff.toByte()
                it[1] = 0xff.toByte()
            }
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(badKey) }
        val badHash = pair.decapsulationKey.copyOf().also { it[2300] = (it[2300].toInt() xor 1).toByte() }
        val ct = MlKem768.encapsulate(pair.encapsulationKey).ciphertext
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulate(badHash, ct) }
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulate(pair.decapsulationKey, ct.copyOf(100)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(pair.encapsulationKey, ByteArray(31)) }
    }

    @Test
    fun xWingMatchesKotlin() {
        repeat(25) { round ->
            val sk = random.nextBytes(XWing.PRIVATE_KEY_SIZE)
            val pk = KotlinOnly.run { XWing.publicKey(sk) }
            assertContentEquals(pk, XWing.publicKey(sk), "round $round")
            val eseed = random.nextBytes(XWing.ENCAPSULATION_RANDOMNESS_SIZE)
            val expected = KotlinOnly.run { XWing.encapsulate(pk, eseed) }
            val got = XWing.encapsulate(pk, eseed)
            assertContentEquals(expected.ciphertext, got.ciphertext, "round $round")
            assertContentEquals(expected.sharedSecret, got.sharedSecret, "round $round")
            // The ciphertext as sent, one bit off, and with a low-order X25519 half (all zero).
            val lowOrder = expected.ciphertext.copyOf().also { it.fill(0, MlKem768.CIPHERTEXT_SIZE, XWing.CIPHERTEXT_SIZE) }
            for (ct in listOf(expected.ciphertext, flipOne(expected.ciphertext), lowOrder)) {
                assertContentEquals(KotlinOnly.run { XWing.decapsulate(sk, ct) }, XWing.decapsulate(sk, ct), "round $round")
            }
        }
        assertFailsWith<IllegalArgumentException> { XWing.publicKey(ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { XWing.decapsulate(ByteArray(31), ByteArray(XWing.CIPHERTEXT_SIZE)) }
        assertFailsWith<IllegalArgumentException> { XWing.decapsulate(ByteArray(32), ByteArray(XWing.CIPHERTEXT_SIZE - 1)) }
    }

    @Test
    fun mlDsaMatchesKotlin() {
        if (!jdkHasPostQuantum) return
        val jca = assertNotNull(JcaMlDsa44.forProvider(Security.getProvider("SUN")))
        repeat(25) { round ->
            val pair = KotlinOnly.run { MlDsa44.keyPairFromSeed(random.nextBytes(MlDsa44.SEED_SIZE)) }
            val message = random.nextBytes(random.nextInt(0, 3000))
            val rnd = if (round % 3 == 0) ByteArray(32) else random.nextBytes(32)
            val expected = KotlinOnly.run { MlDsa44.core.signInternal(pair.privateKey, byteArrayOf(0, 0) + message, rnd) }
            assertContentEquals(expected, jca.sign(MlDsa44.core, pair.privateKey, message, rnd), "round $round")
            // A key with an out-of-range s1 coefficient goes to the Kotlin code, which rejects it.
            val malformed = pair.privateKey.copyOf().also { it[128] = 0xff.toByte() }
            assertNull(jca.sign(MlDsa44.core, malformed, message, rnd))
            assertFailsWith<IllegalArgumentException> { MlDsa44.sign(malformed, message) }
            assertContentEquals(KotlinOnly.run { MlDsa44.sign(pair.privateKey, message, deterministic = true) }, MlDsa44.sign(pair.privateKey, message, deterministic = true))

            val other = message + 1.toByte()
            for ((msg, sig) in listOf(message to expected, message to flipOne(expected), other to expected)) {
                val kotlin = KotlinOnly.run { MlDsa44.verify(pair.publicKey, msg, sig) }
                // JCA may throw on a malformed signature (null), leaving the answer to Kotlin.
                jca.verify(pair.publicKey, msg, sig)?.let { assertEquals(kotlin, it, "round $round") }
                assertEquals(kotlin, MlDsa44.verify(pair.publicKey, msg, sig), "round $round")
            }
            // A context goes to the Kotlin code, which JCA can't be given one.
            val context = random.nextBytes(1 + random.nextInt(255))
            val withContext = MlDsa44.sign(pair.privateKey, message, context, deterministic = true)
            assertContentEquals(KotlinOnly.run { MlDsa44.sign(pair.privateKey, message, context, deterministic = true) }, withContext)
            assertEquals(true, MlDsa44.verify(pair.publicKey, message, withContext, context))
            assertEquals(false, MlDsa44.verify(pair.publicKey, message, withContext))
        }
        assertEquals(false, MlDsa44.verify(ByteArray(MlDsa44.PUBLIC_KEY_SIZE), ByteArray(3), ByteArray(10)))
    }

    @Test
    fun x25519OnSunEcMatchesTheLadder() {
        val jca = assertNotNull(JcaX25519.forProvider(Security.getProvider("SunEC")))
        // u = 0, 1, the order-8 points and p - 1, p, p + 1 (RFC 7748 §6.1's low-order list)
        val lowOrder =
            listOf(
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            ).map { hex -> ByteArray(32) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() } }
        repeat(300) { round ->
            val k = random.nextBytes(32)
            val u =
                when (round % 6) {
                    0 -> lowOrder[random.nextInt(lowOrder.size)]
                    1 -> random.nextBytes(32).also { it[31] = (it[31].toInt() or 0x80).toByte() }
                    2 -> ByteArray(32) { 0xff.toByte() }.also { it[0] = (0xee + random.nextInt(18)).toByte() }
                    else -> random.nextBytes(32)
                }
            val expected = KotlinOnly.run { X25519.dhUnchecked(k, u) }
            val got = jca.scalarMult(k, u)
            // A provider may refuse a low-order or non-canonical u; never a different answer.
            if (got != null) assertContentEquals(expected, got, "round $round")
            if (round % 6 >= 3) assertContentEquals(expected, got, "round $round")
            if (expected.all { it.toInt() == 0 }) assertNull(got, "round $round: SunEC refuses a low-order point")
        }
    }
}
