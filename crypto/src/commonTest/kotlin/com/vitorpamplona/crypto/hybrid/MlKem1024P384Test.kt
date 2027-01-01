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
package com.vitorpamplona.crypto.hybrid

import com.vitorpamplona.crypto.ec.P384
import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.pqvectors.MLKEM1024_P384_NEGATIVE_VECTORS
import com.vitorpamplona.crypto.pqvectors.MLKEM1024_P384_VECTORS
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.sha3.shake256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems) against the draft's vectors, the negative ones included. */
class MlKem1024P384Test {
    /** "#" + the SHA-256 of [bytes], as scripts/pq/generate.py keeps a large output. */
    private fun fingerprint(bytes: ByteArray) = "#" + sha256(bytes).toHexKey()

    @Test
    fun draftVectors() {
        assertEquals(10, MLKEM1024_P384_VECTORS.size)
        for ((i, row) in MLKEM1024_P384_VECTORS.withIndex()) {
            val p = row.split("|")
            val sk = p[3].hexToByteArray()
            assertEquals(p[0], p[3], "vector $i: the private key is the seed")
            // SHAKE256 of the seed gives the ML-KEM seed and the P-384 scalar.
            assertEquals(p[4] + p[5], shake256(sk, 112).toHexKey(), "vector $i expansion")
            val pk = MlKem1024P384.publicKey(sk)
            assertEquals(p[2], fingerprint(pk), "vector $i pk")
            assertTrue(MlKem1024P384.isValidPublicKey(pk), "vector $i pk is valid")
            val sent = MlKem1024P384.encapsulate(pk, p[1].hexToByteArray())
            assertEquals(p[6], fingerprint(sent.ciphertext), "vector $i ct")
            assertEquals(p[7], sent.sharedSecret.toHexKey(), "vector $i ss")
            assertEquals(p[7], MlKem1024P384.decapsulate(sk, sent.ciphertext).toHexKey(), "vector $i decaps")

            val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
            val publicKey = MlKem1024P384.PublicKey.fromBytes(pk)
            assertContentEquals(pk, privateKey.publicKey.toByteArray(), "vector $i parsed pk")
            assertContentEquals(pk, publicKey.toByteArray(), "vector $i parsed pk")
            assertContentEquals(sk, privateKey.toByteArray(), "vector $i parsed sk")
            for (key in listOf(publicKey, privateKey.publicKey)) {
                val parsedSent = MlKem1024P384.encapsulate(key, p[1].hexToByteArray())
                assertContentEquals(sent.ciphertext, parsedSent.ciphertext, "vector $i ct, parsed key")
                assertContentEquals(sent.sharedSecret, parsedSent.sharedSecret, "vector $i ss, parsed key")
            }
            assertEquals(p[7], MlKem1024P384.decapsulate(privateKey, sent.ciphertext).toHexKey(), "vector $i decaps, parsed key")
        }
    }

    /** Points off the curve, X at or above p, compressed and all-zero points, scalars of 0 and n: all throw. */
    @Test
    fun draftNegativeVectors() {
        assertEquals(7, MLKEM1024_P384_NEGATIVE_VECTORS.size)
        for (row in MLKEM1024_P384_NEGATIVE_VECTORS) {
            val (description, operation, key, input) = row.split("|")
            val keyBytes = key.hexToByteArray()
            val inputBytes = input.hexToByteArray()
            if (operation == "encaps") {
                assertFailsWith<IllegalArgumentException>(description) { MlKem1024P384.encapsulate(keyBytes, inputBytes) }
                assertEquals(!description.startsWith("ek_T"), MlKem1024P384.isValidPublicKey(keyBytes), description)
            } else {
                assertFailsWith<IllegalArgumentException>(description) { MlKem1024P384.decapsulate(keyBytes, inputBytes) }
                val parsed = MlKem1024P384.PrivateKey.fromBytes(keyBytes)
                assertFailsWith<IllegalArgumentException>(description) { MlKem1024P384.decapsulate(parsed, inputBytes) }
            }
        }
    }

    private val sk = ByteArray(32) { (it * 11 + 1).toByte() }

    @Test
    fun roundTrip() {
        repeat(5) {
            val pair = MlKem1024P384.generateKeyPair()
            assertEquals(MlKem1024P384.PRIVATE_KEY_SIZE, pair.privateKey.size)
            assertEquals(MlKem1024P384.PUBLIC_KEY_SIZE, pair.publicKey.size)
            assertContentEquals(pair.publicKey, MlKem1024P384.publicKey(pair.privateKey))
            val sent = MlKem1024P384.encapsulate(pair.publicKey)
            assertEquals(MlKem1024P384.CIPHERTEXT_SIZE, sent.ciphertext.size)
            assertEquals(MlKem1024P384.SHARED_SECRET_SIZE, sent.sharedSecret.size)
            assertContentEquals(sent.sharedSecret, MlKem1024P384.decapsulate(pair.privateKey, sent.ciphertext))
            // Fresh randomness each time.
            assertFalse(sent.ciphertext.contentEquals(MlKem1024P384.encapsulate(pair.publicKey).ciphertext))
        }
    }

    /** The halves are plain ML-KEM-1024 and P-384: each one's ciphertext half opens with its own key. */
    @Test
    fun halvesAreMlKem1024AndP384() {
        val expanded = shake256(sk, 112)
        val pk = MlKem1024P384.publicKey(sk)
        assertContentEquals(MlKem1024.keyPairFromSeed(expanded.copyOf(64)).encapsulationKey, pk.copyOf(1568))
        assertContentEquals(P384.publicFromPrivate(expanded.copyOfRange(64, 112)), pk.copyOfRange(1568, 1665))
        val randomness = ByteArray(80) { (it + 1).toByte() }
        val sent = MlKem1024P384.encapsulate(pk, randomness)
        assertContentEquals(MlKem1024.encapsulate(pk.copyOf(1568), randomness.copyOf(32)).ciphertext, sent.ciphertext.copyOf(1568))
        assertContentEquals(P384.publicFromPrivate(randomness.copyOfRange(32, 80)), sent.ciphertext.copyOfRange(1568, 1665))
    }

    @Test
    fun wrongSizesThrow() {
        val pk = MlKem1024P384.publicKey(sk)
        val ct = MlKem1024P384.encapsulate(pk).ciphertext
        val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
        val publicKey = MlKem1024P384.PublicKey.fromBytes(pk)
        for (size in listOf(0, 1, 1568, 1664, 1666)) {
            assertFalse(MlKem1024P384.isValidPublicKey(pk.copyOf(size)))
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.encapsulate(pk.copyOf(size)) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.encapsulate(pk.copyOf(size), ByteArray(80) { 1 }) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.PublicKey.fromBytes(pk.copyOf(size)) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.decapsulate(sk, ct.copyOf(size)) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.decapsulate(privateKey, ct.copyOf(size)) }
        }
        for (size in listOf(0, 31, 33, 64)) {
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.publicKey(ByteArray(size)) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.PrivateKey.fromBytes(ByteArray(size)) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.decapsulate(ByteArray(size), ct) }
        }
        for (size in listOf(0, 32, 79, 81)) {
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.encapsulate(pk, ByteArray(size) { 1 }) }
            assertFailsWith<IllegalArgumentException> { MlKem1024P384.encapsulate(publicKey, ByteArray(size) { 1 }) }
        }
    }

    @Test
    fun invalidPublicKeysThrow() {
        val pk = MlKem1024P384.publicKey(sk)
        val invalid =
            mapOf(
                "a coefficient of 0xfff" to pk.copyOf().also { it.fill(-1, 0, 2) },
                "a compressed point's prefix" to pk.copyOf().also { it[1568] = 2 },
                "another y" to pk.copyOf().also { it[1664] = (it[1664].toInt() xor 1).toByte() },
                "another x" to pk.copyOf().also { it[1616] = (it[1616].toInt() xor 1).toByte() },
                "x above p" to pk.copyOf().also { it.fill(-1, 1569, 1617) },
                "an all-zero point" to pk.copyOf().also { it.fill(0, 1568, 1665) },
            )
        for ((what, key) in invalid) {
            assertFalse(MlKem1024P384.isValidPublicKey(key), what)
            assertFailsWith<IllegalArgumentException>(what) { MlKem1024P384.PublicKey.fromBytes(key) }
            assertFailsWith<IllegalArgumentException>(what) { MlKem1024P384.encapsulate(key) }
            assertFailsWith<IllegalArgumentException>(what) { MlKem1024P384.encapsulate(key, ByteArray(80) { 1 }) }
        }
        assertTrue(MlKem1024P384.isValidPublicKey(pk))
    }

    /** ML-KEM rejects implicitly, so a changed ML-KEM half gives another secret; another point does too. */
    @Test
    fun changedInputsChangeTheSecret() {
        val pk = MlKem1024P384.publicKey(sk)
        val sent = MlKem1024P384.encapsulate(pk, ByteArray(80) { (it + 1).toByte() })
        for (i in listOf(0, 700, 1407, 1408, 1567)) {
            val changed = sent.ciphertext.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            val secret = MlKem1024P384.decapsulate(sk, changed)
            assertEquals(32, secret.size)
            assertFalse(sent.sharedSecret.contentEquals(secret), "byte $i")
            assertContentEquals(secret, MlKem1024P384.decapsulate(sk, changed), "byte $i: implicit rejection is deterministic")
        }
        // The same ML-KEM half with another valid ephemeral point: the point is in the secret.
        val otherPoint = sent.ciphertext.copyOf(1568) + P384.generateKeyPair().publicKey
        assertFalse(sent.sharedSecret.contentEquals(MlKem1024P384.decapsulate(sk, otherPoint)))
        // -P has the same x-coordinate as P, so only the point's own bytes tell them apart.
        val minusY = minus(sent.ciphertext.copyOfRange(1617, 1665))
        val negated = sent.ciphertext.copyOf(1617) + minusY
        assertFalse(sent.sharedSecret.contentEquals(MlKem1024P384.decapsulate(sk, negated)))
        // Every byte of the randomness counts.
        for (i in listOf(0, 31, 32, 79)) {
            val randomness = ByteArray(80) { (it + 1).toByte() }.also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertFalse(sent.sharedSecret.contentEquals(MlKem1024P384.encapsulate(pk, randomness).sharedSecret), "randomness byte $i")
        }
    }

    /** p - y, big-endian. */
    private fun minus(y: ByteArray): ByteArray {
        val p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff".hexToByteArray()
        var borrow = 0
        for (i in 47 downTo 0) {
            val d = (p[i].toInt() and 0xFF) - (y[i].toInt() and 0xFF) - borrow
            p[i] = d.toByte()
            borrow = if (d < 0) 1 else 0
        }
        return p
    }

    @Test
    fun inputsAreNotChanged() {
        val pk = MlKem1024P384.publicKey(sk)
        val pkBefore = pk.copyOf()
        val skBefore = sk.copyOf()
        val randomness = ByteArray(80) { (it + 1).toByte() }
        val randomnessBefore = randomness.copyOf()
        val sent = MlKem1024P384.encapsulate(pk, randomness)
        val ctBefore = sent.ciphertext.copyOf()
        MlKem1024P384.decapsulate(sk, sent.ciphertext)
        val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
        MlKem1024P384.decapsulate(privateKey, sent.ciphertext)
        privateKey.wipe()
        assertContentEquals(pkBefore, pk)
        assertContentEquals(skBefore, sk)
        assertContentEquals(randomnessBefore, randomness)
        assertContentEquals(ctBefore, sent.ciphertext)
        // A parsed key keeps copies: changing the caller's arrays does not change it.
        val parsed = MlKem1024P384.PublicKey.fromBytes(pk)
        pk.fill(0)
        assertContentEquals(pkBefore, parsed.toByteArray())
    }

    @Test
    fun parsedKeysCompareByEncodingAndWipe() {
        val pk = MlKem1024P384.publicKey(sk)
        val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
        val publicKey = MlKem1024P384.PublicKey.fromBytes(pk)
        assertEquals(publicKey, privateKey.publicKey)
        assertEquals(publicKey.hashCode(), privateKey.publicKey.hashCode())
        assertNotEquals(publicKey, MlKem1024P384.PrivateKey.fromBytes(ByteArray(32)).publicKey)
        assertNotEquals(publicKey, MlKem1024P384.PublicKey.fromBytes(pk.copyOf(1568) + P384.generateKeyPair().publicKey))
        assertNotEquals(MlKem1024P384.PrivateKey.fromBytes(sk), MlKem1024P384.PrivateKey.fromBytes(sk))

        val sent = MlKem1024P384.encapsulate(publicKey)
        assertContentEquals(sent.sharedSecret, MlKem1024P384.decapsulate(privateKey, sent.ciphertext))
        privateKey.close()
        assertFailsWith<IllegalStateException> { MlKem1024P384.decapsulate(privateKey, sent.ciphertext) }
        assertFailsWith<IllegalStateException> { privateKey.toByteArray() }
        MlKem1024P384.encapsulate(privateKey.publicKey)

        assertEquals("MlKem1024P384.PrivateKey(<secret>)", privateKey.toString())
        assertEquals("MlKem1024P384.PublicKey(<1665 bytes>)", publicKey.toString())
        assertEquals("MlKem1024P384KeyPair(privateKey=<secret>, publicKey=<1665 bytes>)", MlKem1024P384.generateKeyPair().toString())
        assertEquals("MlKem1024P384Encapsulation(ciphertext=<1665 bytes>, sharedSecret=<secret>)", sent.toString())
    }
}
