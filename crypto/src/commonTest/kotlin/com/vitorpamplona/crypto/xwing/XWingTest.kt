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
package com.vitorpamplona.crypto.xwing

import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.curve25519.X25519Test
import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.pqvectors.XWING_VECTORS
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.sha3.shake256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** X-Wing (draft-connolly-cfrg-xwing-kem-06) against the draft's test vectors, and its low-order X25519 cases. */
class XWingTest {
    @Test
    fun draftVectors() {
        for ((i, row) in XWING_VECTORS.withIndex()) {
            val (seed, sk, pk, eseed, ct) = row.split("|")
            val ss = row.split("|")[5]
            // In draft-06 the private key is the 32-byte seed itself.
            assertEquals(seed, sk, "vector $i")
            assertEquals(pk, XWing.publicKey(sk.hexToByteArray()).toHexKey(), "vector $i pk")
            assertTrue(XWing.isValidPublicKey(pk.hexToByteArray()), "vector $i pk is valid")
            val sent = XWing.encapsulate(pk.hexToByteArray(), eseed.hexToByteArray())
            assertEquals(ct, sent.ciphertext.toHexKey(), "vector $i ct")
            assertEquals(ss, sent.sharedSecret.toHexKey(), "vector $i ss")
            assertEquals(ss, XWing.decapsulate(sk.hexToByteArray(), ct.hexToByteArray()).toHexKey(), "vector $i decaps")
        }
    }

    /** The draft's vectors through the parsed keys, plus one key used for 100 encapsulations. */
    @Test
    fun parsedKeys() {
        for ((i, row) in XWING_VECTORS.withIndex()) {
            val (_, sk, pk, eseed, ct) = row.split("|")
            val ss = row.split("|")[5]
            val privateKey = XWing.PrivateKey.fromBytes(sk.hexToByteArray())
            assertEquals(pk, privateKey.publicKey.toByteArray().toHexKey(), "vector $i pk")
            assertEquals(sk, privateKey.toByteArray().toHexKey(), "vector $i sk")
            val publicKey = XWing.PublicKey.fromBytes(pk.hexToByteArray())
            assertEquals(pk, publicKey.toByteArray().toHexKey(), "vector $i parsed pk")
            for (key in listOf(publicKey, privateKey.publicKey)) {
                val sent = XWing.encapsulate(key, eseed.hexToByteArray())
                assertEquals(ct, sent.ciphertext.toHexKey(), "vector $i ct")
                assertEquals(ss, sent.sharedSecret.toHexKey(), "vector $i ss")
            }
            assertEquals(ss, XWing.decapsulate(privateKey, ct.hexToByteArray()).toHexKey(), "vector $i decaps")
        }

        val privateKey = XWing.PrivateKey.fromBytes(ByteArray(32) { (it * 11).toByte() })
        val publicKey = XWing.PublicKey.fromBytes(privateKey.publicKey.toByteArray())
        repeat(100) { i ->
            val eseed = ByteArray(64) { (it + i).toByte() }
            val sent = XWing.encapsulate(publicKey, eseed)
            assertContentEquals(XWing.encapsulate(publicKey.toByteArray(), eseed).ciphertext, sent.ciphertext, "call $i")
            assertContentEquals(sent.sharedSecret, XWing.decapsulate(privateKey, sent.ciphertext), "call $i")
            val fresh = XWing.encapsulate(publicKey)
            assertContentEquals(fresh.sharedSecret, XWing.decapsulate(privateKey, fresh.ciphertext), "fresh call $i")
        }

        // Parsing applies the byte calls' checks.
        assertFailsWith<IllegalArgumentException> { XWing.PrivateKey.fromBytes(ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { XWing.PublicKey.fromBytes(ByteArray(1215)) }
        val overflow =
            publicKey.toByteArray().also {
                it[0] = 0xff.toByte()
                it[1] = 0x0f
            }
        assertFailsWith<IllegalArgumentException> { XWing.PublicKey.fromBytes(overflow) }
        assertFailsWith<IllegalArgumentException> { XWing.encapsulate(overflow, ByteArray(64)) }
        assertFailsWith<IllegalArgumentException> { XWing.decapsulate(privateKey, ByteArray(1119)) }
        assertFailsWith<IllegalArgumentException> { XWing.encapsulate(publicKey, ByteArray(63)) }

        // A wiped key fails cleanly; its public key still works.
        val ct = XWing.encapsulate(privateKey.publicKey).ciphertext
        privateKey.wipe()
        assertFailsWith<IllegalStateException> { XWing.decapsulate(privateKey, ct) }
        assertFailsWith<IllegalStateException> { privateKey.toByteArray() }
        XWing.encapsulate(privateKey.publicKey)
        assertEquals("XWing.PrivateKey(<secret>)", privateKey.toString())
        assertEquals("XWing.PublicKey(<1216 bytes>)", publicKey.toString())
    }

    @Test
    fun roundTripAndValidation() {
        val pair = XWing.generateKeyPair()
        assertContentEquals(pair.publicKey, XWing.publicKey(pair.privateKey))
        val sent = XWing.encapsulate(pair.publicKey)
        assertContentEquals(sent.sharedSecret, XWing.decapsulate(pair.privateKey, sent.ciphertext))
        // The last 32 bytes are the X25519 key: the all-zero point is low order.
        assertFalse(XWing.isValidPublicKey(pair.publicKey.copyOf().also { it.fill(0, 1184, 1216) }))
        // A 12-bit coefficient of q = 3329 or more is out of range.
        assertFalse(
            XWing.isValidPublicKey(
                pair.publicKey.copyOf().also {
                    it[0] = 0xff.toByte()
                    it[1] = 0x0f
                },
            ),
        )
        assertFalse(XWing.isValidPublicKey(ByteArray(1215)))
        assertFailsWith<IllegalArgumentException> { XWing.encapsulate(ByteArray(1215)) }
        assertFailsWith<IllegalArgumentException> { XWing.decapsulate(ByteArray(31), sent.ciphertext) }
        assertFailsWith<IllegalArgumentException> { XWing.decapsulate(pair.privateKey, ByteArray(1119)) }
    }

    /**
     * A low-order X25519 half, as draft-connolly-cfrg-xwing-kem-06 §5.3 allows: the all-zero
     * X25519 secret is hashed like any other, so decapsulation and encapsulation succeed;
     * [XWing.isValidPublicKey], the sender's check, is false for every such key.
     */
    @Test
    fun lowOrderX25519Halves() {
        val sk = ByteArray(32) { (it * 7 + 3).toByte() }
        val pk = XWing.publicKey(sk)
        assertTrue(XWing.isValidPublicKey(pk))
        // The key's halves, expanded as the draft does: SHAKE256(sk, 96) = ML-KEM seed || sk_X.
        val expanded = shake256(sk, 96)
        val mlkem = MlKem768.keyPairFromSeed(expanded.copyOfRange(0, 64))
        val pkX = X25519.publicFromPrivate(expanded.copyOfRange(64, 96))
        val sent = XWing.encapsulate(pk, ByteArray(64) { it.toByte() })
        val ctM = sent.ciphertext.copyOfRange(0, MlKem768.CIPHERTEXT_SIZE)
        val ssM = MlKem768.decapsulate(mlkem.decapsulationKey, ctM)
        val label = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

        for (u in X25519Test.SMALL_ORDER_ENCODINGS) {
            val ctX = u.hexToByteArray()
            // Decapsulating a low-order ct_X: SHA3-256(ss_M || 0^32 || ct_X || pk_X || label).
            val ss = XWing.decapsulate(sk, ctM + ctX)
            assertEquals(32, ss.size)
            assertContentEquals(sha3256(ssM + ByteArray(32) + ctX + pkX + label), ss, "ct_X = $u")

            // Encapsulating to a key with a low-order pk_X works too; only the check refuses it.
            val lowOrderKey = pk.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE) + ctX
            assertFalse(XWing.isValidPublicKey(lowOrderKey), "pk_X = $u is low order")
            val toLowOrder = XWing.encapsulate(lowOrderKey, ByteArray(64) { (it + 1).toByte() })
            assertEquals(XWing.CIPHERTEXT_SIZE, toLowOrder.ciphertext.size)
            assertEquals(32, toLowOrder.sharedSecret.size)
        }
    }
}
