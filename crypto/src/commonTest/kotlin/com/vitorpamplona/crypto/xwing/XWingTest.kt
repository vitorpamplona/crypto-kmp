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

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.pqvectors.XWING_VECTORS
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** X-Wing (draft-connolly-cfrg-xwing-kem-06) against the draft's test vectors. */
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
}
