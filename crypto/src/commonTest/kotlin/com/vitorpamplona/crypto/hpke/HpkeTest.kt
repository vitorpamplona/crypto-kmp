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
package com.vitorpamplona.crypto.hpke

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.pqvectors.HPKE_BASE_X25519_VECTORS
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * RFC 9180 HPKE, base mode: the RFC's DHKEM(X25519) vectors for every KDF and AEAD pair, and
 * the X-Wing suite Marmot's post-quantum Welcome uses (0x647a, HKDF-SHA384, ChaCha20Poly1305).
 */
class HpkeTest {
    @Test
    fun rfc9180Vectors() {
        for (row in HPKE_BASE_X25519_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            assertEquals(p[4], pkR.toHexKey(), "$kdf $aead pkR")
            val info = p[5].hexToByteArray()
            val (enc, sender) = hpke.setupSender(pkR, info, p[3].hexToByteArray())
            assertEquals(p[6], enc.toHexKey(), "$kdf $aead enc")
            val receiver = hpke.setupReceiver(enc, skR, info)
            if (aead != HpkeAead.EXPORT_ONLY) {
                val aad = p[7].hexToByteArray()
                val pt = p[8].hexToByteArray()
                assertEquals(p[9], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
                assertContentEquals(pt, receiver.open(aad, p[9].hexToByteArray()), "$kdf $aead open")
            }
            if (p[12].isNotEmpty()) {
                val context = p[10].hexToByteArray()
                val length = p[11].toInt()
                assertEquals(p[12], sender.export(context, length).toHexKey(), "$kdf $aead sender export")
                assertEquals(p[12], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
            }
        }
    }

    @Test
    fun xWingSuiteRoundTrip() {
        val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)
        val (sk, pk) = hpke.generateKeyPair()
        assertContentEquals(pk, hpke.publicKey(sk))
        val info = "marmot-pq-welcome-v1".encodeToByteArray()
        val sealed = hpke.seal(pk, info, ByteArray(0), "welcome".encodeToByteArray())
        assertEquals(1120, sealed.enc.size)
        assertContentEquals("welcome".encodeToByteArray(), hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
        assertNull(hpke.openOrNull(sealed.enc, sk, "another info".encodeToByteArray(), ByteArray(0), sealed.ciphertext))
        assertNull(hpke.openOrNull(sealed.enc, sk, info, byteArrayOf(1), sealed.ciphertext))
        assertFailsWith<IllegalArgumentException> { hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext.copyOf().also { it[0] = (it[0] + 1).toByte() }) }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1119), sk, info) }
    }

    @Test
    fun sequenceNumbersAdvance() {
        val hpke = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.CHACHA20_POLY1305)
        val (sk, pk) = hpke.generateKeyPair()
        val (enc, sender) = hpke.setupSender(pk, ByteArray(0))
        val receiver = hpke.setupReceiver(enc, sk, ByteArray(0))
        val first = sender.seal(ByteArray(0), byteArrayOf(1))
        val second = sender.seal(ByteArray(0), byteArrayOf(1))
        // Out of order: the receiver's nonce is for message 0.
        assertNull(receiver.openOrNull(ByteArray(0), second))
        assertContentEquals(byteArrayOf(1), receiver.open(ByteArray(0), first))
        assertContentEquals(byteArrayOf(1), receiver.open(ByteArray(0), second))
    }
}
