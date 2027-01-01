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
import com.vitorpamplona.crypto.hybrid.MlKem1024P384
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.pqvectors.HPKE_BASE_MLKEM1024_P384_VECTORS
import com.vitorpamplona.crypto.pqvectors.HPKE_BASE_ML_KEM_1024_VECTORS
import com.vitorpamplona.crypto.pqvectors.HPKE_BASE_X25519_VECTORS
import com.vitorpamplona.crypto.pqvectors.HPKE_BASE_XWING_VECTORS
import com.vitorpamplona.crypto.pqvectors.HPKE_XWING_HKDF_SHA384_CHACHA_DERIVED
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_HPKE_X25519_DECRYPT
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_HPKE_X25519_ENCAP
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_HPKE_X25519_SEQUENCE
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.sha3.shake256
import com.vitorpamplona.crypto.toHexKey
import com.vitorpamplona.crypto.xwing.XWing
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * RFC 9180 HPKE, base mode: the RFC's DHKEM(X25519) vectors for every KDF and AEAD pair,
 * Wycheproof's (HKDF-SHA384 included; small-order, malformed and wrong-length enc; sequences),
 * draft-ietf-hpke-pq's X-Wing, ML-KEM-1024 and MLKEM1024-P384 vectors, and the X-Wing suite Marmot's post-quantum Welcome uses
 * (0x647a, HKDF-SHA384, ChaCha20Poly1305).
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
            // Encryptions 0, 1, 255 and 256; the messages in between are sealed and opened
            // with empty inputs, which advances both sequence numbers the same way.
            val kept = p.drop(10).chunked(4)
            if (aead == HpkeAead.EXPORT_ONLY) {
                assertTrue(kept.isEmpty(), "$kdf $aead has no encryptions")
            } else {
                assertEquals(listOf(0, 1, 255, 256), kept.map { it[0].toInt() }, "$kdf $aead kept encryptions")
            }
            var seq = 0
            for ((at, aadHex, ptHex, ctHex) in kept) {
                while (seq < at.toInt()) {
                    receiver.open(ByteArray(0), sender.seal(ByteArray(0), ByteArray(0)))
                    seq++
                }
                val aad = aadHex.hexToByteArray()
                val pt = ptHex.hexToByteArray()
                assertEquals(ctHex, sender.seal(aad, pt).toHexKey(), "$kdf $aead ct $at")
                assertContentEquals(pt, receiver.open(aad, ctHex.hexToByteArray()), "$kdf $aead open $at")
                seq++
            }
            if (p[9].isNotEmpty()) {
                val context = p[7].hexToByteArray()
                val length = p[8].toInt()
                assertEquals(p[9], sender.export(context, length).toHexKey(), "$kdf $aead sender export")
                assertEquals(p[9], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
            }
        }
    }

    private fun suite(
        kdf: String,
        aead: String,
    ) = Hpke(
        HpkeKem.DHKEM_X25519_HKDF_SHA256,
        HpkeKdf.entries.first { it.id == kdf.toInt() },
        HpkeAead.entries.first { it.id == aead.toInt() },
    )

    /** Wycheproof's decryptions, HKDF-SHA384 and HKDF-SHA512 included. */
    @Test
    fun wycheproofDecrypt() {
        assertTrue(WYCHEPROOF_HPKE_X25519_DECRYPT.any { it.split("|")[3] == "2" }, "has HKDF-SHA384 rows")
        for (row in WYCHEPROOF_HPKE_X25519_DECRYPT) {
            val p = row.split("|")
            val (tc, result, flags) = p
            val hpke = suite(p[3], p[4])
            val skR = p[5].hexToByteArray()
            val info = p[8].hexToByteArray()
            val enc = p[9].hexToByteArray()
            val aad = p[10].hexToByteArray()
            val pt = p[11].hexToByteArray()
            val ct = p[12].hexToByteArray()
            val opened =
                try {
                    hpke.openOrNull(enc, skR, info, aad, ct)
                } catch (e: IllegalArgumentException) {
                    null
                }
            // "acceptable" rows (a long info, a twist point, bit 255 set in enc) are what an
            // RFC-literal receiver opens, as this one does.
            if (result == "invalid") {
                assertNull(opened, "tc $tc ($flags) must be rejected")
            } else {
                assertContentEquals(pt, opened, "tc $tc ($flags) opens")
            }
            if (p[7].isNotEmpty()) {
                // The pseudorandom rows give the sender's ikmE: sealing must give the same bytes.
                val (sentEnc, sender) = hpke.setupSender(p[6].hexToByteArray(), info, p[7].hexToByteArray())
                assertContentEquals(enc, sentEnc, "tc $tc enc")
                assertContentEquals(ct, sender.seal(aad, pt), "tc $tc ct")
            }
        }
    }

    /** Wycheproof's encapsulations: a low-order or wrong-length recipient key throws. */
    @Test
    fun wycheproofEncap() {
        for (row in WYCHEPROOF_HPKE_X25519_ENCAP) {
            val p = row.split("|")
            val (tc, result, flags) = p
            val hpke = suite(p[3], p[4])
            val info = p[7].hexToByteArray()
            val sealed =
                try {
                    val (enc, sender) = hpke.setupSender(p[5].hexToByteArray(), info, p[6].hexToByteArray())
                    enc to sender.seal(p[9].hexToByteArray(), p[10].hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (result == "invalid") {
                assertNull(sealed, "tc $tc ($flags) must be rejected")
            } else {
                assertTrue(sealed != null, "tc $tc ($flags)")
                assertEquals(p[8], sealed.first.toHexKey(), "tc $tc enc")
                assertEquals(p[11], sealed.second.toHexKey(), "tc $tc ct")
            }
        }
    }

    /** Wycheproof's multi-message runs: a failed Open does not advance the sequence number. */
    @Test
    fun wycheproofSequence() {
        for (row in WYCHEPROOF_HPKE_X25519_SEQUENCE) {
            val p = row.split("|")
            val (tc, _, flags) = p
            val receiver = suite(p[3], p[4]).setupReceiver(p[7].hexToByteArray(), p[5].hexToByteArray(), p[6].hexToByteArray())
            for ((seq, result, aad, pt, ct) in p.drop(8).chunked(5)) {
                assertEquals(seq.toLong(), receiver.sequence, "tc $tc ($flags) sequence")
                val opened = receiver.openOrNull(aad.hexToByteArray(), ct.hexToByteArray())
                if (result == "valid") {
                    assertContentEquals(pt.hexToByteArray(), opened, "tc $tc ($flags) seq $seq")
                } else {
                    assertNull(opened, "tc $tc ($flags) seq $seq must be rejected")
                }
            }
        }
    }

    /** A large output is kept as "#" + its SHA-256 (scripts/pq/generate.py). */
    private fun assertBytes(
        expected: String,
        actual: ByteArray,
        message: String,
    ) {
        if (expected.startsWith("#")) {
            assertEquals(expected.substring(1), sha256(actual).toHexKey(), message)
        } else {
            assertEquals(expected, actual.toHexKey(), message)
        }
    }

    @Test
    fun hpkePqXWingVectors() {
        assertTrue(HPKE_BASE_XWING_VECTORS.isNotEmpty())
        for (row in HPKE_BASE_XWING_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.XWING, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            assertEquals(p[3], skR.toHexKey(), "$kdf $aead skR")
            assertBytes(p[4], pkR, "$kdf $aead pkR")
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(pkR, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            assertEquals(p[7], XWing.decapsulate(skR, enc).toHexKey(), "$kdf $aead shared secret")
            val receiver = hpke.setupReceiver(enc, skR, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], sender.export(context, length).toHexKey(), "$kdf $aead sender export")
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    /** draft-ietf-hpke-pq's X-Wing vectors through the parsed-key entry points. */
    @Test
    fun hpkePqXWingVectorsWithParsedKeys() {
        for (row in HPKE_BASE_XWING_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.XWING, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            val privateKey = XWing.PrivateKey.fromBytes(skR)
            val publicKey = XWing.PublicKey.fromBytes(pkR)
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(publicKey, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            val receiver = hpke.setupReceiver(enc, privateKey, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            assertContentEquals(pt, hpke.open(enc, privateKey, info, aad, p[11].hexToByteArray()), "$kdf $aead single-shot open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    @Test
    fun hpkePqMlKem1024Vectors() {
        assertTrue(HPKE_BASE_ML_KEM_1024_VECTORS.isNotEmpty())
        for (row in HPKE_BASE_ML_KEM_1024_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.ML_KEM_1024, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            assertEquals(p[3], skR.toHexKey(), "$kdf $aead skR")
            assertBytes(p[4], pkR, "$kdf $aead pkR")
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(pkR, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            assertEquals(p[7], MlKem1024.decapsulate(MlKem1024.decapsulationKeyFromSeed(skR), enc).toHexKey(), "$kdf $aead shared secret")
            val receiver = hpke.setupReceiver(enc, skR, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], sender.export(context, length).toHexKey(), "$kdf $aead sender export")
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    /** draft-ietf-hpke-pq's ML-KEM-1024 vectors through the parsed-key entry points. */
    @Test
    fun hpkePqMlKem1024VectorsWithParsedKeys() {
        for (row in HPKE_BASE_ML_KEM_1024_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.ML_KEM_1024, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            val privateKey = MlKem1024.decapsulationKeyFromSeed(skR)
            val publicKey = MlKem1024.EncapsulationKey.fromBytes(pkR)
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(publicKey, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            val receiver = hpke.setupReceiver(enc, privateKey, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            assertContentEquals(pt, hpke.open(enc, privateKey, info, aad, p[11].hexToByteArray()), "$kdf $aead single-shot open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    @Test
    fun mlKem1024ParsedKeysRoundTrip() {
        val hpke = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val (sk, pk) = hpke.generateKeyPair()
        val privateKey = MlKem1024.decapsulationKeyFromSeed(sk)
        val publicKey = MlKem1024.EncapsulationKey.fromBytes(pk)
        val info = "info".encodeToByteArray()
        repeat(10) { i ->
            val message = byteArrayOf(i.toByte(), 1, 2)
            val sealed = hpke.seal(publicKey, info, ByteArray(0), message)
            assertContentEquals(message, hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext))
            assertContentEquals(message, hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
            val bytesSealed = hpke.seal(pk, info, ByteArray(0), message)
            assertContentEquals(message, hpke.openOrNull(bytesSealed.enc, privateKey, info, ByteArray(0), bytesSealed.ciphertext))
            assertNull(hpke.openOrNull(sealed.enc, privateKey, info, byteArrayOf(1), sealed.ciphertext))
        }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1567), privateKey, info) }
        // Only the ML-KEM-1024 suite takes ML-KEM-1024 keys, and it takes no X-Wing key.
        val xWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        assertFailsWith<IllegalArgumentException> { xWing.seal(publicKey, info, ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { xWing.setupReceiver(ByteArray(1120), privateKey, info) }
        val (xSk, xPk) = xWing.generateKeyPair()
        assertFailsWith<IllegalArgumentException> { hpke.seal(XWing.PublicKey.fromBytes(xPk), info, ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1568), XWing.PrivateKey.fromBytes(xSk), info) }
        privateKey.close()
        val sealed = hpke.seal(publicKey, info, ByteArray(0), byteArrayOf(1))
        assertFailsWith<IllegalStateException> { hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext) }
    }

    /** Every KDF and AEAD with ML-KEM-1024: several messages in order, exports, and what must not open. */
    @Test
    fun mlKem1024EverySuite() {
        val info = "info".encodeToByteArray()
        for (kdf in HpkeKdf.entries) {
            for (aead in HpkeAead.entries) {
                val hpke = Hpke(HpkeKem.ML_KEM_1024, kdf, aead)
                val (sk, pk) = hpke.generateKeyPair()
                assertEquals(HpkeKem.ML_KEM_1024.privateKeySize, sk.size)
                assertEquals(HpkeKem.ML_KEM_1024.publicKeySize, pk.size)
                assertContentEquals(pk, hpke.publicKey(sk))
                val skBefore = sk.copyOf()
                val pkBefore = pk.copyOf()
                val (enc, sender) = hpke.setupSender(pk, info)
                assertEquals(HpkeKem.ML_KEM_1024.encSize, enc.size)
                val receiver = hpke.setupReceiver(enc, sk, info)
                assertContentEquals(sender.export(byteArrayOf(1), 40), receiver.export(byteArrayOf(1), 40), "$kdf $aead export")
                assertContentEquals(skBefore, sk)
                assertContentEquals(pkBefore, pk)
                if (aead == HpkeAead.EXPORT_ONLY) {
                    assertFailsWith<IllegalArgumentException> { sender.seal(ByteArray(0), byteArrayOf(1)) }
                    continue
                }
                val aad = byteArrayOf(9)
                for (size in listOf(0, 1, 16, 1000)) {
                    val message = ByteArray(size) { it.toByte() }
                    assertContentEquals(message, receiver.open(aad, sender.seal(aad, message)), "$kdf $aead $size")
                }
                val sealed = hpke.seal(pk, info, aad, byteArrayOf(5))
                assertContentEquals(byteArrayOf(5), hpke.open(sealed.enc, sk, info, aad, sealed.ciphertext))
                // Another info, another aad, a changed ciphertext, a changed enc (ML-KEM rejects it
                // implicitly, so the AEAD key differs) and another key.
                assertNull(hpke.openOrNull(sealed.enc, sk, byteArrayOf(1), aad, sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, sk, info, aad, sealed.ciphertext.copyOf().also { it[0] = (it[0] + 1).toByte() }))
                assertNull(hpke.openOrNull(sealed.enc.copyOf().also { it[700] = (it[700] + 1).toByte() }, sk, info, aad, sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, hpke.generateKeyPair().first, info, aad, sealed.ciphertext))
                assertFailsWith<IllegalArgumentException> { hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext) }
            }
        }
    }

    @Test
    fun mlKem1024RejectsInvalidKeysAndSizes() {
        val hpke = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val (sk, pk) = hpke.generateKeyPair()
        val info = ByteArray(0)
        for (size in listOf(0, 1184, 1567, 1569)) {
            assertFailsWith<IllegalArgumentException> { hpke.setupSender(pk.copyOf(size), info) }
            assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(size), sk, info) }
        }
        // The expanded 3,168-byte decapsulation key is not HPKE's private key.
        for (size in listOf(0, 32, 63, 65, 3168)) {
            assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1568), sk.copyOf(size), info) }
            assertFailsWith<IllegalArgumentException> { hpke.publicKey(sk.copyOf(size)) }
        }
        for (size in listOf(0, 31, 33, 64)) assertFailsWith<IllegalArgumentException> { hpke.setupSender(pk, info, ByteArray(size)) }
        // FIPS 203 §7.2's modulus check: a coefficient of 0xfff.
        val invalid = pk.copyOf().also { it.fill(-1, 0, 3) }
        assertFailsWith<IllegalArgumentException> { hpke.setupSender(invalid, info) }
        assertFailsWith<IllegalArgumentException> { hpke.seal(invalid, info, info, byteArrayOf(1)) }
    }

    @Test
    fun mlKem1024DeriveKeyPairIsDeterministicAndSeedSized() {
        val hpke = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val ikm = ByteArray(48) { it.toByte() }
        val (sk1, pk1) = hpke.deriveKeyPair(ikm)
        val (sk2, pk2) = hpke.deriveKeyPair(ikm)
        assertEquals(MlKem1024.SEED_SIZE, sk1.size)
        assertContentEquals(sk1, sk2)
        assertContentEquals(pk1, pk2)
        assertContentEquals(MlKem1024.keyPairFromSeed(sk1).encapsulationKey, pk1)
        assertContentEquals(ByteArray(48) { it.toByte() }, ikm)
        // The derivation labels the ikm, and the KEM's id: neither SHAKE256(ikm) nor X-Wing's seed.
        assertFalse(sk1.contentEquals(shake256(ikm, 64)))
        val xWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        assertFalse(sk1.copyOf(32).contentEquals(xWing.deriveKeyPair(ikm).first))
    }

    @Test
    fun hpkePqMlKem1024P384Vectors() {
        assertTrue(HPKE_BASE_MLKEM1024_P384_VECTORS.isNotEmpty())
        for (row in HPKE_BASE_MLKEM1024_P384_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.MLKEM1024_P384, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            assertEquals(p[3], skR.toHexKey(), "$kdf $aead skR")
            assertBytes(p[4], pkR, "$kdf $aead pkR")
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(pkR, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            assertEquals(p[7], MlKem1024P384.decapsulate(skR, enc).toHexKey(), "$kdf $aead shared secret")
            val receiver = hpke.setupReceiver(enc, skR, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], sender.export(context, length).toHexKey(), "$kdf $aead sender export")
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    /** draft-ietf-hpke-pq's MLKEM1024-P384 vectors through the parsed-key entry points. */
    @Test
    fun hpkePqMlKem1024P384VectorsWithParsedKeys() {
        for (row in HPKE_BASE_MLKEM1024_P384_VECTORS) {
            val p = row.split("|")
            val kdf = HpkeKdf.entries.first { it.id == p[0].toInt() }
            val aead = HpkeAead.entries.first { it.id == p[1].toInt() }
            val hpke = Hpke(HpkeKem.MLKEM1024_P384, kdf, aead)
            val (skR, pkR) = hpke.deriveKeyPair(p[2].hexToByteArray())
            val privateKey = MlKem1024P384.PrivateKey.fromBytes(skR)
            val publicKey = MlKem1024P384.PublicKey.fromBytes(pkR)
            val info = p[8].hexToByteArray()
            val (enc, sender) = hpke.setupSender(publicKey, info, p[5].hexToByteArray())
            assertBytes(p[6], enc, "$kdf $aead enc")
            val receiver = hpke.setupReceiver(enc, privateKey, info)
            val aad = p[9].hexToByteArray()
            val pt = p[10].hexToByteArray()
            assertEquals(p[11], sender.seal(aad, pt).toHexKey(), "$kdf $aead ct")
            assertContentEquals(pt, receiver.open(aad, p[11].hexToByteArray()), "$kdf $aead open")
            assertContentEquals(pt, hpke.open(enc, privateKey, info, aad, p[11].hexToByteArray()), "$kdf $aead single-shot open")
            val context = p[12].hexToByteArray()
            val length = p[13].toInt()
            assertEquals(p[14], receiver.export(context, length).toHexKey(), "$kdf $aead receiver export")
        }
    }

    @Test
    fun mlKem1024P384ParsedKeysRoundTrip() {
        val hpke = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val (sk, pk) = hpke.generateKeyPair()
        val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
        val publicKey = MlKem1024P384.PublicKey.fromBytes(pk)
        val info = "info".encodeToByteArray()
        repeat(10) { i ->
            val message = byteArrayOf(i.toByte(), 1, 2)
            val sealed = hpke.seal(publicKey, info, ByteArray(0), message)
            assertContentEquals(message, hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext))
            assertContentEquals(message, hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
            val bytesSealed = hpke.seal(pk, info, ByteArray(0), message)
            assertContentEquals(message, hpke.openOrNull(bytesSealed.enc, privateKey, info, ByteArray(0), bytesSealed.ciphertext))
            assertNull(hpke.openOrNull(sealed.enc, privateKey, info, byteArrayOf(1), sealed.ciphertext))
        }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1664), privateKey, info) }
        // Only the MLKEM1024-P384 suite takes MLKEM1024-P384 keys, and it takes no X-Wing key.
        val xWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        assertFailsWith<IllegalArgumentException> { xWing.seal(publicKey, info, ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { xWing.setupReceiver(ByteArray(1120), privateKey, info) }
        val (xSk, xPk) = xWing.generateKeyPair()
        assertFailsWith<IllegalArgumentException> { hpke.seal(XWing.PublicKey.fromBytes(xPk), info, ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1665), XWing.PrivateKey.fromBytes(xSk), info) }
        privateKey.close()
        val sealed = hpke.seal(publicKey, info, ByteArray(0), byteArrayOf(1))
        assertFailsWith<IllegalStateException> { hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext) }
    }

    /** Every KDF and AEAD with MLKEM1024-P384: several messages in order, exports, and what must not open. */
    @Test
    fun mlKem1024P384EverySuite() {
        val info = "info".encodeToByteArray()
        for (kdf in HpkeKdf.entries) {
            for (aead in HpkeAead.entries) {
                val hpke = Hpke(HpkeKem.MLKEM1024_P384, kdf, aead)
                val (sk, pk) = hpke.generateKeyPair()
                assertEquals(HpkeKem.MLKEM1024_P384.privateKeySize, sk.size)
                assertEquals(HpkeKem.MLKEM1024_P384.publicKeySize, pk.size)
                assertContentEquals(pk, hpke.publicKey(sk))
                val skBefore = sk.copyOf()
                val pkBefore = pk.copyOf()
                val (enc, sender) = hpke.setupSender(pk, info)
                assertEquals(HpkeKem.MLKEM1024_P384.encSize, enc.size)
                val receiver = hpke.setupReceiver(enc, sk, info)
                assertContentEquals(sender.export(byteArrayOf(1), 40), receiver.export(byteArrayOf(1), 40), "$kdf $aead export")
                assertContentEquals(skBefore, sk)
                assertContentEquals(pkBefore, pk)
                if (aead == HpkeAead.EXPORT_ONLY) {
                    assertFailsWith<IllegalArgumentException> { sender.seal(ByteArray(0), byteArrayOf(1)) }
                    continue
                }
                val aad = byteArrayOf(9)
                for (size in listOf(0, 1, 16, 1000)) {
                    val message = ByteArray(size) { it.toByte() }
                    assertContentEquals(message, receiver.open(aad, sender.seal(aad, message)), "$kdf $aead $size")
                }
                val sealed = hpke.seal(pk, info, aad, byteArrayOf(5))
                assertContentEquals(byteArrayOf(5), hpke.open(sealed.enc, sk, info, aad, sealed.ciphertext))
                // Another info, another aad, a changed ciphertext, a changed enc (ML-KEM rejects it
                // implicitly, so the AEAD key differs) and another key.
                assertNull(hpke.openOrNull(sealed.enc, sk, byteArrayOf(1), aad, sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, sk, info, aad, sealed.ciphertext.copyOf().also { it[0] = (it[0] + 1).toByte() }))
                assertNull(hpke.openOrNull(sealed.enc.copyOf().also { it[700] = (it[700] + 1).toByte() }, sk, info, aad, sealed.ciphertext))
                assertNull(hpke.openOrNull(sealed.enc, hpke.generateKeyPair().first, info, aad, sealed.ciphertext))
                assertFailsWith<IllegalArgumentException> { hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext) }
            }
        }
    }

    @Test
    fun mlKem1024P384RejectsInvalidKeysAndSizes() {
        val hpke = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val (sk, pk) = hpke.generateKeyPair()
        val info = ByteArray(0)
        for (size in listOf(0, 1568, 1664, 1666)) {
            assertFailsWith<IllegalArgumentException> { hpke.setupSender(pk.copyOf(size), info) }
            assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(size), sk, info) }
        }
        for (size in listOf(0, 31, 33, 64)) {
            assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1665), sk.copyOf(size), info) }
            assertFailsWith<IllegalArgumentException> { hpke.publicKey(sk.copyOf(size)) }
        }
        for (size in listOf(0, 32, 79, 81)) assertFailsWith<IllegalArgumentException> { hpke.setupSender(pk, info, ByteArray(size) { 1 }) }
        // FIPS 203 §7.2's modulus check: a coefficient of 0xfff.
        val invalid = pk.copyOf().also { it.fill(-1, 0, 3) }
        assertFailsWith<IllegalArgumentException> { hpke.setupSender(invalid, info) }
        assertFailsWith<IllegalArgumentException> { hpke.seal(invalid, info, info, byteArrayOf(1)) }
        // A point off the curve, in the public key and in enc.
        val offCurve = pk.copyOf().also { it[1664] = (it[1664].toInt() xor 1).toByte() }
        assertFailsWith<IllegalArgumentException> { hpke.setupSender(offCurve, info) }
        val enc = hpke.setupSender(pk, info).first
        enc[1664] = (enc[1664].toInt() xor 1).toByte()
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(enc, sk, info) }
    }

    /** What a sender or the network controls gives null, whichever byte of enc it changes; a caller's mistake throws. */
    @Test
    fun mlKem1024P384OpenOrNullGivesNullForAMalformedPoint() {
        val hpke = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val (sk, pk) = hpke.generateKeyPair()
        val privateKey = MlKem1024P384.PrivateKey.fromBytes(sk)
        val none = ByteArray(0)
        val sealed = hpke.seal(pk, none, none, byteArrayOf(5))
        assertContentEquals(byteArrayOf(5), hpke.openOrNull(sealed.enc, sk, none, none, sealed.ciphertext))
        assertContentEquals(byteArrayOf(5), hpke.openOrNull(sealed.enc, privateKey, none, none, sealed.ciphertext))

        fun changed(change: (ByteArray) -> Unit) = sealed.enc.copyOf().also(change)
        val malformed =
            listOf(
                "off the curve" to changed { it[1664] = (it[1664].toInt() xor 1).toByte() },
                "compressed" to changed { it[1568] = 2 },
                "x above p" to changed { it.fill(-1, 1569, 1617) },
                "y above p" to changed { it.fill(-1, 1617, 1665) },
                "all zero" to changed { it.fill(0, 1568, 1665) },
            )
        for ((what, enc) in malformed) {
            assertNull(hpke.openOrNull(enc, sk, none, none, sealed.ciphertext), what)
            assertNull(hpke.openOrNull(enc, privateKey, none, none, sealed.ciphertext), what)
            assertFailsWith<IllegalArgumentException>(what) { hpke.open(enc, sk, none, none, sealed.ciphertext) }
            assertFailsWith<IllegalArgumentException>(what) { hpke.open(enc, privateKey, none, none, sealed.ciphertext) }
        }

        val enc = malformed.first().second
        for (size in listOf(0, 1568, 1664, 1666)) {
            assertFailsWith<IllegalArgumentException> { hpke.openOrNull(enc.copyOf(size), sk, none, none, sealed.ciphertext) }
            assertFailsWith<IllegalArgumentException> { hpke.openOrNull(enc.copyOf(size), privateKey, none, none, sealed.ciphertext) }
        }
        assertFailsWith<IllegalArgumentException> { hpke.openOrNull(enc, sk.copyOf(31), none, none, sealed.ciphertext) }
        val exportOnly = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.EXPORT_ONLY)
        assertFailsWith<IllegalArgumentException> { exportOnly.openOrNull(enc, sk, none, none, sealed.ciphertext) }
        val mlKem = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        assertFailsWith<IllegalArgumentException> { mlKem.openOrNull(enc, privateKey, none, none, sealed.ciphertext) }
        privateKey.wipe()
        assertFailsWith<IllegalStateException> { hpke.openOrNull(enc, privateKey, none, none, sealed.ciphertext) }
    }

    @Test
    fun mlKem1024P384DeriveKeyPairIsDeterministicAndSeedSized() {
        val hpke = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        val ikm = ByteArray(48) { it.toByte() }
        val (sk1, pk1) = hpke.deriveKeyPair(ikm)
        val (sk2, pk2) = hpke.deriveKeyPair(ikm)
        assertEquals(MlKem1024P384.PRIVATE_KEY_SIZE, sk1.size)
        assertContentEquals(sk1, sk2)
        assertContentEquals(pk1, pk2)
        assertContentEquals(MlKem1024P384.publicKey(sk1), pk1)
        assertContentEquals(ByteArray(48) { it.toByte() }, ikm)
        // The derivation labels the ikm, and the KEM's id: neither SHAKE256(ikm) nor X-Wing's seed.
        assertFalse(sk1.contentEquals(shake256(ikm, 32)))
        val xWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
        assertFalse(sk1.contentEquals(xWing.deriveKeyPair(ikm).first))
    }

    @Test
    fun xWingParsedKeysRoundTrip() {
        val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)
        val (sk, pk) = hpke.generateKeyPair()
        val privateKey = XWing.PrivateKey.fromBytes(sk)
        val publicKey = XWing.PublicKey.fromBytes(pk)
        val info = "info".encodeToByteArray()
        repeat(20) { i ->
            val message = byteArrayOf(i.toByte(), 1, 2)
            val sealed = hpke.seal(publicKey, info, ByteArray(0), message)
            assertContentEquals(message, hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext))
            assertContentEquals(message, hpke.open(sealed.enc, sk, info, ByteArray(0), sealed.ciphertext))
            val bytesSealed = hpke.seal(pk, info, ByteArray(0), message)
            assertContentEquals(message, hpke.openOrNull(bytesSealed.enc, privateKey, info, ByteArray(0), bytesSealed.ciphertext))
            assertNull(hpke.openOrNull(sealed.enc, privateKey, info, byteArrayOf(1), sealed.ciphertext))
        }
        assertFailsWith<IllegalArgumentException> { hpke.setupReceiver(ByteArray(1119), privateKey, info) }
        // Only the X-Wing suite takes X-Wing keys.
        val x25519 = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
        assertFailsWith<IllegalArgumentException> { x25519.seal(publicKey, info, ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { x25519.setupReceiver(ByteArray(32), privateKey, info) }
        privateKey.close()
        val sealed = hpke.seal(publicKey, info, ByteArray(0), byteArrayOf(1))
        assertFailsWith<IllegalStateException> { hpke.open(sealed.enc, privateKey, info, ByteArray(0), sealed.ciphertext) }
    }

    /**
     * Marmot's suite, X-Wing + HKDF-SHA384 + ChaCha20Poly1305, which has no published vector:
     * scripts/pq/hpke_derive.py computed its key schedule with Python's cryptography (OpenSSL)
     * from draft-ietf-hpke-pq's X-Wing inputs, after checking the same code against the
     * draft's HKDF-SHA256 row.
     */
    @Test
    fun xWingHkdfSha384ChaChaDerivedVector() {
        for (row in HPKE_XWING_HKDF_SHA384_CHACHA_DERIVED) {
            val p = row.split("|")
            val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)
            val (skR, pkR) = hpke.deriveKeyPair(p[0].hexToByteArray())
            val info = p[3].hexToByteArray()
            val (enc, sender) = hpke.setupSender(pkR, info, p[1].hexToByteArray())
            assertEquals(p[2], XWing.decapsulate(skR, enc).toHexKey(), "shared secret")
            val receiver = hpke.setupReceiver(enc, skR, info)
            for ((seq, aadHex, ptHex, ctHex) in p.subList(7, 15).chunked(4)) {
                val aad = aadHex.hexToByteArray()
                val pt = ptHex.hexToByteArray()
                assertEquals(ctHex, sender.seal(aad, pt).toHexKey(), "ct $seq")
                assertContentEquals(pt, receiver.open(aad, ctHex.hexToByteArray()), "open $seq")
            }
            for ((context, length, exported) in p.subList(15, p.size).chunked(3)) {
                assertEquals(exported, sender.export(context.hexToByteArray(), length.toInt()).toHexKey(), "sender export")
                assertEquals(exported, receiver.export(context.hexToByteArray(), length.toInt()).toHexKey(), "receiver export")
            }
        }
    }

    @Test
    fun exportOnlyContextRefusesSealAndOpen() {
        val hpke = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.EXPORT_ONLY)
        val (sk, pk) = hpke.generateKeyPair()
        val (enc, sender) = hpke.setupSender(pk, ByteArray(0))
        val receiver = hpke.setupReceiver(enc, sk, ByteArray(0))
        // Before the fix the empty base nonce threw ArrayIndexOutOfBoundsException on the JVM.
        assertFailsWith<IllegalArgumentException> { sender.seal(ByteArray(0), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { receiver.open(ByteArray(0), ByteArray(16)) }
        assertFailsWith<IllegalArgumentException> { receiver.openOrNull(ByteArray(0), ByteArray(16)) }
        assertContentEquals(sender.export(byteArrayOf(1), 32), receiver.export(byteArrayOf(1), 32))
    }

    @Test
    fun sequenceNumberDoesNotWrap() {
        val hpke = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.CHACHA20_POLY1305)
        val (sk, pk) = hpke.generateKeyPair()
        val (enc, sender) = hpke.setupSender(pk, ByteArray(0))
        val receiver = hpke.setupReceiver(enc, sk, ByteArray(0))
        sender.sequence = Long.MAX_VALUE - 1
        receiver.sequence = Long.MAX_VALUE - 1
        val last = sender.seal(ByteArray(0), byteArrayOf(7))
        assertContentEquals(byteArrayOf(7), receiver.open(ByteArray(0), last))
        assertFailsWith<IllegalArgumentException> { sender.seal(ByteArray(0), byteArrayOf(7)) }
        assertFailsWith<IllegalArgumentException> { receiver.openOrNull(ByteArray(0), last) }
    }

    /** X-Wing does not reject a low-order X25519 half (the draft hashes it like any other). */
    @Test
    fun xWingSealsToALowOrderX25519Half() {
        val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)
        val (sk, pk) = hpke.generateKeyPair()
        val lowOrder = pk.copyOf().also { it.fill(0, XWing.PUBLIC_KEY_SIZE - 32, XWing.PUBLIC_KEY_SIZE) }
        assertFalse(XWing.isValidPublicKey(lowOrder))
        val sealed = hpke.seal(lowOrder, ByteArray(0), ByteArray(0), byteArrayOf(1, 2, 3))
        assertEquals(XWing.CIPHERTEXT_SIZE, sealed.enc.size)
        // The real key's ML-KEM half still decapsulates, but its X25519 secret differs, so
        // the AEAD key does too.
        assertNull(hpke.openOrNull(sealed.enc, sk, ByteArray(0), ByteArray(0), sealed.ciphertext))
    }

    @Test
    fun xWingDeriveKeyPairIsDeterministicAndSeedSized() {
        val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)
        val ikm = ByteArray(48) { it.toByte() }
        val (sk1, pk1) = hpke.deriveKeyPair(ikm)
        val (sk2, pk2) = hpke.deriveKeyPair(ikm)
        assertEquals(XWing.PRIVATE_KEY_SIZE, sk1.size)
        assertContentEquals(sk1, sk2)
        assertContentEquals(pk1, pk2)
        assertContentEquals(pk1, hpke.publicKey(sk1))
        // The derivation labels the ikm: the seed is not SHAKE256(ikm) itself.
        assertTrue(!sk1.contentEquals(shake256(ikm, 32)))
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
