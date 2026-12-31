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
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mlkem.MlKem768
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** Every answer the JCA backends' checks compare against is the Kotlin code's. */
class JcaCheckVectorsTest {
    @Test
    fun mlKemAnswersAreTheKotlinCodes() {
        KotlinOnly.run {
            val pair = MlKem768.keyPairFromSeed(JcaCheckVectors.mlKemSeed())
            assertContentEquals(pair.decapsulationKey, JcaCheckVectors.mlKemDecapsulationKey())
            val e = MlKem768.encapsulate(pair.encapsulationKey, JcaCheckVectors.mlKemRandomness())
            assertContentEquals(e.ciphertext, JcaCheckVectors.mlKemCiphertext())
            assertContentEquals(JcaCheckVectors.sha256(e.sharedSecret), JcaCheckVectors.mlKemSharedSecretSha256)
            val tampered = e.ciphertext.copyOf().also { it[100] = (it[100].toInt() xor 4).toByte() }
            assertContentEquals(JcaCheckVectors.sha256(MlKem768.decapsulate(pair.decapsulationKey, tampered)), JcaCheckVectors.mlKemRejectedSha256)
        }
    }

    @Test
    fun mlDsaAnswersAreTheKotlinCodes() {
        KotlinOnly.run {
            val pair = MlDsa44.keyPairFromSeed(JcaCheckVectors.mlDsaSeed())
            assertContentEquals(pair.privateKey, JcaCheckVectors.mlDsaPrivateKey())
            assertContentEquals(pair.publicKey, JcaCheckVectors.mlDsaPublicKey())
            val message = JcaCheckVectors.mlDsaMessage()
            assertContentEquals(MlDsa44.sign(pair.privateKey, message, deterministic = true), JcaCheckVectors.mlDsaDeterministicSignature())
            // M' = 0 || |ctx| = 0 || M (FIPS 204 Algorithm 2).
            val hedged = MlDsa44.core.signInternal(pair.privateKey, byteArrayOf(0, 0) + message, JcaCheckVectors.mlDsaRnd())
            assertContentEquals(JcaCheckVectors.sha256(hedged), JcaCheckVectors.mlDsaHedgedSha256)
        }
    }

    @Test
    fun x25519AnswersAreTheKotlinLadders() {
        val rfcU = hexBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        val nine = ByteArray(32).also { it[0] = 9 }
        assertEquals(3, JcaX25519.CHECK_RFC_U.size)
        for (seed in 1..3) {
            val k = JcaX25519.checkScalar(seed)
            KotlinOnly.run {
                assertContentEquals(X25519.dhUnchecked(k, rfcU), hexBytes(JcaX25519.CHECK_RFC_U[seed - 1]))
                assertContentEquals(X25519.dhUnchecked(k, nine), hexBytes(JcaX25519.CHECK_NINE[seed - 1]))
            }
        }
    }
}
