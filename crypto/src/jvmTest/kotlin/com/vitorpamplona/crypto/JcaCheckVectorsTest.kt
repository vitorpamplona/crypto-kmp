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
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mldsa.MlDsaCore
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.MlKemEncapsulation
import com.vitorpamplona.crypto.mlkem.MlKemKeyPair
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** Every answer the JCA backends' checks compare against is the Kotlin code's. */
class JcaCheckVectorsTest {
    @Test
    fun mlKemAnswersAreTheKotlinCodes() {
        KotlinOnly.run {
            val m = JcaCheckVectors.mlKemRandomness()
            val pair = MlKem768.keyPairFromSeed(JcaCheckVectors.mlKemSeed())
            checkMlKem(JcaCheckVectors.MlKem768Answers, pair, MlKem768.encapsulate(pair.encapsulationKey, m), MlKem768::decapsulate)
            val pair1024 = MlKem1024.keyPairFromSeed(JcaCheckVectors.mlKemSeed())
            checkMlKem(JcaCheckVectors.MlKem1024Answers, pair1024, MlKem1024.encapsulate(pair1024.encapsulationKey, m), MlKem1024::decapsulate)
        }
    }

    private fun checkMlKem(
        answers: JcaCheckVectors.MlKemAnswers,
        pair: MlKemKeyPair,
        e: MlKemEncapsulation,
        decapsulate: (ByteArray, ByteArray) -> ByteArray,
    ) {
        assertContentEquals(pair.decapsulationKey, answers.decapsulationKey())
        assertContentEquals(e.ciphertext, answers.ciphertext())
        assertContentEquals(JcaCheckVectors.sha256(e.sharedSecret), answers.sharedSecretSha256)
        val tampered = e.ciphertext.copyOf().also { it[100] = (it[100].toInt() xor 4).toByte() }
        assertContentEquals(JcaCheckVectors.sha256(decapsulate(pair.decapsulationKey, tampered)), answers.rejectedSha256)
    }

    @Test
    fun mlDsaAnswersAreTheKotlinCodes() {
        KotlinOnly.run {
            checkMlDsa(JcaCheckVectors.MlDsa44Answers, MlDsa44.core)
            checkMlDsa(JcaCheckVectors.MlDsa87Answers, MlDsa87.core)
        }
    }

    private fun checkMlDsa(
        answers: JcaCheckVectors.MlDsaAnswers,
        core: MlDsaCore,
    ) {
        val pair = core.keyPairFromSeed(JcaCheckVectors.mlDsaSeed())
        assertContentEquals(pair.privateKey, answers.privateKey())
        assertContentEquals(pair.publicKey, answers.publicKey())
        val message = JcaCheckVectors.mlDsaMessage()
        assertContentEquals(core.sign(pair.privateKey, message, ByteArray(0), deterministic = true), answers.deterministicSignature())
        // M' = 0 || |ctx| = 0 || M (FIPS 204 Algorithm 2).
        val hedged = core.signInternal(pair.privateKey, byteArrayOf(0, 0) + message, JcaCheckVectors.mlDsaRnd())
        assertContentEquals(JcaCheckVectors.sha256(hedged), answers.hedgedSha256)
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
