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
package com.vitorpamplona.crypto.benchmark.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.xwing.XWing
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.junit.Test
import org.junit.runner.RunWith
import java.security.SecureRandom
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/**
 * The post-quantum benchmarks do the same work on this device: deterministic operations give
 * crypto-kmp's bytes, and randomized ones (encapsulation, hedged signing, HPKE's seal) decapsulate,
 * verify or open in the other libraries. Android JCA's operations are checked where the device has them.
 */
@RunWith(AndroidJUnit4::class)
class PostQuantumSameOutputTest {
    private val kmp = CryptoKmpOperations()
    private val bc = BouncyCastleOperations()
    private val jca = AndroidJcaOperations()

    @Test
    fun hashes() {
        for (op in listOf<Operations.() -> ByteArray?>({ sha3256() }, { sha3512() }, { shake128() }, { shake256() })) {
            val expected = kmp.op()!!
            assertContentEquals(expected, bc.op())
            jca.op()?.let { assertContentEquals(expected, it) }
        }
    }

    @Test
    fun keyGeneration() {
        assertContentEquals(kmp.mlKem768KeyGen(), bc.mlKem768KeyGen())
        assertContentEquals(kmp.mlKem1024KeyGen(), bc.mlKem1024KeyGen())
        assertContentEquals(kmp.mlDsa44KeyGen(), bc.mlDsa44KeyGen())
        assertContentEquals(kmp.mlDsa87KeyGen(), bc.mlDsa87KeyGen())
        assertContentEquals(kmp.xWingKeyGen(), bc.xWingKeyGen())
        assertContentEquals(kmp.hpkeXWingDeriveKeyPair(), bc.hpkeXWingDeriveKeyPair())
        assertContentEquals(kmp.hpkeMlKem1024DeriveKeyPair(), bc.hpkeMlKem1024DeriveKeyPair())
        assertContentEquals(kmp.hpkeMlKem1024P384DeriveKeyPair(), bc.hpkeMlKem1024P384DeriveKeyPair())
    }

    @Test
    fun encapsulation() {
        val fresh = MlKem768.encapsulate(kmp.mlKem.encapsulationKey)
        assertContentEquals(fresh.sharedSecret, MLKEMExtractor(bc.mlKemPrivate).extractSecret(fresh.ciphertext))
        val bcFresh = MLKEMGenerator(SecureRandom()).generateEncapsulated(bc.mlKemPrivate.publicKeyParameters)
        assertContentEquals(bcFresh.secret, MlKem768.decapsulate(kmp.mlKem.decapsulationKey, bcFresh.encapsulation))

        val fresh1024 = MlKem1024.encapsulate(kmp.mlKem1024.encapsulationKey)
        assertContentEquals(fresh1024.sharedSecret, MLKEMExtractor(bc.mlKem1024Private).extractSecret(fresh1024.ciphertext))
        val bcFresh1024 = MLKEMGenerator(SecureRandom()).generateEncapsulated(bc.mlKem1024Private.publicKeyParameters)
        assertContentEquals(bcFresh1024.secret, MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, bcFresh1024.encapsulation))

        val xFresh = XWing.encapsulate(kmp.xWingPublic)
        assertContentEquals(xFresh.sharedSecret, XWingKEMExtractor(bc.xWingPrivate).extractSecret(xFresh.ciphertext))
        val bcX = XWingKEMGenerator(SecureRandom()).generateEncapsulated(bc.xWingPrivate.publicKeyParameters)
        assertContentEquals(bcX.secret, XWing.decapsulate(Inputs.xWingSeed, bcX.encapsulation))
    }

    @Test
    fun signatures() {
        // Deterministic signing gives the same bytes; hedged signatures verify across libraries.
        assertContentEquals(MlDsa44.sign(kmp.mlDsa.privateKey, Inputs.message1k, deterministic = true), bc.sign(bc.mlDsaPrivate))
        val hedged = kmp.mlDsa44Sign()
        assertTrue(bc.verify(hedged))
        assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, bc.mlDsa44Sign()))
        jca.verify(hedged)?.let { assertTrue(it) }
        jca.mlDsa44Sign()?.let { assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, it)) }

        assertContentEquals(MlDsa87.sign(kmp.mlDsa87.privateKey, Inputs.message1k, deterministic = true), bc.sign(bc.mlDsa87Private))
        assertTrue(bc.verify(kmp.mlDsa87Sign(), bc.mlDsa87Private))
        assertTrue(MlDsa87.verify(kmp.mlDsa87.publicKey, Inputs.message1k, bc.mlDsa87Sign()))
    }

    @Test
    fun hpke() {
        // Each library opens crypto-kmp's messages (the Open benchmarks) and crypto-kmp opens theirs.
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeXWingOpen())
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeMlKem1024Open())
        val bcMlKem = bc.seal(bc.hpkeMlKem1024, bc.hpkeMlKem1024Keys)
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024.open(bcMlKem[1], kmp.hpkeMlKem1024Keys.first, Inputs.hpkeInfo, Inputs.aad, bcMlKem[0]))
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024P384Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeMlKem1024P384Open())
        val bcHybrid = bc.seal(bc.hpkeMlKem1024P384, bc.hpkeMlKem1024P384Keys)
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024P384.open(bcHybrid[1], kmp.hpkeMlKem1024P384Keys.first, Inputs.hpkeInfo, Inputs.aad, bcHybrid[0]))
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeX25519Open())
        jca.hpkeXWingOpen()?.let { assertContentEquals(Inputs.hpkeMessage, it) }
        jca.hpkeX25519Open()?.let { assertContentEquals(Inputs.hpkeMessage, it) }

        val bcX = bc.seal(bc.hpkeXWing, bc.hpkeXWingKeys)
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeXWing.open(bcX[1], kmp.hpkeXWingKeys.first, Inputs.hpkeInfo, Inputs.aad, bcX[0]))
        val bc25519 = bc.seal(bc.hpkeX25519, bc.hpkeX25519Keys)
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeX25519.open(bc25519[1], kmp.hpkeX25519Keys.first, Inputs.hpkeInfo, Inputs.aad, bc25519[0]))
        jca.sealXWing()?.let { assertContentEquals(Inputs.hpkeMessage, kmp.hpkeXWing.open(it.encapsulated, kmp.hpkeXWingKeys.first, Inputs.hpkeInfo, Inputs.aad, it.ciphertext)) }
        jca.sealX25519()?.let { assertContentEquals(Inputs.hpkeMessage, kmp.hpkeX25519.open(it.encapsulated, kmp.hpkeX25519Keys.first, Inputs.hpkeInfo, Inputs.aad, it.ciphertext)) }
    }
}
