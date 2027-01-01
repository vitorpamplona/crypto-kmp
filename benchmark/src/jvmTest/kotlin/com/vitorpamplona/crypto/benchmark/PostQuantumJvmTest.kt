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
package com.vitorpamplona.crypto.benchmark

import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.xwing.XWing
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KEM
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The post-quantum benchmarks compare the same work: where an operation is deterministic every
 * library gives crypto-kmp's bytes, and where it is randomized (encapsulation, hedged signing,
 * HPKE's seal) each library's output decapsulates, verifies or opens in the others.
 */
class PostQuantumJvmTest {
    private val kmp = CryptoKmp().apply { setup() }
    private val jca = Jca().apply { setup() }
    private val bc = BouncyCastle().apply { setup() }

    @Test
    fun sha3AndShake() {
        assertContentEquals(kmp.sha3256(), jca.sha3256())
        assertContentEquals(kmp.sha3256(), bc.sha3256())
        assertContentEquals(kmp.sha3512(), jca.sha3512())
        assertContentEquals(kmp.sha3512(), bc.sha3512())
        assertContentEquals(kmp.shake128(), jca.shake128())
        assertContentEquals(kmp.shake128(), bc.shake128())
        assertContentEquals(kmp.shake256(), jca.shake256())
        assertContentEquals(kmp.shake256(), bc.shake256())
    }

    @Test
    fun mlKemKeyGen() {
        assertContentEquals(kmp.mlKem768KeyGen(), bc.mlKem768KeyGen())
        // JCA draws d, then z, from its SecureRandom: hand it the seed.
        if (jca.hasPostQuantum) assertContentEquals(kmp.mlKem768KeyGen(), jca.mlKem768KeyGenFrom(FixedRandom(Inputs.mlKemSeed)))
    }

    @Test
    fun mlKemEncapsulation() {
        val m = ByteArray(32) { (it + 9).toByte() }
        val kmpE = MlKem768.encapsulate(kmp.mlKem.encapsulationKey, m)
        val bcE = MLKEMGenerator.internalGenerateEncapsulated(bc.mlKemPublic, m)
        assertContentEquals(kmpE.ciphertext, bcE.encapsulation)
        assertContentEquals(kmpE.sharedSecret, bcE.secret)

        // Randomized: each one's ciphertext decapsulates in the others.
        val fresh = MlKem768.encapsulate(kmp.mlKem.encapsulationKey)
        assertContentEquals(fresh.sharedSecret, MLKEMExtractor(bc.mlKemPrivate).extractSecret(fresh.ciphertext))
        val bcFresh = MLKEMGenerator(SecureRandom()).generateEncapsulated(bc.mlKemPublic)
        assertContentEquals(bcFresh.secret, MlKem768.decapsulate(kmp.mlKem.decapsulationKey, bcFresh.encapsulation))
        if (jca.hasPostQuantum) {
            val kem = KEM.getInstance("ML-KEM")
            assertContentEquals(fresh.sharedSecret, kem.newDecapsulator(jca.mlKemPrivate).decapsulate(fresh.ciphertext).encoded)
            val jcaFresh = kem.newEncapsulator(jca.mlKemPublic).encapsulate()
            assertContentEquals(jcaFresh.key().encoded, MlKem768.decapsulate(kmp.mlKem.decapsulationKey, jcaFresh.encapsulation()))
        }
        assertContentEquals(kmp.mlKem768Decaps(), MlKem768.decapsulate(kmp.mlKem.decapsulationKey, kmp.mlKemCiphertext))
    }

    @Test
    fun mlKem1024() {
        assertContentEquals(kmp.mlKem1024KeyGen(), bc.mlKem1024KeyGen())
        if (jca.hasPostQuantum) assertContentEquals(kmp.mlKem1024KeyGen(), jca.mlKem1024KeyGenFrom(FixedRandom(Inputs.mlKemSeed)))

        val fresh = MlKem1024.encapsulate(kmp.mlKem1024.encapsulationKey)
        assertContentEquals(fresh.sharedSecret, MLKEMExtractor(bc.mlKem1024Private).extractSecret(fresh.ciphertext))
        val bcFresh = MLKEMGenerator(SecureRandom()).generateEncapsulated(bc.mlKem1024Public)
        assertContentEquals(bcFresh.secret, MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, bcFresh.encapsulation))
        if (jca.hasPostQuantum) {
            val kem = KEM.getInstance("ML-KEM")
            assertContentEquals(fresh.sharedSecret, kem.newDecapsulator(jca.mlKem1024Private).decapsulate(fresh.ciphertext).encoded)
            val jcaFresh = kem.newEncapsulator(jca.mlKem1024Public).encapsulate()
            assertContentEquals(jcaFresh.key().encoded, MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, jcaFresh.encapsulation()))
        }
        assertContentEquals(kmp.mlKem1024Decaps(), kmp.mlKem1024DecapsPrepared())
        assertEquals(MlKem1024.CIPHERTEXT_SIZE, kmp.mlKem1024Encaps().size)
        assertEquals(MlKem1024.CIPHERTEXT_SIZE, kmp.mlKem1024EncapsPrepared().size)
    }

    /**
     * Random keys and messages, each through crypto-kmp and Bouncy Castle: the same key pair from a
     * seed, the same ciphertext and secret from an m, and the same implicit-rejection secret for a
     * ciphertext with one bit changed and for one of random bytes.
     */
    @Test
    fun mlKem1024OnRandomInputs() {
        val random = Random(1024)
        repeat(500) { i ->
            val seed = random.nextBytes(64)
            val m = random.nextBytes(32)
            val pair = MlKem1024.keyPairFromSeed(seed)
            val bcPrivate = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed)
            assertContentEquals(bcPrivate.publicKey, pair.encapsulationKey, "ek $i")
            assertContentEquals(bcPrivate.encoded, pair.decapsulationKey, "dk $i")

            val sent = MlKem1024.encapsulate(pair.encapsulationKey, m)
            val bcSent = MLKEMGenerator.internalGenerateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, pair.encapsulationKey), m)
            assertContentEquals(bcSent.encapsulation, sent.ciphertext, "c $i")
            assertContentEquals(bcSent.secret, sent.sharedSecret, "K $i")

            val at = random.nextInt(MlKem1024.CIPHERTEXT_SIZE)
            val flipped = sent.ciphertext.copyOf().also { it[at] = (it[at].toInt() xor (1 shl random.nextInt(8))).toByte() }
            for (c in listOf(sent.ciphertext, flipped, random.nextBytes(MlKem1024.CIPHERTEXT_SIZE))) {
                assertContentEquals(MLKEMExtractor(bcPrivate).extractSecret(c), MlKem1024.decapsulate(pair.decapsulationKey, c), "Decaps $i")
            }
        }
    }

    @Test
    fun mlDsa() {
        assertContentEquals(kmp.mlDsa44KeyGen(), bc.mlDsa44KeyGen())
        if (jca.hasPostQuantum) assertContentEquals(kmp.mlDsa44KeyGen(), jca.mlDsa44KeyGenFrom(FixedRandom(Inputs.mlDsaSeed)))

        // Deterministic signing gives the same bytes; Bouncy Castle signs so without a SecureRandom.
        val deterministic = MlDsa44.sign(kmp.mlDsa.privateKey, Inputs.message1k, deterministic = true)
        assertContentEquals(deterministic, bc.mlDsaSignWith(bc.mlDsaPrivate))

        // Hedged: each one's signature verifies in the others.
        val hedged = kmp.mlDsa44Sign()
        assertTrue(bc.mlDsa44VerifyOf(hedged))
        assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, bc.mlDsa44Sign()))
        if (jca.hasPostQuantum) {
            assertTrue(jca.mlDsa44VerifyOf(hedged))
            assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, jca.mlDsa44Sign()))
            assertTrue(jca.mlDsa44Verify())
        }
        assertTrue(kmp.mlDsa44Verify())
        assertTrue(bc.mlDsa44Verify())
    }

    @Test
    fun mlDsa87() {
        assertContentEquals(kmp.mlDsa87KeyGen(), bc.mlDsa87KeyGen())
        if (jca.hasPostQuantum) assertContentEquals(kmp.mlDsa87KeyGen(), jca.mlDsa87KeyGenFrom(FixedRandom(Inputs.mlDsaSeed)))

        // Deterministic signing gives the same bytes; Bouncy Castle signs so without a SecureRandom.
        val deterministic = MlDsa87.sign(kmp.mlDsa87.privateKey, Inputs.message1k, deterministic = true)
        assertContentEquals(deterministic, bc.mlDsaSignWith(bc.mlDsa87Private))

        // Hedged: each one's signature verifies in the others.
        val hedged = kmp.mlDsa87Sign()
        assertTrue(bc.mlDsa87VerifyOf(hedged))
        assertTrue(MlDsa87.verify(kmp.mlDsa87.publicKey, Inputs.message1k, bc.mlDsa87Sign()))
        if (jca.hasPostQuantum) {
            assertTrue(jca.mlDsa87VerifyOf(hedged))
            assertTrue(MlDsa87.verify(kmp.mlDsa87.publicKey, Inputs.message1k, jca.mlDsa87Sign()))
            assertTrue(jca.mlDsa87Verify())
        }
        assertTrue(kmp.mlDsa87Verify())
        assertTrue(bc.mlDsa87Verify())
        assertTrue(bc.mlDsa87VerifyOf(kmp.mlDsa87SignPrepared()))
        assertTrue(kmp.mlDsa87VerifyPrepared())
    }

    /**
     * Random keys, messages and contexts, each through crypto-kmp and Bouncy Castle: the same key
     * pair from a seed, the same deterministic signature, and the same verdict on it with one bit
     * changed.
     */
    @Test
    fun mlDsa87OnRandomInputs() {
        val random = Random(87)
        repeat(300) { i ->
            val seed = random.nextBytes(32)
            val message = random.nextBytes(random.nextInt(300))
            val context = random.nextBytes(random.nextInt(256))
            val pair = MlDsa87.keyPairFromSeed(seed)
            val bcPrivate = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed)
            assertContentEquals(bcPrivate.publicKey, pair.publicKey, "pk $i")
            assertContentEquals(bcPrivate.encoded, pair.privateKey, "sk $i")

            val signature = MlDsa87.sign(pair.privateKey, message, context, deterministic = true)
            val signer = MLDSASigner()
            signer.init(true, ParametersWithContext(bcPrivate, context))
            signer.update(message, 0, message.size)
            assertContentEquals(signer.generateSignature(), signature, "signature $i")

            val at = random.nextInt(signature.size)
            val changed = signature.copyOf().also { it[at] = (it[at].toInt() xor (1 shl random.nextInt(8))).toByte() }
            for ((sig, expected) in listOf(signature to true, changed to false)) {
                val verifier = MLDSASigner()
                verifier.init(false, ParametersWithContext(bcPrivate.publicKeyParameters, context))
                verifier.update(message, 0, message.size)
                assertEquals(expected, verifier.verifySignature(sig), "Bouncy Castle $i, byte $at")
                assertEquals(expected, MlDsa87.verify(pair.publicKey, message, sig, context), "crypto-kmp $i, byte $at")
            }
        }
    }

    @Test
    fun xWing() {
        assertContentEquals(kmp.xWingKeyGen(), bc.xWingKeyGen())
        val fresh = XWing.encapsulate(kmp.xWingPublic)
        assertContentEquals(fresh.sharedSecret, XWingKEMExtractor(bc.xWingPrivate).extractSecret(fresh.ciphertext))
        val bcFresh = XWingKEMGenerator(SecureRandom()).generateEncapsulated(XWingPublicKeyParameters(kmp.xWingPublic))
        assertContentEquals(bcFresh.secret, XWing.decapsulate(Inputs.xWingSeed, bcFresh.encapsulation))
    }

    @Test
    fun hpke() {
        // DeriveKeyPair gives the same keys.
        assertContentEquals(kmp.hpkeXWingDeriveKeyPair(), bc.hpkeXWingDeriveKeyPair())
        assertContentEquals(kmp.hpkeMlKem1024DeriveKeyPair(), bc.hpkeMlKem1024DeriveKeyPair())
        assertContentEquals(kmp.hpkeMlKem1024P384DeriveKeyPair(), bc.hpkeMlKem1024P384DeriveKeyPair())
        assertContentEquals(kmp.hpkeX25519Keys.second, bc.hpkeX25519.serializePublicKey(bc.hpkeX25519Keys.public))

        // With a fixed ephemeral, SetupBaseS and Seal give the same enc and ciphertext.
        val ikmE = ByteArray(32) { (it + 11).toByte() }
        val (kmpEnc, kmpCtx) = kmp.hpkeX25519.setupSender(kmp.hpkeX25519Keys.second, Inputs.hpkeInfo, ikmE)
        val bcCtx = bc.hpkeX25519.setupBaseS(bc.hpkeX25519Keys.public, Inputs.hpkeInfo, bc.hpkeX25519.deriveKeyPair(ikmE))
        assertContentEquals(kmpEnc, bcCtx.encapsulation)
        assertContentEquals(kmpCtx.seal(Inputs.aad, Inputs.hpkeMessage), bcCtx.seal(Inputs.aad, Inputs.hpkeMessage))

        val randomness = ByteArray(64) { (it + 13).toByte() }
        val (kmpXEnc, kmpXCtx) = kmp.hpkeXWing.setupSender(kmp.hpkeXWingKeys.second, Inputs.hpkeInfo, randomness)
        val bcXCtx = bc.hpkeXWing.setupBaseS(bc.hpkeXWingKeys.public, Inputs.hpkeInfo, randomness)
        assertContentEquals(kmpXEnc, bcXCtx.encapsulation)
        assertContentEquals(kmpXCtx.seal(Inputs.aad, Inputs.hpkeMessage), bcXCtx.seal(Inputs.aad, Inputs.hpkeMessage))

        // Randomized single-shot seal: each one's message opens in the other.
        for ((kmpHpke, keys, bcHpke, bcKeys) in listOf(
            Quad(kmp.hpkeXWing, kmp.hpkeXWingKeys, bc.hpkeXWing, bc.hpkeXWingKeys),
            Quad(kmp.hpkeMlKem1024, kmp.hpkeMlKem1024Keys, bc.hpkeMlKem1024, bc.hpkeMlKem1024Keys),
            Quad(kmp.hpkeMlKem1024P384, kmp.hpkeMlKem1024P384Keys, bc.hpkeMlKem1024P384, bc.hpkeMlKem1024P384Keys),
            Quad(kmp.hpkeX25519, kmp.hpkeX25519Keys, bc.hpkeX25519, bc.hpkeX25519Keys),
        )) {
            val sealed = kmpHpke.seal(keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
            assertContentEquals(Inputs.hpkeMessage, bc.openFull(bcHpke, bcKeys, arrayOf(sealed.ciphertext, sealed.enc)))
            val bcSealed = bc.sealFull(bcHpke, bcKeys)
            assertContentEquals(Inputs.hpkeMessage, kmpHpke.open(bcSealed[1], keys.first, Inputs.hpkeInfo, Inputs.aad, bcSealed[0]))
        }
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeXWingOpen())
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeX25519Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeXWingOpen())
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeMlKem1024Open())
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeMlKem1024P384Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeMlKem1024P384Open())
        assertContentEquals(Inputs.hpkeMessage, bc.hpkeX25519Open())
    }

    /**
     * HPKE with ML-KEM-1024 and with MLKEM1024-P384 on random ikm, randomness, info, aad and
     * messages, every KDF and AEAD: the same keys, enc, ciphertexts and exports as Bouncy Castle,
     * which opens them.
     */
    @Test
    fun hpkeMlKem1024OnRandomInputs() {
        hpkeOnRandomInputs(HpkeKem.ML_KEM_1024, HPKE.kem_ML_KEM_1024, 32)
        hpkeOnRandomInputs(HpkeKem.MLKEM1024_P384, HPKE.kem_MLKEM1024_P384, 80)
    }

    private fun hpkeOnRandomInputs(
        kem: HpkeKem,
        bcKem: Short,
        randomnessSize: Int,
    ) {
        val random = Random(1024)
        val kdfs = listOf(HpkeKdf.HKDF_SHA256, HpkeKdf.HKDF_SHA384, HpkeKdf.HKDF_SHA512)
        val aeads = listOf(HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM, HpkeAead.CHACHA20_POLY1305)
        repeat(90) { i ->
            val kdf = kdfs[i % 3]
            val aead = aeads[i / 3 % 3]
            val hpke = Hpke(kem, kdf, aead)
            val bcHpke = HPKE(HPKE.mode_base, bcKem, kdf.id.toShort(), aead.id.toShort())
            val ikm = random.nextBytes(32 + random.nextInt(64))
            val (sk, pk) = hpke.deriveKeyPair(ikm)
            val bcKeys = bcHpke.deriveKeyPair(ikm)
            assertContentEquals(bcHpke.serializePublicKey(bcKeys.public), pk, "case $i pk")
            assertContentEquals(bcHpke.serializePrivateKey(bcKeys.private), sk, "case $i sk")
            val info = random.nextBytes(random.nextInt(100))
            val m = random.nextBytes(randomnessSize)
            val (enc, sender) = hpke.setupSender(pk, info, m)
            val bcSender = bcHpke.setupBaseS(bcKeys.public, info, m)
            assertContentEquals(bcSender.encapsulation, enc, "case $i enc")
            val bcReceiver = bcHpke.setupBaseR(enc, bcKeys, info)
            val receiver = hpke.setupReceiver(enc, sk, info)
            repeat(3) {
                val aad = random.nextBytes(random.nextInt(40))
                val message = random.nextBytes(random.nextInt(300))
                val ct = sender.seal(aad, message)
                assertContentEquals(bcSender.seal(aad, message), ct, "case $i ct")
                assertContentEquals(message, bcReceiver.open(aad, ct), "case $i Bouncy Castle opens")
                assertContentEquals(message, receiver.open(aad, ct), "case $i opens")
            }
            val length = 1 + random.nextInt(100)
            assertContentEquals(bcSender.export(ikm, length), receiver.export(ikm, length), "case $i export")
        }
    }

    /** The *Prepared rows (parsed keys) do the byte rows' work: same bytes, and Bouncy Castle opens what they make. */
    @Test
    fun preparedKeys() {
        val m = ByteArray(32) { (it + 9).toByte() }
        assertContentEquals(
            MlKem768.encapsulate(kmp.mlKem.encapsulationKey, m).ciphertext,
            MlKem768.encapsulate(kmp.mlKemEncapsulationKey, m).ciphertext,
        )
        val fresh = MlKem768.encapsulate(kmp.mlKemEncapsulationKey)
        assertContentEquals(fresh.sharedSecret, MLKEMExtractor(bc.mlKemPrivate).extractSecret(fresh.ciphertext))
        assertContentEquals(kmp.mlKem768Decaps(), kmp.mlKem768DecapsPrepared())
        assertEquals(MlKem768.CIPHERTEXT_SIZE, kmp.mlKem768EncapsPrepared().size)

        assertContentEquals(
            MlDsa44.sign(kmp.mlDsa.privateKey, Inputs.message1k, deterministic = true),
            MlDsa44.sign(kmp.mlDsaPrivateKey, Inputs.message1k, deterministic = true),
        )
        assertTrue(bc.mlDsa44VerifyOf(kmp.mlDsa44SignPrepared()))
        assertTrue(kmp.mlDsa44VerifyPrepared())

        val xFresh = XWing.encapsulate(kmp.xWingPublicKey)
        assertContentEquals(xFresh.sharedSecret, XWingKEMExtractor(bc.xWingPrivate).extractSecret(xFresh.ciphertext))
        assertContentEquals(kmp.xWingDecaps(), kmp.xWingDecapsPrepared())
        assertEquals(XWing.CIPHERTEXT_SIZE, kmp.xWingEncapsPrepared().size)

        val randomness = ByteArray(64) { (it + 13).toByte() }
        val (enc, ctx) = kmp.hpkeXWing.setupSender(kmp.hpkeXWingPublicKey, Inputs.hpkeInfo, randomness)
        val bcCtx = bc.hpkeXWing.setupBaseS(bc.hpkeXWingKeys.public, Inputs.hpkeInfo, randomness)
        assertContentEquals(bcCtx.encapsulation, enc)
        assertContentEquals(bcCtx.seal(Inputs.aad, Inputs.hpkeMessage), ctx.seal(Inputs.aad, Inputs.hpkeMessage))
        val sealed = kmp.hpkeXWing.seal(kmp.hpkeXWingPublicKey, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
        assertContentEquals(Inputs.hpkeMessage, bc.openFull(bc.hpkeXWing, bc.hpkeXWingKeys, arrayOf(sealed.ciphertext, sealed.enc)))
        assertContentEquals(Inputs.hpkeMessage, kmp.hpkeXWingOpenPrepared())
    }

    /** The values benchmark-native's Rust tests (tests/same_output.rs) pin, from crypto-kmp. */
    @Test
    fun fingerprintsForTheNativeBenchmark() {
        assertEquals("ece028cfd950f66f5ba91e7d3709db0067e75a3d34a155d5a089a2f936cf63dc", hex(kmp.sha3256()))
        assertEquals("8926450509764dea5a2fc39829490860b7b283fedfb46ab1e27c7c65694ada7e", fingerprint(kmp.sha3512()))
        assertEquals("f75121733b1865cb2ab414ebd17b01ee3b1e4ed68eeae949f9148d675bd403dc", hex(kmp.shake128()))
        assertEquals("a97397107ac7907ccb1af1450b2a7c5a218051fa961214e1415b17bc7192fd6b", fingerprint(kmp.shake256()))
        assertEquals("00add5ea76f7e7b5fdbe9e044b6015d9c6237683ac8b00b058fcd701acb57452", fingerprint(kmp.mlKem768KeyGen()))
        assertEquals("da4624a59e8ad8b80aba772eaa72f3ecdadc26f7ca02227530807531632d2d64", fingerprint(kmp.mlDsa44KeyGen()))
        val deterministic = MlDsa44.sign(kmp.mlDsa.privateKey, Inputs.message1k, deterministic = true)
        assertEquals("79676868835ff4b36e0044a63b5a4c1b9f28a5c60379a4337f256d950bb1d76b", fingerprint(deterministic))
        assertEquals("43e4638095a318520250e18aa1c5a31494b8e0bbc552e860dd79088014678cd8", fingerprint(kmp.xWingKeyGen()))
        assertEquals(HPKE_X_WING_PUBLIC, fingerprint(kmp.hpkeXWingDeriveKeyPair()))
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun fingerprint(bytes: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private companion object {
        const val HPKE_X_WING_PUBLIC = "adf34d7403bc0aa6421f7d892cc6364639359bab8a58615cf97653d22b6daefd"
    }

    private data class Quad<A, B, C, D>(
        val a: A,
        val b: B,
        val c: C,
        val d: D,
    )

    /** A SecureRandom that hands out [bytes] in order: JCA's key generators take no seed. */
    private class FixedRandom(
        private val bytes: ByteArray,
    ) : SecureRandom() {
        private var offset = 0

        override fun nextBytes(out: ByteArray) {
            bytes.copyInto(out, 0, offset, offset + out.size)
            offset += out.size
        }
    }
}
