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
package com.vitorpamplona.crypto.mldsa

import com.vitorpamplona.crypto.GivenBytes
import com.vitorpamplona.crypto.JcaCheckVectors
import com.vitorpamplona.crypto.JcaKey
import com.vitorpamplona.crypto.JcaSelection
import com.vitorpamplona.crypto.KotlinOnly
import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.detectOrNull
import com.vitorpamplona.crypto.hexBytes
import com.vitorpamplona.crypto.javaFeatureVersion
import com.vitorpamplona.crypto.jcaOrNull
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec

internal actual val platformMlDsa44: MlDsaBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlDsa44.selected

internal actual val platformMlDsa44ForParsedVerify: MlDsaBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlDsa44.selectedForParsedVerify

internal actual val platformMlDsa87: MlDsaBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlDsa87.selected

internal actual val platformMlDsa87ForParsedVerify: MlDsaBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlDsa87.selectedForParsedVerify

/** JCA's ML-DSA-44 on this JVM or device; looked for on first use. */
internal object JcaMlDsa44 : JcaMlDsa.Selection(JcaMlDsa.Parameters.ML_DSA_44)

/** JCA's ML-DSA-87 on this JVM or device; looked for on first use. */
internal object JcaMlDsa87 : JcaMlDsa.Selection(JcaMlDsa.Parameters.ML_DSA_87)

/**
 * JCA's ML-DSA for one parameter set from one named [provider]: OpenJDK's SUN (JDK 24+, and the 21.0.13 and 17.0.21
 * backports) or Android's Conscrypt. JCA's "ML-DSA" Signature is the pure FIPS 204 interface with
 * an empty context and no way to pass one, so [MlDsaCore] calls it only for an empty context.
 *
 * Keys go in as RFC 9881's encodings (draft-ietf-lamps-dilithium-certificates): the public key as
 * an X.509 SubjectPublicKeyInfo around the raw bytes, the private key as PKCS#8 in the
 * expandedKey form. Signing takes the caller's rnd through [GivenBytes] (all
 * zero for the deterministic variant), so it is Sign_internal with the same rnd as the Kotlin
 * code. Conscrypt takes only seed-form private keys and draws rnd itself, so it can verify but
 * not sign here; OpenJDK does both.
 */
internal class JcaMlDsa private constructor(
    private val parameters: Parameters,
    private val provider: Provider,
) : MlDsaBackend {
    private var canSign = false
    private var canVerify = false

    override fun privateKey(privateKey: ByteArray): PlatformKey? = if (!canSign) null else jcaOrNull { importPrivate(privateKey) }

    override fun publicKey(publicKey: ByteArray): PlatformKey? = if (!canVerify) null else jcaOrNull { importPublic(publicKey) }

    /**
     * Only Android's platform provider verifies with parsed keys. OpenJDK's SUN expands A on
     * every verification: with a parsed key the Kotlin code, which keeps A, took half its time
     * on JBR 25 and OpenJDK 21 (BENCHMARKS.md, "Prepared keys"). A bundled Conscrypt on HotSpot
     * took 48 µs where the Kotlin code took 35. AndroidOpenSSL (BoringSSL, native) is likely
     * faster than the Kotlin code on ART, but that is not measured on a device yet.
     */
    override val verifiesParsedKeys: Boolean = provider.name == "AndroidOpenSSL"

    override fun sign(
        key: PlatformKey,
        message: ByteArray,
        rnd: ByteArray,
    ): ByteArray? = if (!canSign) null else jcaOrNull { signWith(key, message, rnd) }

    override fun verify(
        key: PlatformKey,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean? = if (!canVerify) null else jcaOrNull { verifyWith(key, message, signature) }

    private fun importPrivate(sk: ByteArray): JcaKey {
        // PKCS8EncodedKeySpec keeps a copy of its own, which nothing can wipe; ours is wiped.
        val der = parameters.pkcs8Expanded + sk
        try {
            return JcaKey(KeyFactory.getInstance("ML-DSA", provider).generatePrivate(PKCS8EncodedKeySpec(der)))
        } finally {
            der.fill(0)
        }
    }

    private fun importPublic(pk: ByteArray): JcaKey = JcaKey(KeyFactory.getInstance("ML-DSA", provider).generatePublic(X509EncodedKeySpec(parameters.x509 + pk)))

    private fun signWith(
        key: PlatformKey,
        message: ByteArray,
        rnd: ByteArray,
    ): ByteArray? {
        val privateKey = (key as? JcaKey)?.key as? PrivateKey ?: return null
        val random = GivenBytes(rnd)
        val signer = Signature.getInstance("ML-DSA", provider)
        signer.initSign(privateKey, random)
        signer.update(message)
        val signature = signer.sign()
        return signature.takeIf { random.allUsed && it.size == parameters.signatureSize }
    }

    private fun verifyWith(
        key: PlatformKey,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean? {
        val publicKey = (key as? JcaKey)?.key as? PublicKey ?: return null
        val verifier = Signature.getInstance("ML-DSA", provider)
        verifier.initVerify(publicKey)
        verifier.update(message)
        return verifier.verify(signature)
    }

    /**
     * Turns on signing if the provider's deterministic and hedged signatures of a fixed message
     * match the Kotlin code's, and verification if it accepts that signature and rejects it with
     * one bit flipped or under another message. The Kotlin answers are kept in
     * [JcaCheckVectors], so no Kotlin ML-DSA runs here. True when either passed.
     */
    private fun check(): Boolean {
        val privateKey = parameters.answers.privateKey()
        val message = JcaCheckVectors.mlDsaMessage()
        val deterministic = parameters.answers.deterministicSignature()

        canSign =
            detectOrNull {
                val key = importPrivate(privateKey)
                signWith(key, message, ByteArray(32))?.contentEquals(deterministic) == true &&
                    signWith(key, message, JcaCheckVectors.mlDsaRnd())?.let(JcaCheckVectors::sha256)?.contentEquals(parameters.answers.hedgedSha256) == true
            } == true
        canVerify =
            detectOrNull {
                val key = importPublic(parameters.answers.publicKey())
                val flipped = deterministic.copyOf().also { it[500] = (it[500].toInt() xor 1).toByte() }
                verifyWith(key, message, deterministic) == true &&
                    verifyWith(key, message, flipped) == false &&
                    verifyWith(key, message + 0.toByte(), deterministic) == false
            } == true
        return canSign || canVerify
    }

    /** Which operations passed [check], for tests. */
    internal val operations: Set<String>
        get() =
            buildSet {
                if (canSign) add("sign")
                if (canVerify) add("verify")
            }

    /**
     * What differs between the parameter sets: the signature's size, the encodings and the Kotlin
     * code's [answers]. [x509] is RFC 9881's SubjectPublicKeyInfo and [pkcs8Expanded] its PKCS#8
     * expandedKey form, each up to the raw key bytes that follow.
     */
    internal enum class Parameters(
        val signatureSize: Int,
        val x509: ByteArray,
        val pkcs8Expanded: ByteArray,
        val answers: JcaCheckVectors.MlDsaAnswers,
    ) {
        /** id-ml-dsa-44, 2.16.840.1.101.3.4.3.17. */
        ML_DSA_44(
            MlDsa44.SIGNATURE_SIZE,
            x509 = hexBytes("30820532300b06096086480165030403110382052100"),
            pkcs8Expanded = hexBytes("30820a18020100300b060960864801650304031104820a0404820a00"),
            JcaCheckVectors.MlDsa44Answers,
        ),

        /** id-ml-dsa-87, 2.16.840.1.101.3.4.3.19. */
        ML_DSA_87(
            MlDsa87.SIGNATURE_SIZE,
            x509 = hexBytes("30820a32300b060960864801650304031303820a2100"),
            pkcs8Expanded = hexBytes("30821338020100300b06096086480165030403130482132404821320"),
            JcaCheckVectors.MlDsa87Answers,
        ),
    }

    /** One parameter set's backend: each object of it runs [find] when first used. */
    internal abstract class Selection(
        private val parameters: Parameters,
    ) : JcaSelection<MlDsaBackend>() {
        /** [selected] if it verifies with parsed keys. Only Android's own provider does, so a desktop JDK need not be asked. */
        val selectedForParsedVerify: MlDsaBackend?
            get() = selectedUnless(javaFeatureVersion > 0)?.takeIf { it.verifiesParsedKeys }

        override fun find(): JcaMlDsa? =
            detectOrNull {
                CANDIDATES.firstNotNullOfOrNull { (name, worthIt) ->
                    Security.getProvider(name)?.takeIf { worthIt() }?.let { forProvider(it) }
                }
            }

        /** The backend over [provider] with the operations that passed [check], or null if none did. */
        fun forProvider(provider: Provider): JcaMlDsa? = detectOrNull { JcaMlDsa(parameters, provider).takeIf { it.check() } }
    }

    private companion object {
        /**
         * The providers worth calling, by how they compare with the Kotlin implementation:
         * OpenJDK's SUN from Java 21, 1.3-2x faster than the Kotlin code on 21.0.13 and 25
         * (BENCHMARKS.md), but not on 17.0.21, whose older JIT makes it no faster; Android's
         * platform Conscrypt and a bundled one (BoringSSL). Each still has to pass [check].
         */
        val CANDIDATES =
            listOf(
                "SUN" to { javaFeatureVersion >= 21 },
                "AndroidOpenSSL" to { true },
                "Conscrypt" to { true },
            )
    }
}
