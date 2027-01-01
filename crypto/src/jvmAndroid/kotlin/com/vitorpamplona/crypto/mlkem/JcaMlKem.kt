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
package com.vitorpamplona.crypto.mlkem

import com.vitorpamplona.crypto.GivenBytes
import com.vitorpamplona.crypto.JcaCheckVectors
import com.vitorpamplona.crypto.JcaKey
import com.vitorpamplona.crypto.JcaSelection
import com.vitorpamplona.crypto.KotlinOnly
import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.destroyQuietly
import com.vitorpamplona.crypto.detectOrNull
import com.vitorpamplona.crypto.hexBytes
import com.vitorpamplona.crypto.javaFeatureVersion
import com.vitorpamplona.crypto.jcaOrNull
import java.lang.reflect.Method
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.SecretKey

internal actual val platformMlKem768: MlKemBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlKem768.selected

internal actual val platformMlKem1024: MlKemBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlKem1024.selected

internal actual val platformMlKem1024ForParsedKeys: MlKemBackend?
    get() = if (KotlinOnly.isActive) null else JcaMlKem1024.selectedForParsedKeys

/** JCA's ML-KEM-768 on this JVM or device; looked for on first use. */
internal object JcaMlKem768 : JcaMlKem.Selection(JcaMlKem.Parameters.ML_KEM_768)

/** JCA's ML-KEM-1024 on this JVM or device; looked for on first use. */
internal object JcaMlKem1024 : JcaMlKem.Selection(JcaMlKem.Parameters.ML_KEM_1024)

/**
 * JCA's ML-KEM for one parameter set from one named [provider]: OpenJDK's SunJCE (JDK 24+, and the 21.0.13 and
 * 17.0.21 backports). javax.crypto.KEM is Java 21 API (also in the 17.0.21 backport) that Android
 * lacks through API 37, so it is reached by reflection; KeyFactory and KeyPairGenerator are not.
 *
 * Keys go in as RFC 9935's encodings (draft-ietf-lamps-kyber-certificates): the encapsulation key
 * as an X.509 SubjectPublicKeyInfo around the raw bytes, the decapsulation key as PKCS#8 in
 * the expandedKey form or, for X-Wing and HPKE, in the seed form (d || z), which the
 * provider expands. Encapsulation takes the caller's m through [GivenBytes], so it is
 * Encaps_internal(ek, m) like the Kotlin code. A key pair from a seed gives only the public key:
 * JCA exports a private key in the seed form, never expanded, so [MlKemCore.keyPairFromSeed]
 * stays on the Kotlin code.
 */
internal class JcaMlKem private constructor(
    private val parameters: Parameters,
    private val provider: Provider,
    private val api: KemApi,
    private val kem: Any,
) : MlKemBackend {
    private var canEncapsulate = false
    private var canDecapsulate = false
    private var canDecapsulateFromSeed = false
    private var canGenerate = false
    private var rejectsBadKeys = false

    override val checksKeys: Boolean get() = rejectsBadKeys

    /** Not OpenJDK's ML-KEM-1024: [Parameters.openJdkTakesParsedKeys]. */
    override val takesParsedKeys: Boolean = parameters.openJdkTakesParsedKeys || provider.name != "SunJCE"

    override fun encapsulationKey(encapsulationKey: ByteArray): PlatformKey? = if (!canEncapsulate) null else jcaOrNull { importPublic(encapsulationKey) }

    override fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey? = if (!canDecapsulate) null else jcaOrNull { decapsulatorOf(importPrivate(parameters.pkcs8Expanded, decapsulationKey)) }

    override fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey? = if (!canDecapsulateFromSeed) null else jcaOrNull { decapsulatorOf(importPrivate(parameters.pkcs8Seed, seed)) }

    override fun encapsulationKeyFromSeed(seed: ByteArray): ByteArray? = if (!canGenerate) null else jcaOrNull { generate(seed) }

    override fun encapsulate(
        key: PlatformKey,
        randomness: ByteArray,
    ): MlKemEncapsulation? = if (!canEncapsulate) null else jcaOrNull { encapsulateWith(key, randomness) }

    override fun decapsulate(
        key: PlatformKey,
        ciphertext: ByteArray,
    ): ByteArray? = if (!canDecapsulate && !canDecapsulateFromSeed) null else jcaOrNull { decapsulateWith(key, ciphertext) }

    /**
     * A decapsulation key and its KEM.Decapsulator, made once: the JDK runs FIPS 203's hash check
     * when it makes one, and a Decapsulator is immutable and safe to share between threads, so a
     * prepared key reuses it. [destroy] destroys the key.
     */
    internal class Decapsulator(
        val key: PrivateKey,
        val decapsulator: Any,
    ) : PlatformKey {
        override fun destroy() = destroyQuietly(key)
    }

    private fun decapsulatorOf(key: PrivateKey): Decapsulator =
        try {
            Decapsulator(key, checkNotNull(api.newDecapsulator.invoke(kem, key)))
        } catch (e: Throwable) {
            destroyQuietly(key)
            throw e
        }

    private fun importPublic(ek: ByteArray): JcaKey = JcaKey(KeyFactory.getInstance("ML-KEM", provider).generatePublic(X509EncodedKeySpec(parameters.x509 + ek)))

    private fun importPrivate(
        prefix: ByteArray,
        material: ByteArray,
    ): PrivateKey {
        // PKCS8EncodedKeySpec keeps a copy of its own, which nothing can wipe; ours is wiped.
        val der = prefix + material
        try {
            return KeyFactory.getInstance("ML-KEM", provider).generatePrivate(PKCS8EncodedKeySpec(der))
        } finally {
            der.fill(0)
        }
    }

    private fun generate(seed: ByteArray): ByteArray? {
        val random = GivenBytes(seed)
        val generator = KeyPairGenerator.getInstance(parameters.algorithm, provider)
        generator.initialize(NamedParameterSpec(parameters.algorithm), random)
        val pair = generator.generateKeyPair()
        destroyQuietly(pair.private)
        val encoded = pair.public.encoded
        val x509 = parameters.x509
        if (!random.allUsed || encoded.size != x509.size + parameters.encapsulationKeySize) return null
        for (i in x509.indices) if (encoded[i] != x509[i]) return null
        return encoded.copyOfRange(x509.size, encoded.size)
    }

    private fun encapsulateWith(
        key: PlatformKey,
        m: ByteArray,
    ): MlKemEncapsulation? {
        val publicKey = (key as? JcaKey)?.key as? PublicKey ?: return null
        val random = GivenBytes(m)
        val encapsulated = api.encapsulate.invoke(api.newEncapsulator.invoke(kem, publicKey, random))
        val sharedSecret = secretBytes(api.key.invoke(encapsulated) as SecretKey)
        val ciphertext = api.encapsulation.invoke(encapsulated) as ByteArray
        if (!random.allUsed || sharedSecret.size != SHARED_SECRET_SIZE || ciphertext.size != parameters.ciphertextSize) {
            sharedSecret.fill(0)
            return null
        }
        return MlKemEncapsulation(sharedSecret, ciphertext)
    }

    private fun decapsulateWith(
        key: PlatformKey,
        ciphertext: ByteArray,
    ): ByteArray? {
        val decapsulator = (key as? Decapsulator)?.decapsulator ?: return null
        val secret = secretBytes(api.decapsulate.invoke(decapsulator, ciphertext) as SecretKey)
        if (secret.size == SHARED_SECRET_SIZE) return secret
        secret.fill(0)
        return null
    }

    /** The shared secret's bytes, a copy; the provider's key object is destroyed where it can be. */
    private fun secretBytes(secret: SecretKey): ByteArray =
        try {
            secret.encoded
        } finally {
            destroyQuietly(secret)
        }

    /**
     * Turns on each operation whose output for fixed inputs matches the Kotlin code's, kept in
     * [JcaCheckVectors] so that no Kotlin ML-KEM runs here: an encapsulation with a given m; the
     * decapsulation of its ciphertext, and of a tampered one (the implicit rejection), from the
     * expanded key and from the seed; the public key of a seed. Then [checksKeys] if the provider
     * also refuses, on every operation that passed, an ek with a coefficient equal to q and a dk
     * whose H(ek) is off by a bit. True when any operation passed.
     */
    private fun check(): Boolean {
        val seed = JcaCheckVectors.mlKemSeed()
        val m = JcaCheckVectors.mlKemRandomness()
        val dk = parameters.answers.decapsulationKey()
        // dk = s-hat || ek || H(ek) || z, where ek is t-hat (as long as s-hat) and 32 bytes of rho.
        val ekOffset = parameters.encapsulationKeySize - 32
        val hashOffset = ekOffset + parameters.encapsulationKeySize
        val ek = dk.copyOfRange(ekOffset, hashOffset)
        val ciphertext = parameters.answers.ciphertext()
        val tampered = ciphertext.copyOf().also { it[100] = (it[100].toInt() xor 4).toByte() }

        canEncapsulate =
            detectOrNull {
                val got = encapsulateWith(importPublic(ek), m)
                got != null && got.ciphertext.contentEquals(ciphertext) && JcaCheckVectors.sha256(got.sharedSecret).contentEquals(parameters.answers.sharedSecretSha256)
            } == true
        canDecapsulate = decapsulates(detectOrNull { decapsulatorOf(importPrivate(parameters.pkcs8Expanded, dk)) }, ciphertext, tampered)
        canDecapsulateFromSeed = decapsulates(detectOrNull { decapsulatorOf(importPrivate(parameters.pkcs8Seed, seed)) }, ciphertext, tampered)
        canGenerate = detectOrNull { generate(seed) }?.contentEquals(ek) == true

        // A coefficient of q (3,329 = 0xd01) in t-hat's first slot, and a flipped H(ek) bit.
        val badEk =
            ek.copyOf().also {
                it[0] = 0x01
                it[1] = ((it[1].toInt() and 0xf0) or 0x0d).toByte()
            }
        val badDk = dk.copyOf().also { it[hashOffset] = (it[hashOffset].toInt() xor 1).toByte() }
        rejectsBadKeys = (canEncapsulate || canDecapsulate) &&
            (!canEncapsulate || detectOrNull { encapsulateWith(importPublic(badEk), m) } == null) &&
            (!canDecapsulate || detectOrNull { decapsulateWith(decapsulatorOf(importPrivate(parameters.pkcs8Expanded, badDk)), ciphertext) } == null)
        return canEncapsulate || canDecapsulate || canDecapsulateFromSeed || canGenerate
    }

    private fun decapsulates(
        key: PlatformKey?,
        ciphertext: ByteArray,
        tampered: ByteArray,
    ): Boolean =
        key != null &&
            detectOrNull {
                val shared = decapsulateWith(key, ciphertext)
                val rejected = decapsulateWith(key, tampered)
                shared != null &&
                    rejected != null &&
                    JcaCheckVectors.sha256(shared).contentEquals(parameters.answers.sharedSecretSha256) &&
                    JcaCheckVectors.sha256(rejected).contentEquals(parameters.answers.rejectedSha256)
            } == true

    /** Which operations passed [check], for tests. */
    internal val operations: Set<String>
        get() =
            buildSet {
                if (canEncapsulate) add("encapsulate")
                if (canDecapsulate) add("decapsulate")
                if (canDecapsulateFromSeed) add("decapsulateFromSeed")
                if (canGenerate) add("generate")
            }

    /** javax.crypto.KEM's methods, looked up once. */
    internal class KemApi(
        val getInstance: Method,
        val newEncapsulator: Method,
        val encapsulate: Method,
        val key: Method,
        val encapsulation: Method,
        val newDecapsulator: Method,
        val decapsulate: Method,
    ) {
        companion object {
            /** Null on a Java (before 21, bar the 17.0.21 backport) or an Android without the API. */
            fun load(): KemApi? =
                detectOrNull {
                    val kem = Class.forName("javax.crypto.KEM")
                    val encapsulator = Class.forName("javax.crypto.KEM\$Encapsulator")
                    val encapsulated = Class.forName("javax.crypto.KEM\$Encapsulated")
                    val decapsulator = Class.forName("javax.crypto.KEM\$Decapsulator")
                    KemApi(
                        getInstance = kem.getMethod("getInstance", String::class.java, Provider::class.java),
                        newEncapsulator = kem.getMethod("newEncapsulator", PublicKey::class.java, SecureRandom::class.java),
                        encapsulate = encapsulator.getMethod("encapsulate"),
                        key = encapsulated.getMethod("key"),
                        encapsulation = encapsulated.getMethod("encapsulation"),
                        newDecapsulator = kem.getMethod("newDecapsulator", PrivateKey::class.java),
                        decapsulate = decapsulator.getMethod("decapsulate", ByteArray::class.java),
                    )
                }
        }
    }

    /**
     * What differs between the parameter sets: the [algorithm]'s name in JCA, its sizes, its
     * encodings and the Kotlin code's [answers]. [x509] is RFC 9935's SubjectPublicKeyInfo, and
     * [pkcs8Seed] and [pkcs8Expanded] its PKCS#8 seed and expandedKey forms, each up to the raw
     * key bytes that follow.
     */
    internal enum class Parameters(
        val algorithm: String,
        val encapsulationKeySize: Int,
        val ciphertextSize: Int,
        val x509: ByteArray,
        val pkcs8Seed: ByteArray,
        val pkcs8Expanded: ByteArray,
        val answers: JcaCheckVectors.MlKemAnswers,
        /**
         * Whether a parsed key should go to OpenJDK's code, which expands A on every call. For
         * ML-KEM-1024's 16 polynomials that leaves it no faster than the Kotlin code, which keeps A, at
         * decapsulating with a parsed key, and 1.25 times slower at encapsulating, for four times
         * the allocation (x86-64, OpenJDK 21 and 25; BENCHMARKS.md, "ML-KEM-1024").
         */
        val openJdkTakesParsedKeys: Boolean,
    ) {
        /** id-alg-ml-kem-768, 2.16.840.1.101.3.4.4.2. */
        ML_KEM_768(
            "ML-KEM-768",
            MlKem768.ENCAPSULATION_KEY_SIZE,
            MlKem768.CIPHERTEXT_SIZE,
            x509 = hexBytes("308204b2300b0609608648016503040402038204a100"),
            pkcs8Seed = hexBytes("3054020100300b060960864801650304040204428040"),
            pkcs8Expanded = hexBytes("30820978020100300b06096086480165030404020482096404820960"),
            JcaCheckVectors.MlKem768Answers,
            openJdkTakesParsedKeys = true,
        ),

        /** id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3. */
        ML_KEM_1024(
            "ML-KEM-1024",
            MlKem1024.ENCAPSULATION_KEY_SIZE,
            MlKem1024.CIPHERTEXT_SIZE,
            x509 = hexBytes("30820632300b06096086480165030404030382062100"),
            pkcs8Seed = hexBytes("3054020100300b060960864801650304040304428040"),
            pkcs8Expanded = hexBytes("30820c78020100300b060960864801650304040304820c6404820c60"),
            JcaCheckVectors.MlKem1024Answers,
            openJdkTakesParsedKeys = false,
        ),
    }

    /** One parameter set's backend: each object of it runs [find] when first used. */
    internal abstract class Selection(
        private val parameters: Parameters,
    ) : JcaSelection<MlKemBackend>() {
        /**
         * [selected] if it takes parsed keys. A desktop JDK's answer is [Parameters.openJdkTakesParsedKeys],
         * without asking JCA for its providers, which takes 40 ms the first time.
         */
        val selectedForParsedKeys: MlKemBackend?
            get() = selectedUnless(javaFeatureVersion > 0 && !parameters.openJdkTakesParsedKeys)?.takeIf { it.takesParsedKeys }

        override fun find(): JcaMlKem? =
            detectOrNull {
                CANDIDATES.firstNotNullOfOrNull { (name, worthIt) ->
                    Security.getProvider(name)?.takeIf { worthIt() }?.let { forProvider(it) }
                }
            }

        /** The backend over [provider] with the operations that passed [check], or null if none did. */
        fun forProvider(provider: Provider): JcaMlKem? =
            detectOrNull {
                val api = KemApi.load() ?: return@detectOrNull null
                val kem = api.getInstance.invoke(null, "ML-KEM", provider) ?: return@detectOrNull null
                JcaMlKem(parameters, provider, api, kem).takeIf { it.check() }
            }
    }

    private companion object {
        const val SHARED_SECRET_SIZE = 32

        /**
         * The providers worth calling, by how they compare with the Kotlin implementation:
         * OpenJDK's SunJCE from Java 21, 1.5 to 2 times as fast as the Kotlin code on 21.0.13 and 25
         * (BENCHMARKS.md), but not on 17.0.21, whose older JIT makes it no faster; Android's platform
         * Conscrypt and a bundled one (BoringSSL), for when Android ships the KEM API. Each still
         * has to pass [check].
         */
        val CANDIDATES =
            listOf(
                "SunJCE" to { javaFeatureVersion >= 21 },
                "AndroidOpenSSL" to { true },
                "Conscrypt" to { true },
            )
    }
}
