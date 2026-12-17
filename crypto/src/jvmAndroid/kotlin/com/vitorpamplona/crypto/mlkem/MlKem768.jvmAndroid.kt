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
import com.vitorpamplona.crypto.JcaKey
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

internal actual val platformMlKem768: MlKem768Backend?
    get() = if (KotlinOnly.isActive) null else JcaMlKem768.selected

/**
 * JCA's ML-KEM-768 from one named [provider]: OpenJDK's SunJCE (JDK 24+, and the 21.0.13 and
 * 17.0.21 backports). javax.crypto.KEM is Java 21 API (also in the 17.0.21 backport) that Android
 * lacks through API 37, so it is reached by reflection; KeyFactory and KeyPairGenerator are not.
 *
 * Keys go in as RFC 9935's encodings (draft-ietf-lamps-kyber-certificates): the encapsulation key
 * as an X.509 SubjectPublicKeyInfo around the raw 1,184 bytes, the decapsulation key as PKCS#8 in
 * the expandedKey form (the 2,400 bytes) or, for X-Wing, in the seed form (d || z), which the
 * provider expands. Encapsulation takes the caller's m through [GivenBytes], so it is
 * Encaps_internal(ek, m) like the Kotlin code. A key pair from a seed gives only the public key:
 * JCA exports a private key in the seed form, never expanded, so [MlKem768.keyPairFromSeed]
 * stays on the Kotlin code.
 */
internal class JcaMlKem768 private constructor(
    private val provider: Provider,
    private val api: KemApi,
    private val kem: Any,
) : MlKem768Backend {
    private var canEncapsulate = false
    private var canDecapsulate = false
    private var canDecapsulateFromSeed = false
    private var canGenerate = false

    override fun encapsulationKey(encapsulationKey: ByteArray): PlatformKey? = if (!canEncapsulate) null else jcaOrNull { importPublic(encapsulationKey) }

    override fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey? = if (!canDecapsulate) null else jcaOrNull { importPrivate(PKCS8_EXPANDED, decapsulationKey) }

    override fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey? = if (!canDecapsulateFromSeed) null else jcaOrNull { importPrivate(PKCS8_SEED, seed) }

    override fun encapsulationKeyFromSeed(seed: ByteArray): ByteArray? = if (!canGenerate) null else jcaOrNull { generate(seed) }

    override fun encapsulate(
        key: PlatformKey,
        randomness: ByteArray,
    ): MlKemEncapsulation? = if (!canEncapsulate) null else jcaOrNull { encapsulateWith(key, randomness) }

    override fun decapsulate(
        key: PlatformKey,
        ciphertext: ByteArray,
    ): ByteArray? = if (!canDecapsulate && !canDecapsulateFromSeed) null else jcaOrNull { decapsulateWith(key, ciphertext) }

    private fun importPublic(ek: ByteArray): JcaKey = JcaKey(KeyFactory.getInstance("ML-KEM", provider).generatePublic(X509EncodedKeySpec(X509 + ek)))

    private fun importPrivate(
        prefix: ByteArray,
        material: ByteArray,
    ): JcaKey {
        val der = prefix + material
        try {
            return JcaKey(KeyFactory.getInstance("ML-KEM", provider).generatePrivate(PKCS8EncodedKeySpec(der)))
        } finally {
            der.fill(0)
        }
    }

    private fun generate(seed: ByteArray): ByteArray? {
        val random = GivenBytes(seed)
        val generator = KeyPairGenerator.getInstance("ML-KEM-768", provider)
        generator.initialize(NamedParameterSpec("ML-KEM-768"), random)
        val pair = generator.generateKeyPair()
        destroyQuietly(pair.private)
        val encoded = pair.public.encoded
        if (!random.allUsed || encoded.size != X509.size + MlKem768.ENCAPSULATION_KEY_SIZE) return null
        for (i in X509.indices) if (encoded[i] != X509[i]) return null
        return encoded.copyOfRange(X509.size, encoded.size)
    }

    private fun encapsulateWith(
        key: PlatformKey,
        m: ByteArray,
    ): MlKemEncapsulation? {
        val publicKey = (key as? JcaKey)?.key as? PublicKey ?: return null
        val random = GivenBytes(m)
        val encapsulated = api.encapsulate.invoke(api.newEncapsulator.invoke(kem, publicKey, random))
        val sharedSecret = (api.key.invoke(encapsulated) as SecretKey).encoded
        val ciphertext = api.encapsulation.invoke(encapsulated) as ByteArray
        if (!random.allUsed || sharedSecret.size != MlKem768.SHARED_SECRET_SIZE || ciphertext.size != MlKem768.CIPHERTEXT_SIZE) {
            sharedSecret.fill(0)
            return null
        }
        return MlKemEncapsulation(sharedSecret, ciphertext)
    }

    private fun decapsulateWith(
        key: PlatformKey,
        ciphertext: ByteArray,
    ): ByteArray? {
        val privateKey = (key as? JcaKey)?.key as? PrivateKey ?: return null
        val secret = api.decapsulate.invoke(api.newDecapsulator.invoke(kem, privateKey), ciphertext) as SecretKey
        return secret.encoded.takeIf { it.size == MlKem768.SHARED_SECRET_SIZE }
    }

    /**
     * Turns on each operation whose output for fixed inputs matches the Kotlin code's: an
     * encapsulation with a given m; its decapsulation, and that of a tampered ciphertext (the
     * implicit rejection), from the expanded key and from the seed; the public key of a seed.
     * True when any passed.
     */
    private fun check(): Boolean {
        val seed = ByteArray(MlKem768.SEED_SIZE) { (it * 7 + 3).toByte() }
        val m = ByteArray(MlKem768.ENCAPSULATION_RANDOMNESS_SIZE) { (it * 5 + 1).toByte() }
        val pair = KotlinOnly.run { MlKem768.keyPairFromSeed(seed) }
        val expected = KotlinOnly.run { MlKem768.encapsulate(pair.encapsulationKey, m) }
        val tampered = expected.ciphertext.copyOf().also { it[100] = (it[100].toInt() xor 4).toByte() }
        val rejected = KotlinOnly.run { MlKem768.decapsulate(pair.decapsulationKey, tampered) }

        canEncapsulate =
            detectOrNull {
                val got = encapsulateWith(importPublic(pair.encapsulationKey), m)
                got != null && got.ciphertext.contentEquals(expected.ciphertext) && got.sharedSecret.contentEquals(expected.sharedSecret)
            } == true
        canDecapsulate = decapsulates(detectOrNull { importPrivate(PKCS8_EXPANDED, pair.decapsulationKey) }, expected, tampered, rejected)
        canDecapsulateFromSeed = decapsulates(detectOrNull { importPrivate(PKCS8_SEED, seed) }, expected, tampered, rejected)
        canGenerate = detectOrNull { generate(seed) }?.contentEquals(pair.encapsulationKey) == true
        return canEncapsulate || canDecapsulate || canDecapsulateFromSeed || canGenerate
    }

    private fun decapsulates(
        key: PlatformKey?,
        expected: MlKemEncapsulation,
        tampered: ByteArray,
        rejected: ByteArray,
    ): Boolean =
        key != null &&
            detectOrNull {
                decapsulateWith(key, expected.ciphertext)?.contentEquals(expected.sharedSecret) == true &&
                    decapsulateWith(key, tampered)?.contentEquals(rejected) == true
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

    companion object {
        // RFC 9935's SubjectPublicKeyInfo and PKCS#8 seed and expandedKey forms for
        // id-alg-ml-kem-768 (2.16.840.1.101.3.4.4.2), each followed by the raw key bytes.
        private val X509 = hexBytes("308204b2300b0609608648016503040402038204a100")
        private val PKCS8_SEED = hexBytes("3054020100300b060960864801650304040204428040")
        private val PKCS8_EXPANDED = hexBytes("30820978020100300b06096086480165030404020482096404820960")

        /**
         * The providers worth calling, by how they compare with the Kotlin implementation:
         * OpenJDK's SunJCE from Java 21, about twice as fast as the Kotlin code on 21.0.13 and 25
         * (BENCHMARKS.md), but not on 17.0.21, whose older JIT makes it no faster; Android's platform
         * Conscrypt and a bundled one (BoringSSL), for when Android ships the KEM API. Each still
         * has to pass [check].
         */
        private val CANDIDATES =
            listOf(
                "SunJCE" to { javaFeatureVersion >= 21 },
                "AndroidOpenSSL" to { true },
                "Conscrypt" to { true },
            )

        /** The backend in use; null runs the Kotlin code. Tests may swap it. */
        @Volatile
        internal var selected: MlKem768Backend? = null

        init {
            selected = find()
        }

        /** The first candidate that is present, worth it, and passes [check]; else null. */
        fun find(): JcaMlKem768? =
            CANDIDATES.firstNotNullOfOrNull { (name, worthIt) ->
                Security.getProvider(name)?.takeIf { worthIt() }?.let { forProvider(it) }
            }

        /** The backend over [provider] with the operations that passed [check], or null if none did. */
        fun forProvider(provider: Provider): JcaMlKem768? =
            detectOrNull {
                val api = KemApi.load() ?: return@detectOrNull null
                val kem = api.getInstance.invoke(null, "ML-KEM", provider) ?: return@detectOrNull null
                JcaMlKem768(provider, api, kem).takeIf { it.check() }
            }
    }
}
