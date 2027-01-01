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
import com.vitorpamplona.crypto.curve25519.X25519Test
import com.vitorpamplona.crypto.curve25519.platformX25519
import com.vitorpamplona.crypto.hpke.HpkeTest
import com.vitorpamplona.crypto.hybrid.MlKem1024P384Test
import com.vitorpamplona.crypto.mldsa.JcaMlDsa
import com.vitorpamplona.crypto.mldsa.JcaMlDsa44
import com.vitorpamplona.crypto.mldsa.JcaMlDsa87
import com.vitorpamplona.crypto.mldsa.MlDsa44Test
import com.vitorpamplona.crypto.mldsa.MlDsa87Test
import com.vitorpamplona.crypto.mldsa.platformMlDsa44
import com.vitorpamplona.crypto.mldsa.platformMlDsa87
import com.vitorpamplona.crypto.mlkem.JcaMlKem
import com.vitorpamplona.crypto.mlkem.JcaMlKem1024
import com.vitorpamplona.crypto.mlkem.JcaMlKem768
import com.vitorpamplona.crypto.mlkem.MlKem1024Test
import com.vitorpamplona.crypto.mlkem.MlKem768Test
import com.vitorpamplona.crypto.mlkem.platformMlKem1024
import com.vitorpamplona.crypto.mlkem.platformMlKem768
import com.vitorpamplona.crypto.wycheproof.WycheproofTest
import com.vitorpamplona.crypto.xwing.XWingTest
import org.junit.runner.JUnitCore
import java.security.AlgorithmParameters
import java.security.Key
import java.security.KeyFactory
import java.security.KeyFactorySpi
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.SignatureSpi
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.KeySpec
import javax.crypto.DecapsulateException
import javax.crypto.KEM
import javax.crypto.KEMSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Which JCA backends this JVM selects for ML-KEM, ML-DSA and X25519; every shared vector set of
 * those primitives (and X-Wing and HPKE over them) run through the Kotlin code alone and through
 * each JCA provider this JDK has, selected or not; and the fallback when a provider lacks the
 * algorithm or gives other bytes. Android's providers run only on a device: there the backends
 * come from AndroidOpenSSL, through this same code (CI's test-android job).
 */
class PlatformBackendsTest {
    private companion object {
        val MLKEM = listOf(JcaMlKem768, JcaMlKem1024)
        val MLDSA = listOf(JcaMlDsa44, JcaMlDsa87)
    }

    private val shared =
        arrayOf(
            MlKem768Test::class.java,
            MlKem1024Test::class.java,
            MlDsa44Test::class.java,
            MlDsa87Test::class.java,
            XWingTest::class.java,
            MlKem1024P384Test::class.java,
            HpkeTest::class.java,
            X25519Test::class.java,
            WycheproofTest::class.java,
        )

    private fun runShared(label: String) {
        val result = JUnitCore.runClasses(*shared)
        val failures = result.failures.joinToString("\n") { "${it.testHeader}: ${it.message}" }
        assertTrue(result.wasSuccessful(), "$label: ${result.failureCount} of ${result.runCount} failed\n$failures")
        assertTrue(result.runCount >= 40, "$label ran ${result.runCount} tests")
    }

    /** OpenJDK has had ML-KEM and ML-DSA since 24, and in the 21.0.13 and 17.0.21 backports. */
    private val jdkHasPostQuantum = Security.getProvider("SunJCE")?.getService("KEM", "ML-KEM") != null

    @Test
    fun selectsOpenJdkFromJava21AndNoX25519() {
        if (jdkHasPostQuantum && javaFeatureVersion >= 21) {
            for (mlKem in listOf(platformMlKem768, platformMlKem1024)) {
                assertEquals(setOf("encapsulate", "decapsulate", "decapsulateFromSeed", "generate"), assertIs<JcaMlKem>(mlKem).operations)
            }
            for (mlDsa in listOf(platformMlDsa44, platformMlDsa87)) assertEquals(setOf("sign", "verify"), assertIs<JcaMlDsa>(mlDsa).operations)
        } else {
            assertNull(platformMlKem768)
            assertNull(platformMlKem1024)
            assertNull(platformMlDsa44)
            assertNull(platformMlDsa87)
        }
        // SunEC's X25519 is slower than the Kotlin ladder; only Conscrypt's is used.
        assertNull(platformX25519)
    }

    @Test
    fun kotlinOnlyTurnsEveryBackendOffOnThisThread() {
        KotlinOnly.run {
            assertNull(platformMlKem768)
            assertNull(platformMlKem1024)
            assertNull(platformMlDsa44)
            assertNull(platformMlDsa87)
            assertNull(platformX25519)
            KotlinOnly.run { assertTrue(KotlinOnly.isActive) }
            assertTrue(KotlinOnly.isActive)
        }
        assertFalse(KotlinOnly.isActive)
    }

    @Test
    fun sharedVectorsPassOnTheKotlinCode() {
        KotlinOnly.run { runShared("Kotlin") }
    }

    @Test
    fun sharedVectorsPassOnEveryJcaProviderOfThisJdk() {
        val mlKem = MLKEM.map { it.selected }
        val mlDsa = MLDSA.map { it.selected }
        val x25519 = JcaX25519.selected
        try {
            if (jdkHasPostQuantum) {
                for (set in MLKEM) set.selected = assertNotNull(set.forProvider(Security.getProvider("SunJCE")))
                for (set in MLDSA) set.selected = assertNotNull(set.forProvider(Security.getProvider("SUN")))
            }
            // SunEC's X25519, never selected, still goes through the code Conscrypt's takes.
            JcaX25519.selected = assertNotNull(JcaX25519.forProvider(Security.getProvider("SunEC")))
            runShared("JCA")
        } finally {
            MLKEM.forEachIndexed { i, set -> set.selected = mlKem[i] }
            MLDSA.forEachIndexed { i, set -> set.selected = mlDsa[i] }
            JcaX25519.selected = x25519
        }
    }

    @Test
    fun aProviderWithoutTheAlgorithmsGivesNoBackend() {
        val empty = object : Provider("Empty", "1", "no algorithms") {}
        for (set in MLKEM) assertNull(set.forProvider(empty))
        for (set in MLDSA) assertNull(set.forProvider(empty))
        assertNull(JcaX25519.forProvider(empty))
    }

    @Test
    fun anErrorWhileCheckingAProviderGivesNoBackend() {
        // A StackOverflowError (or an OutOfMemoryError) while a provider loads must leave the
        // Kotlin code in use, not fail the backend's class initialization for good.
        val throwing =
            object : Provider("Throwing", "1", "errors on every lookup") {
                override fun getService(
                    type: String,
                    algorithm: String,
                ): Service = throw StackOverflowError("from the provider")
            }
        for (set in MLKEM) assertNull(set.forProvider(throwing))
        for (set in MLDSA) assertNull(set.forProvider(throwing))
        assertNull(JcaX25519.forProvider(throwing))
    }

    @Test
    fun openJdkRunsFips203sKeyChecksItself() {
        if (!jdkHasPostQuantum) return
        // So the byte-array calls hand it keys unchecked (MlKemBackend.checksKeys).
        for (set in MLKEM) {
            assertTrue(assertNotNull(set.forProvider(Security.getProvider("SunJCE"))).checksKeys)
            assertTrue(assertNotNull(set.forProvider(Broken())).checksKeys)
        }
    }

    @Test
    fun openJdkLeavesParsedMlKem1024KeysToKotlin() {
        if (!jdkHasPostQuantum) return
        val sunJce = Security.getProvider("SunJCE")
        assertTrue(assertNotNull(JcaMlKem768.forProvider(sunJce)).takesParsedKeys)
        assertFalse(assertNotNull(JcaMlKem1024.forProvider(sunJce)).takesParsedKeys)
        // Another provider's code takes them.
        assertTrue(assertNotNull(JcaMlKem1024.forProvider(Broken())).takesParsedKeys)
    }

    @Test
    fun parsedKeysDoNotLoadABackendThatLeavesThemToKotlin() {
        if (!jdkHasPostQuantum) return
        // OpenJDK's would take 0.1 s to load and check, for nothing.
        assertNull(JcaMlKem1024.selectedForParsedKeys)
        for (set in MLDSA) assertNull(set.selectedForParsedVerify)
        var looked = 0
        val selection =
            object : JcaSelection<String>() {
                override fun find(): String = "found".also { looked++ }

                fun unless(useless: Boolean) = selectedUnless(useless)
            }
        assertNull(selection.unless(true))
        assertEquals(0, looked)
        assertEquals("found", selection.unless(false))
        assertEquals("found", selection.selected)
        assertEquals(1, looked)
        selection.selected = "swapped"
        assertEquals("swapped", selection.unless(true))
        selection.selected = null
        assertNull(selection.selected)
    }

    @Test
    fun sunEcTakesDerX25519Keys() {
        // Conscrypt takes raw keys; SunEC refuses them, so its backend uses RFC 8410's DER.
        assertFalse(assertNotNull(JcaX25519.forProvider(Security.getProvider("SunEC"))).raw)
    }

    @Test
    fun anOperationThatDisagreesWithKotlinIsLeftToKotlin() {
        if (!jdkHasPostQuantum) return
        val broken = Broken()
        // Decapsulation gives other bytes: only encapsulation stays (no KeyPairGenerator here).
        for (set in MLKEM) assertEquals(setOf("encapsulate"), assertNotNull(set.forProvider(broken)).operations)
        // Signatures come out with a bit flipped: only verification stays.
        for (set in MLDSA) assertEquals(setOf("verify"), assertNotNull(set.forProvider(broken)).operations)
        val backend = assertNotNull(JcaMlKem768.forProvider(broken))
        assertNull(backend.decapsulationKey(ByteArray(2400)))
    }

    @Test
    fun givenBytesHandsOutItsBytesOnce() {
        val bytes = ByteArray(40) { it.toByte() }
        val random = GivenBytes(bytes)
        val first = ByteArray(32).also(random::nextBytes)
        assertFalse(random.allUsed)
        val second = ByteArray(8).also(random::nextBytes)
        assertTrue(random.allUsed)
        assertContentEquals(bytes, first + second)
        assertFailsWith<IllegalStateException> { random.nextBytes(ByteArray(1)) }
        assertFailsWith<UnsupportedOperationException> { random.generateSeed(4) }
    }

    @Test
    fun javaFeatureVersionIsTheRuntimes() {
        assertEquals(Runtime.version().feature(), javaFeatureVersion)
    }

    /**
     * A provider over SunJCE's ML-KEM and SUN's ML-DSA whose decapsulation and signing are
     * wrong by one bit, for [anOperationThatDisagreesWithKotlinIsLeftToKotlin].
     */
    class Broken : Provider("BrokenPq", "1", "wrong by a bit") {
        init {
            put("KEM.ML-KEM", BrokenKem::class.java.name)
            put("KeyFactory.ML-KEM", MlKemFactory::class.java.name)
            put("Signature.ML-DSA", BrokenSignature::class.java.name)
            put("KeyFactory.ML-DSA", MlDsaFactory::class.java.name)
        }
    }

    open class DelegatingFactory(
        private val delegate: KeyFactory,
    ) : KeyFactorySpi() {
        override fun engineGeneratePublic(keySpec: KeySpec): PublicKey = delegate.generatePublic(keySpec)

        override fun engineGeneratePrivate(keySpec: KeySpec): PrivateKey = delegate.generatePrivate(keySpec)

        override fun <T : KeySpec> engineGetKeySpec(
            key: Key,
            keySpec: Class<T>,
        ): T = delegate.getKeySpec(key, keySpec)

        override fun engineTranslateKey(key: Key): Key = delegate.translateKey(key)
    }

    class MlKemFactory : DelegatingFactory(KeyFactory.getInstance("ML-KEM", "SunJCE"))

    class MlDsaFactory : DelegatingFactory(KeyFactory.getInstance("ML-DSA", "SUN"))

    class BrokenKem : KEMSpi {
        private val kem = KEM.getInstance("ML-KEM", "SunJCE")

        override fun engineNewEncapsulator(
            publicKey: PublicKey,
            spec: AlgorithmParameterSpec?,
            secureRandom: SecureRandom?,
        ): KEMSpi.EncapsulatorSpi {
            val encapsulator = kem.newEncapsulator(publicKey, secureRandom)
            return object : KEMSpi.EncapsulatorSpi {
                override fun engineEncapsulate(
                    from: Int,
                    to: Int,
                    algorithm: String,
                ): KEM.Encapsulated = encapsulator.encapsulate(from, to, algorithm)

                override fun engineSecretSize(): Int = encapsulator.secretSize()

                override fun engineEncapsulationSize(): Int = encapsulator.encapsulationSize()
            }
        }

        override fun engineNewDecapsulator(
            privateKey: PrivateKey,
            spec: AlgorithmParameterSpec?,
        ): KEMSpi.DecapsulatorSpi {
            val decapsulator = kem.newDecapsulator(privateKey)
            return object : KEMSpi.DecapsulatorSpi {
                @Throws(DecapsulateException::class)
                override fun engineDecapsulate(
                    encapsulation: ByteArray,
                    from: Int,
                    to: Int,
                    algorithm: String,
                ): SecretKey {
                    val secret = decapsulator.decapsulate(encapsulation, from, to, algorithm).encoded
                    secret[0] = (secret[0].toInt() xor 1).toByte()
                    return SecretKeySpec(secret, algorithm)
                }

                override fun engineSecretSize(): Int = decapsulator.secretSize()

                override fun engineEncapsulationSize(): Int = decapsulator.encapsulationSize()
            }
        }
    }

    class BrokenSignature : SignatureSpi() {
        private val signature = Signature.getInstance("ML-DSA", "SUN")

        override fun engineInitVerify(publicKey: PublicKey) = signature.initVerify(publicKey)

        override fun engineInitSign(privateKey: PrivateKey) = signature.initSign(privateKey)

        override fun engineInitSign(
            privateKey: PrivateKey,
            random: SecureRandom?,
        ) = signature.initSign(privateKey, random)

        override fun engineUpdate(b: Byte) = signature.update(b)

        override fun engineUpdate(
            b: ByteArray,
            off: Int,
            len: Int,
        ) = signature.update(b, off, len)

        override fun engineSign(): ByteArray = signature.sign().also { it[7] = (it[7].toInt() xor 1).toByte() }

        override fun engineVerify(sigBytes: ByteArray): Boolean = signature.verify(sigBytes)

        @Deprecated("JCA's deprecated parameter API")
        override fun engineSetParameter(
            param: String?,
            value: Any?,
        ): Unit = throw UnsupportedOperationException()

        @Deprecated("JCA's deprecated parameter API")
        override fun engineGetParameter(param: String?): Any = throw UnsupportedOperationException()

        override fun engineGetParameters(): AlgorithmParameters? = null
    }
}
