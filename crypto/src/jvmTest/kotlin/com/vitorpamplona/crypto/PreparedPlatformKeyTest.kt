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
import com.vitorpamplona.crypto.curve25519.X25519Backend
import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.mldsa.JcaMlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsaBackend
import com.vitorpamplona.crypto.mlkem.JcaMlKem
import com.vitorpamplona.crypto.mlkem.JcaMlKem1024
import com.vitorpamplona.crypto.mlkem.JcaMlKem768
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.MlKemBackend
import com.vitorpamplona.crypto.mlkem.MlKemEncapsulation
import com.vitorpamplona.crypto.xwing.XWing
import java.security.PrivateKey
import java.security.Security
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The platform key a prepared key keeps: imported once per backend and reused, dropped and
 * destroyed by wipe(), while the byte calls import on every call as before. A counting backend
 * over the Kotlin code shows the imports on any JDK; on a JDK with ML-KEM and ML-DSA, OpenJDK's
 * backends give the Kotlin code's bytes through the prepared keys.
 */
class PreparedPlatformKeyTest {
    private val seed = ByteArray(MlKem768.SEED_SIZE) { (it * 3 + 1).toByte() }
    private val pair = KotlinOnly.run { MlKem768.keyPairFromSeed(seed) }

    /** A key over the bytes it was made from; [destroyed] once wiped. */
    internal class CountedKey(
        val bytes: ByteArray,
        val private: Boolean = true,
    ) : PlatformKey {
        var destroyed = false

        override fun destroy() {
            destroyed = true
        }
    }

    /**
     * ML-KEM on the Kotlin code behind the backend interface, counting imports and calls; with
     * [fromSeed], it also takes X-Wing's seed-form keys.
     */
    internal class CountingMlKem(
        private val fromSeed: Boolean = false,
    ) : MlKemBackend {
        var imports = 0
        var calls = 0
        val keys = mutableListOf<CountedKey>()

        private fun import(
            bytes: ByteArray,
            private: Boolean,
        ): PlatformKey {
            imports++
            return CountedKey(bytes.copyOf(), private).also { keys += it }
        }

        override fun encapsulationKey(encapsulationKey: ByteArray): PlatformKey = import(encapsulationKey, private = false)

        override fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey = import(decapsulationKey, private = true)

        override fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey? = if (!fromSeed) null else import(KotlinOnly.run { MlKem768.decapsulationKeyFromSeed(seed).toByteArray() }, private = true)

        override fun encapsulationKeyFromSeed(seed: ByteArray): ByteArray? = null

        override fun encapsulate(
            key: PlatformKey,
            randomness: ByteArray,
        ): MlKemEncapsulation {
            calls++
            return KotlinOnly.run { MlKem768.encapsulate((key as CountedKey).bytes, randomness) }
        }

        override fun decapsulate(
            key: PlatformKey,
            ciphertext: ByteArray,
        ): ByteArray {
            calls++
            return KotlinOnly.run { MlKem768.decapsulate((key as CountedKey).bytes, ciphertext) }
        }
    }

    /**
     * ML-DSA on the Kotlin code behind the backend interface, counting imports and calls; with
     * [failsToSign], every signature fails (returns null) as a JCA exception would.
     */
    internal class CountingMlDsa(
        override val verifiesParsedKeys: Boolean = true,
        private val failsToSign: Boolean = false,
    ) : MlDsaBackend {
        var imports = 0
        var calls = 0
        val keys = mutableListOf<CountedKey>()

        private fun import(bytes: ByteArray): PlatformKey {
            imports++
            return CountedKey(bytes.copyOf()).also { keys += it }
        }

        override fun privateKey(privateKey: ByteArray): PlatformKey = import(privateKey)

        override fun publicKey(publicKey: ByteArray): PlatformKey = import(publicKey)

        override fun sign(
            key: PlatformKey,
            message: ByteArray,
            rnd: ByteArray,
        ): ByteArray? {
            calls++
            if (failsToSign) return null
            // Deterministic signing only here: rnd all zero is what deterministic = true passes.
            assertTrue(rnd.all { it.toInt() == 0 })
            return KotlinOnly.run { MlDsa44.sign((key as CountedKey).bytes, message, deterministic = true) }
        }

        override fun verify(
            key: PlatformKey,
            message: ByteArray,
            signature: ByteArray,
        ): Boolean {
            calls++
            return KotlinOnly.run { MlDsa44.verify((key as CountedKey).bytes, message, signature) }
        }
    }

    /** X25519 on the Kotlin ladder behind the backend interface, counting imports. */
    internal class CountingX25519 : X25519Backend {
        val keys = mutableListOf<CountedKey>()

        override fun privateKey(privateKey: ByteArray): PlatformKey = CountedKey(privateKey.copyOf()).also { keys += it }

        override fun scalarMult(
            key: PlatformKey,
            publicKey: ByteArray,
        ): ByteArray {
            assertFalse((key as CountedKey).destroyed, "a destroyed key was used")
            return KotlinOnly.run { X25519.dhUnchecked(key.bytes, publicKey) }
        }
    }

    private fun <T> withX25519(
        backend: X25519Backend?,
        block: () -> T,
    ): T {
        val previous = JcaX25519.selected
        JcaX25519.selected = backend
        try {
            return block()
        } finally {
            JcaX25519.selected = previous
        }
    }

    private fun <T> withMlKem(
        backend: MlKemBackend?,
        block: () -> T,
    ): T {
        val previous = JcaMlKem768.selected
        JcaMlKem768.selected = backend
        try {
            return block()
        } finally {
            JcaMlKem768.selected = previous
        }
    }

    private fun <T> withMlDsa(
        backend: MlDsaBackend?,
        block: () -> T,
    ): T {
        val previous = JcaMlDsa44.selected
        JcaMlDsa44.selected = backend
        try {
            return block()
        } finally {
            JcaMlDsa44.selected = previous
        }
    }

    @Test
    fun aPreparedMlKemKeyImportsOnce() {
        val counting = CountingMlKem()
        withMlKem(counting) {
            val ek = MlKem768.EncapsulationKey.fromBytes(pair.encapsulationKey)
            val dk = MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey)
            repeat(10) {
                val m = ByteArray(32) { j -> (it * 32 + j).toByte() }
                val expected = KotlinOnly.run { MlKem768.encapsulate(pair.encapsulationKey, m) }
                val got = MlKem768.encapsulate(ek, m)
                assertContentEquals(expected.ciphertext, got.ciphertext)
                assertContentEquals(expected.sharedSecret, MlKem768.decapsulate(dk, got.ciphertext))
            }
            assertEquals(2, counting.imports)
            assertEquals(20, counting.calls)
            // The decapsulation key went in as its 2,400-byte encoding.
            assertContentEquals(pair.decapsulationKey, counting.keys[1].bytes)

            dk.wipe()
            assertTrue(counting.keys[1].destroyed)
            assertFailsWith<IllegalStateException> { MlKem768.decapsulate(dk, ByteArray(MlKem768.CIPHERTEXT_SIZE)) }
            assertEquals(2, counting.imports)
        }
    }

    @Test
    fun theByteCallsImportEveryTime() {
        val counting = CountingMlKem()
        withMlKem(counting) {
            repeat(3) {
                val e = MlKem768.encapsulate(pair.encapsulationKey)
                assertContentEquals(e.sharedSecret, MlKem768.decapsulate(pair.decapsulationKey, e.ciphertext))
            }
            assertEquals(6, counting.imports)
        }
    }

    @Test
    fun anotherBackendImportsAgain() {
        val first = CountingMlKem()
        val second = CountingMlKem()
        val ek = MlKem768.EncapsulationKey.fromBytes(pair.encapsulationKey)
        withMlKem(first) { MlKem768.encapsulate(ek) }
        withMlKem(second) { MlKem768.encapsulate(ek) }
        withMlKem(second) { MlKem768.encapsulate(ek) }
        assertEquals(1, first.imports)
        assertEquals(1, second.imports)
        // With the Kotlin code alone the key needs no backend.
        KotlinOnly.run { MlKem768.encapsulate(ek) }
        assertEquals(1, second.imports)
    }

    @Test
    fun anXWingKeyCarriesItsMlKemHandle() {
        val counting = CountingMlKem()
        withMlKem(counting) {
            val sk = ByteArray(XWing.PRIVATE_KEY_SIZE) { (it + 9).toByte() }
            val privateKey = XWing.PrivateKey.fromBytes(sk)
            val publicKey = XWing.PublicKey.fromBytes(privateKey.publicKey.toByteArray())
            repeat(5) {
                val e = XWing.encapsulate(publicKey)
                assertContentEquals(e.sharedSecret, XWing.decapsulate(privateKey, e.ciphertext))
                assertContentEquals(e.sharedSecret, KotlinOnly.run { XWing.decapsulate(sk, e.ciphertext) })
            }
            assertEquals(2, counting.imports)
            privateKey.wipe()
            assertTrue(counting.keys.last().destroyed)
        }
    }

    @Test
    fun aPreparedMlDsaKeyImportsOnce() {
        val counting = CountingMlDsa()
        val keys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { it.toByte() }) }
        withMlDsa(counting) {
            val sk = MlDsa44.PrivateKey.fromBytes(keys.privateKey)
            val pk = MlDsa44.PublicKey.fromBytes(keys.publicKey)
            repeat(5) {
                val message = ByteArray(it * 7)
                val signature = MlDsa44.sign(sk, message, deterministic = true)
                assertContentEquals(KotlinOnly.run { MlDsa44.sign(keys.privateKey, message, deterministic = true) }, signature)
                assertTrue(MlDsa44.verify(pk, message, signature))
            }
            assertEquals(2, counting.imports)
            assertEquals(10, counting.calls)
            // A context keeps the Kotlin code, which JCA's interface cannot take.
            val withContext = MlDsa44.sign(sk, ByteArray(3), ByteArray(1), deterministic = true)
            assertTrue(MlDsa44.verify(pk, ByteArray(3), withContext, ByteArray(1)))
            assertEquals(10, counting.calls)

            sk.wipe()
            assertTrue(counting.keys[0].destroyed)
            assertFailsWith<IllegalStateException> { MlDsa44.sign(sk, ByteArray(1)) }
        }
    }

    @Test
    fun aBackendThatSkipsParsedKeysLeavesVerifyToKotlin() {
        val counting = CountingMlDsa(verifiesParsedKeys = false)
        val keys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it + 1).toByte() }) }
        withMlDsa(counting) {
            val pk = MlDsa44.PublicKey.fromBytes(keys.publicKey)
            val signature = MlDsa44.sign(keys.privateKey, ByteArray(5), deterministic = true)
            assertEquals(1, counting.calls)
            repeat(3) { assertTrue(MlDsa44.verify(pk, ByteArray(5), signature)) }
            assertEquals(1, counting.imports)
            // The byte-array verify still goes to the backend.
            assertTrue(MlDsa44.verify(keys.publicKey, ByteArray(5), signature))
            assertEquals(2, counting.calls)
        }
    }

    @Test
    fun openJdkThroughThePreparedKeys() {
        val sunJce = Security.getProvider("SunJCE")?.takeIf { it.getService("KEM", "ML-KEM") != null } ?: return
        val mlKem = assertNotNull(JcaMlKem768.forProvider(sunJce))
        val mlDsa = assertNotNull(JcaMlDsa44.forProvider(Security.getProvider("SUN")))
        // OpenJDK's verification expands A each call; a parsed key verifies on the Kotlin code.
        assertFalse(mlDsa.verifiesParsedKeys)
        val dsaKeys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it * 5).toByte() }) }
        withMlKem(mlKem) {
            withMlDsa(mlDsa) {
                val ek = MlKem768.EncapsulationKey.fromBytes(pair.encapsulationKey)
                val dk = MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey)
                val sk = MlDsa44.PrivateKey.fromBytes(dsaKeys.privateKey)
                val pk = MlDsa44.PublicKey.fromBytes(dsaKeys.publicKey)
                repeat(20) {
                    val m = ByteArray(32) { j -> (it + j * 3).toByte() }
                    val expected = KotlinOnly.run { MlKem768.encapsulate(pair.encapsulationKey, m) }
                    val got = MlKem768.encapsulate(ek, m)
                    assertContentEquals(expected.ciphertext, got.ciphertext)
                    assertContentEquals(expected.sharedSecret, got.sharedSecret)
                    assertContentEquals(expected.sharedSecret, MlKem768.decapsulate(dk, got.ciphertext))
                    val tampered = got.ciphertext.copyOf().also { c -> c[it] = (c[it].toInt() xor 1).toByte() }
                    assertContentEquals(KotlinOnly.run { MlKem768.decapsulate(pair.decapsulationKey, tampered) }, MlKem768.decapsulate(dk, tampered))

                    val message = ByteArray(it * 11) { j -> j.toByte() }
                    val signature = MlDsa44.sign(sk, message, deterministic = true)
                    assertContentEquals(KotlinOnly.run { MlDsa44.sign(dsaKeys.privateKey, message, deterministic = true) }, signature)
                    assertTrue(MlDsa44.verify(pk, message, signature))
                    assertTrue(KotlinOnly.run { MlDsa44.verify(dsaKeys.publicKey, message, MlDsa44.sign(sk, message)) })
                }
                dk.wipe()
                sk.wipe()
            }
        }
    }

    @Test
    fun theByteCallsDestroyThePrivateKeysTheyImport() {
        val counting = CountingMlKem(fromSeed = true)
        withMlKem(counting) {
            val e = MlKem768.encapsulate(pair.encapsulationKey)
            assertContentEquals(e.sharedSecret, MlKem768.decapsulate(pair.decapsulationKey, e.ciphertext))
            // X-Wing's byte call takes its ML-KEM half from the seed.
            val sk = ByteArray(XWing.PRIVATE_KEY_SIZE) { (it * 5).toByte() }
            val ct = KotlinOnly.run { XWing.encapsulate(XWing.publicKey(sk)) }
            assertContentEquals(KotlinOnly.run { XWing.decapsulate(sk, ct.ciphertext) }, XWing.decapsulate(sk, ct.ciphertext))
        }
        val private = counting.keys.filter { it.private }
        assertEquals(2, private.size)
        assertTrue(private.all { it.destroyed })

        val dsa = CountingMlDsa()
        val keys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it * 3).toByte() }) }
        withMlDsa(dsa) { MlDsa44.sign(keys.privateKey, ByteArray(9), deterministic = true) }
        assertEquals(1, dsa.keys.size)
        assertTrue(dsa.keys.single().destroyed)

        val x = CountingX25519()
        val k = ByteArray(32) { (it + 1).toByte() }
        val u = X25519.publicFromPrivate(ByteArray(32) { (it + 2).toByte() })
        withX25519(x) { assertContentEquals(KotlinOnly.run { X25519.dh(k, u) }, X25519.dh(k, u)) }
        assertEquals(1, x.keys.size)
        assertTrue(x.keys.single().destroyed)
    }

    @Test
    fun aFailedPlatformSignatureImportsTheKeyOnce() {
        val failing = CountingMlDsa(failsToSign = true)
        val keys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it * 7).toByte() }) }
        withMlDsa(failing) {
            val signature = MlDsa44.sign(keys.privateKey, ByteArray(12), deterministic = true)
            assertContentEquals(KotlinOnly.run { MlDsa44.sign(keys.privateKey, ByteArray(12), deterministic = true) }, signature)
        }
        assertEquals(1, failing.imports)
        assertEquals(1, failing.calls)
    }

    @Test
    fun aPreparedXWingKeyKeepsItsX25519Handle() {
        val x = CountingX25519()
        withX25519(x) {
            val sk = ByteArray(XWing.PRIVATE_KEY_SIZE) { (it + 3).toByte() }
            val privateKey = XWing.PrivateKey.fromBytes(sk)
            repeat(5) {
                val e = KotlinOnly.run { XWing.encapsulate(privateKey.publicKey) }
                assertContentEquals(e.sharedSecret, XWing.decapsulate(privateKey, e.ciphertext))
            }
            assertEquals(1, x.keys.size)
            assertFalse(x.keys.single().destroyed)
            privateKey.wipe()
            assertTrue(x.keys.single().destroyed)
        }
    }

    @Test
    fun mlDsaKeysMakeTheirKotlinFormsOnlyWhenTheKotlinCodeRuns() {
        val keys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it * 11).toByte() }) }
        val message = ByteArray(40) { it.toByte() }
        val signature = KotlinOnly.run { MlDsa44.sign(keys.privateKey, message, deterministic = true) }
        withMlDsa(CountingMlDsa()) {
            val sk = MlDsa44.PrivateKey.fromBytes(keys.privateKey)
            val pk = MlDsa44.PublicKey.fromBytes(keys.publicKey)
            assertContentEquals(signature, MlDsa44.sign(sk, message, deterministic = true))
            assertTrue(MlDsa44.verify(pk, message, signature))
            // The backend did the work: no s1/s2/t0 or A-hat on the Kotlin side.
            assertFalse(sk.key.secretsMade)
            assertFalse(sk.key.aHatMade)
            assertFalse(pk.key.aHatMade)
            sk.wipe()
            assertFalse(sk.key.secretsMade, "wipe() made nothing")
        }
        KotlinOnly.run {
            val pk = MlDsa44.PublicKey.fromBytes(keys.publicKey)
            // A hint count past omega (80) and a wrong size are rejected before A-hat is made.
            val badHints = signature.copyOf().also { it[it.size - 1] = 81 }
            assertFalse(MlDsa44.verify(pk, message, badHints))
            assertFalse(MlDsa44.verify(pk, message, signature.copyOf(signature.size - 1)))
            assertFalse(MlDsa44.verify(keys.publicKey, message, signature.copyOf(signature.size + 1)))
            assertFalse(pk.key.aHatMade)
            assertTrue(MlDsa44.verify(pk, message, signature))
            assertTrue(pk.key.aHatMade)

            val sk = MlDsa44.PrivateKey.fromBytes(keys.privateKey)
            assertFalse(sk.key.secretsMade)
            assertContentEquals(signature, MlDsa44.sign(sk, message, deterministic = true))
            assertTrue(sk.key.secretsMade)
            val s1 = sk.key.liveS1()
            val t0 = sk.key.t0Hat
            assertTrue(s1.any { p -> p.any { it != 0 } })
            sk.wipe()
            assertTrue(s1.all { p -> p.all { it == 0 } } && t0.all { p -> p.all { it == 0 } })
            assertFailsWith<IllegalStateException> { MlDsa44.sign(sk, message) }
        }
        // A malformed key still fails at parse time.
        val malformed = keys.privateKey.copyOf().also { it[200] = 0xff.toByte() }
        assertFailsWith<IllegalArgumentException> { MlDsa44.PrivateKey.fromBytes(malformed) }
    }

    /** A backend that hands each call to [inner] and keeps every key it made. */
    private class RecordingMlKem(
        val inner: MlKemBackend,
    ) : MlKemBackend by inner {
        val keys = mutableListOf<PlatformKey>()

        override fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey? = inner.decapsulationKey(decapsulationKey)?.also { keys += it }

        override fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey? = inner.decapsulationKeyFromSeed(seed)?.also { keys += it }
    }

    private class RecordingMlDsa(
        val inner: MlDsaBackend,
    ) : MlDsaBackend by inner {
        val keys = mutableListOf<PlatformKey>()

        override fun privateKey(privateKey: ByteArray): PlatformKey? = inner.privateKey(privateKey)?.also { keys += it }
    }

    @Test
    fun openJdksPrivateKeysAreDestroyedAfterAByteCall() {
        val sunJce = Security.getProvider("SunJCE")?.takeIf { it.getService("KEM", "ML-KEM") != null } ?: return
        val mlKem = RecordingMlKem(assertNotNull(JcaMlKem768.forProvider(sunJce)))
        val mlDsa = RecordingMlDsa(assertNotNull(JcaMlDsa44.forProvider(Security.getProvider("SUN"))))
        val dsaKeys = KotlinOnly.run { MlDsa44.keyPairFromSeed(ByteArray(32) { (it * 13).toByte() }) }
        val xsk = ByteArray(XWing.PRIVATE_KEY_SIZE) { (it * 17).toByte() }
        withMlKem(mlKem) {
            withMlDsa(mlDsa) {
                val e = MlKem768.encapsulate(pair.encapsulationKey)
                assertContentEquals(e.sharedSecret, MlKem768.decapsulate(pair.decapsulationKey, e.ciphertext))
                val x = XWing.encapsulate(XWing.publicKey(xsk))
                assertContentEquals(x.sharedSecret, XWing.decapsulate(xsk, x.ciphertext))
                MlDsa44.sign(dsaKeys.privateKey, ByteArray(3), deterministic = true)
                // A prepared key's stays until wipe().
                val dk = MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey)
                assertContentEquals(e.sharedSecret, MlKem768.decapsulate(dk, e.ciphertext))
                val prepared = (mlKem.keys.last() as JcaMlKem.Decapsulator).key
                assertFalse(prepared.isDestroyed)
                dk.wipe()
                assertTrue(prepared.isDestroyed)
            }
        }
        assertEquals(3, mlKem.keys.size)
        for (key in mlKem.keys) assertTrue((key as JcaMlKem.Decapsulator).key.isDestroyed, "ML-KEM key left undestroyed")
        assertEquals(1, mlDsa.keys.size)
        assertTrue(((mlDsa.keys.single() as JcaKey).key as PrivateKey).isDestroyed, "ML-DSA key left undestroyed")
    }

    @Test
    fun openJdksMlKem1024KeysFromASeedAreDestroyedAfterAByteCall() {
        val sunJce = Security.getProvider("SunJCE")?.takeIf { it.getService("KEM", "ML-KEM") != null } ?: return
        val mlKem = RecordingMlKem(assertNotNull(JcaMlKem1024.forProvider(sunJce)))
        val previous = JcaMlKem1024.selected
        JcaMlKem1024.selected = mlKem
        try {
            // HPKE's private key for ML-KEM-1024 is the seed. MLKEM1024-P384 leaves OpenJDK's alone.
            for (kem in listOf(HpkeKem.ML_KEM_1024, HpkeKem.MLKEM1024_P384)) {
                val hpke = Hpke(kem, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM)
                val sk = ByteArray(kem.privateKeySize) { (it * 19 + 1).toByte() }
                val sealed = hpke.seal(hpke.publicKey(sk), ByteArray(3), ByteArray(2), ByteArray(50) { it.toByte() })
                assertContentEquals(ByteArray(50) { it.toByte() }, hpke.open(sealed.enc, sk, ByteArray(3), ByteArray(2), sealed.ciphertext))
            }
        } finally {
            JcaMlKem1024.selected = previous
        }
        assertEquals(1, mlKem.keys.size)
        for (key in mlKem.keys) assertTrue((key as JcaMlKem.Decapsulator).key.isDestroyed, "ML-KEM key left undestroyed")
    }
}
