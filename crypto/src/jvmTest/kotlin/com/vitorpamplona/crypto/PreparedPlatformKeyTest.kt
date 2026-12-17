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

import com.vitorpamplona.crypto.mldsa.JcaMlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa44Backend
import com.vitorpamplona.crypto.mlkem.JcaMlKem768
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.MlKem768Backend
import com.vitorpamplona.crypto.mlkem.MlKemEncapsulation
import com.vitorpamplona.crypto.xwing.XWing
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
    ) : PlatformKey {
        var destroyed = false

        override fun destroy() {
            destroyed = true
        }
    }

    /** ML-KEM on the Kotlin code behind the backend interface, counting imports and calls. */
    internal class CountingMlKem : MlKem768Backend {
        var imports = 0
        var calls = 0
        val keys = mutableListOf<CountedKey>()

        private fun import(bytes: ByteArray): PlatformKey {
            imports++
            return CountedKey(bytes.copyOf()).also { keys += it }
        }

        override fun encapsulationKey(encapsulationKey: ByteArray): PlatformKey = import(encapsulationKey)

        override fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey = import(decapsulationKey)

        override fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey? = null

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

    /** ML-DSA on the Kotlin code behind the backend interface, counting imports and calls. */
    internal class CountingMlDsa(
        override val verifiesParsedKeys: Boolean = true,
    ) : MlDsa44Backend {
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
        ): ByteArray {
            calls++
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

    private fun <T> withMlKem(
        backend: MlKem768Backend?,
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
        backend: MlDsa44Backend?,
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
}
