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

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.xwing.XWing
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * The parsed public keys are equal when their encodings are, wherever they came from; the
 * secret ones only to themselves. And an ML-KEM decapsulation key's embedded encapsulation key
 * tells whether it can encapsulate.
 */
class PublicKeyEqualityTest {
    private val kemSeed = ByteArray(MlKem768.SEED_SIZE) { (it * 11 + 5).toByte() }

    @Test
    fun mlKemEncapsulationKeysCompareByEncoding() {
        val pair = MlKem768.keyPairFromSeed(kemSeed)
        val parsed = MlKem768.EncapsulationKey.fromBytes(pair.encapsulationKey)
        val generated = MlKem768.decapsulationKeyFromSeed(kemSeed)
        val embedded = MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey).encapsulationKey
        assertEquals(parsed, generated.encapsulationKey)
        assertEquals(parsed, embedded)
        assertEquals(parsed.hashCode(), embedded.hashCode())
        assertEquals(setOf(parsed, generated.encapsulationKey, embedded).size, 1)
        val other = MlKem768.keyPairFromSeed(ByteArray(MlKem768.SEED_SIZE)).encapsulationKey
        assertNotEquals(parsed, MlKem768.EncapsulationKey.fromBytes(other))
        assertFalse(parsed.equals(pair.encapsulationKey))
        // H(ek) is SHA3-256 of the encoding, the 32 bytes after ek in the decapsulation key.
        assertContentEquals(sha3256(pair.encapsulationKey), parsed.hash())
        assertContentEquals(pair.decapsulationKey.copyOfRange(2336, 2368), embedded.hash())
        // Secret keys are equal only to themselves.
        assertNotEquals(MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey), MlKem768.DecapsulationKey.fromBytes(pair.decapsulationKey))
        assertEquals(generated, generated)
    }

    @Test
    fun mlKem1024EncapsulationKeysCompareByEncoding() {
        val pair = MlKem1024.keyPairFromSeed(kemSeed)
        val parsed = MlKem1024.EncapsulationKey.fromBytes(pair.encapsulationKey)
        val generated = MlKem1024.decapsulationKeyFromSeed(kemSeed)
        val embedded = MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey).encapsulationKey
        assertEquals(parsed, generated.encapsulationKey)
        assertEquals(parsed, embedded)
        assertEquals(parsed.hashCode(), embedded.hashCode())
        val other = MlKem1024.keyPairFromSeed(ByteArray(MlKem1024.SEED_SIZE)).encapsulationKey
        assertNotEquals(parsed, MlKem1024.EncapsulationKey.fromBytes(other))
        assertFalse(parsed.equals(pair.encapsulationKey))
        // Never equal to a key of the other parameter set, not even one from the same seed.
        assertFalse(parsed.equals(MlKem768.decapsulationKeyFromSeed(kemSeed).encapsulationKey))
        // H(ek) is SHA3-256 of the encoding, the 32 bytes after ek in the decapsulation key.
        assertContentEquals(sha3256(pair.encapsulationKey), parsed.hash())
        assertContentEquals(pair.decapsulationKey.copyOfRange(3104, 3136), embedded.hash())
        // Secret keys are equal only to themselves.
        assertNotEquals(MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey), MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey))
        assertEquals(generated, generated)
    }

    @Test
    fun anEmbeddedEncapsulationKeyTellsWhetherItIsValid() {
        val pair = MlKem768.keyPairFromSeed(kemSeed)
        assertTrue(MlKem768.EncapsulationKey.fromBytes(pair.encapsulationKey).isValid)
        assertTrue(MlKem768.decapsulationKeyFromSeed(kemSeed).encapsulationKey.isValid)
        // t-hat's first coefficient set to q, with the embedded H(ek) made to match: decapsulation
        // takes the key (FIPS 203 checks only the hash there), encapsulation does not.
        val dk = pair.decapsulationKey.copyOf()
        dk[1152] = 0x01
        dk[1153] = ((dk[1153].toInt() and 0xf0) or 0x0d).toByte()
        sha3256(dk.copyOfRange(1152, 2336)).copyInto(dk, 2336)
        val key = MlKem768.DecapsulationKey.fromBytes(dk)
        assertFalse(key.encapsulationKey.isValid)
        assertFalse(MlKem768.isValidEncapsulationKey(key.encapsulationKey.toByteArray()))
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(key.encapsulationKey) }
        assertEquals(MlKem768.SHARED_SECRET_SIZE, MlKem768.decapsulate(key, ByteArray(MlKem768.CIPHERTEXT_SIZE)).size)
    }

    @Test
    fun mlDsaPublicKeysCompareByEncoding() {
        val pair = MlDsa44.keyPairFromSeed(ByteArray(MlDsa44.SEED_SIZE) { (it * 3).toByte() })
        val a = MlDsa44.PublicKey.fromBytes(pair.publicKey)
        val b = MlDsa44.PublicKey.fromBytes(pair.publicKey.copyOf())
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        val other = MlDsa44.keyPairFromSeed(ByteArray(MlDsa44.SEED_SIZE)).publicKey
        assertNotEquals(a, MlDsa44.PublicKey.fromBytes(other))
        assertNotEquals(MlDsa44.PrivateKey.fromBytes(pair.privateKey), MlDsa44.PrivateKey.fromBytes(pair.privateKey))
    }

    @Test
    fun mlDsa87PublicKeysCompareByEncoding() {
        val pair = MlDsa87.keyPairFromSeed(ByteArray(MlDsa87.SEED_SIZE) { (it * 3).toByte() })
        val a = MlDsa87.PublicKey.fromBytes(pair.publicKey)
        val b = MlDsa87.PublicKey.fromBytes(pair.publicKey.copyOf())
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        val other = MlDsa87.keyPairFromSeed(ByteArray(MlDsa87.SEED_SIZE)).publicKey
        assertNotEquals(a, MlDsa87.PublicKey.fromBytes(other))
        assertNotEquals(MlDsa87.PrivateKey.fromBytes(pair.privateKey), MlDsa87.PrivateKey.fromBytes(pair.privateKey))
    }

    @Test
    fun xWingPublicKeysCompareByEncoding() {
        val sk = ByteArray(XWing.PRIVATE_KEY_SIZE) { (it * 7).toByte() }
        val privateKey = XWing.PrivateKey.fromBytes(sk)
        val parsed = XWing.PublicKey.fromBytes(XWing.publicKey(sk))
        assertEquals(parsed, privateKey.publicKey)
        assertEquals(parsed.hashCode(), privateKey.publicKey.hashCode())
        assertContentEquals(parsed.toByteArray(), privateKey.publicKey.toByteArray())
        // Another X25519 half alone makes another key.
        val otherX = XWing.publicKey(sk).also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        assertNotEquals(parsed, XWing.PublicKey.fromBytes(otherX))
        assertNotEquals(XWing.PrivateKey.fromBytes(sk), XWing.PrivateKey.fromBytes(sk))
    }
}
