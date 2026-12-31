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

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.xwing.XWing
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The JavaScript libraries' post-quantum benchmarks do crypto-kmp's work: the same bytes where an
 * operation is deterministic, and, where it is randomized, each one's output decapsulates,
 * verifies or opens in the others.
 */
class PostQuantumJsTest {
    private val kmp = CryptoKmp().apply { setup() }
    private val noble = Noble().apply { setup() }
    private val node = NodeCrypto().apply { setup() }

    @Test
    fun sha3AndShake() {
        same(kmp.sha3256(), noble.sha3256(), node.sha3256())
        same(kmp.sha3512(), noble.sha3512(), node.sha3512())
        same(kmp.shake128(), noble.shake128(), node.shake128())
        same(kmp.shake256(), noble.shake256(), node.shake256())
    }

    @Test
    fun mlKem() {
        same(kmp.mlKem768KeyGen(), noble.mlKem768KeyGen())
        if (node.hasPostQuantum) same(kmp.mlKem768KeyGen(), node.mlKem768KeyGenFromSeed())

        val m = ByteArray(32) { (it + 9).toByte() }
        val kmpE = MlKem768.encapsulate(kmp.mlKem.encapsulationKey, m)
        val nobleE = NobleMlKem.ml_kem768.encapsulate(noble.mlKem.publicKey, uint8(m))
        same(kmpE.ciphertext, nobleE.cipherText as Any)
        same(kmpE.sharedSecret, nobleE.sharedSecret as Any)

        val fresh = MlKem768.encapsulate(kmp.mlKem.encapsulationKey)
        same(fresh.sharedSecret, NobleMlKem.ml_kem768.decapsulate(uint8(fresh.ciphertext), noble.mlKem.secretKey) as Any)
        val nobleFresh = NobleMlKem.ml_kem768.encapsulate(noble.mlKem.publicKey)
        same(MlKem768.decapsulate(kmp.mlKem.decapsulationKey, bytes(nobleFresh.cipherText)), nobleFresh.sharedSecret as Any)
        if (node.hasPostQuantum) {
            same(fresh.sharedSecret, nodeCrypto.decapsulate(node.mlKemPrivate, fresh.ciphertext) as Any)
            val nodeFresh = nodeCrypto.encapsulate(node.mlKemPublic)
            same(MlKem768.decapsulate(kmp.mlKem.decapsulationKey, bytes(nodeFresh.ciphertext)), nodeFresh.sharedKey as Any)
        }
    }

    @Test
    fun mlKem1024() {
        same(kmp.mlKem1024KeyGen(), noble.mlKem1024KeyGen())
        if (node.hasPostQuantum) same(kmp.mlKem1024KeyGen(), node.mlKem1024KeyGenFromSeed())

        val m = ByteArray(32) { (it + 9).toByte() }
        val kmpE = MlKem1024.encapsulate(kmp.mlKem1024.encapsulationKey, m)
        val nobleE = NobleMlKem.ml_kem1024.encapsulate(noble.mlKem1024.publicKey, uint8(m))
        same(kmpE.ciphertext, nobleE.cipherText as Any)
        same(kmpE.sharedSecret, nobleE.sharedSecret as Any)

        val fresh = MlKem1024.encapsulate(kmp.mlKem1024.encapsulationKey)
        same(fresh.sharedSecret, NobleMlKem.ml_kem1024.decapsulate(uint8(fresh.ciphertext), noble.mlKem1024.secretKey) as Any)
        val nobleFresh = NobleMlKem.ml_kem1024.encapsulate(noble.mlKem1024.publicKey)
        same(MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, bytes(nobleFresh.cipherText)), nobleFresh.sharedSecret as Any)
        // Implicit rejection: a changed ciphertext gives the same other secret in every library.
        val changed = fresh.ciphertext.copyOf().also { it[1500] = (it[1500].toInt() xor 8).toByte() }
        val rejected = MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, changed)
        same(rejected, NobleMlKem.ml_kem1024.decapsulate(uint8(changed), noble.mlKem1024.secretKey) as Any)
        if (node.hasPostQuantum) {
            same(fresh.sharedSecret, nodeCrypto.decapsulate(node.mlKem1024Private, fresh.ciphertext) as Any)
            same(rejected, nodeCrypto.decapsulate(node.mlKem1024Private, changed) as Any)
            val nodeFresh = nodeCrypto.encapsulate(node.mlKem1024Public)
            same(MlKem1024.decapsulate(kmp.mlKem1024.decapsulationKey, bytes(nodeFresh.ciphertext)), nodeFresh.sharedKey as Any)
        }
    }

    @Test
    fun mlDsa() {
        same(kmp.mlDsa44KeyGen(), noble.mlDsa44KeyGen())
        if (node.hasPostQuantum) same(kmp.mlDsa44KeyGen(), node.mlDsa44KeyGenFromSeed())

        // Deterministic signing gives the same bytes.
        val deterministic = MlDsa44.sign(kmp.mlDsa.privateKey, Inputs.message1k, deterministic = true)
        same(deterministic, NobleMlDsa.ml_dsa44.sign(uint8(Inputs.message1k), noble.mlDsa.secretKey, js("({ extraEntropy: false })")) as Any)

        // Hedged: each one's signature verifies in the others.
        val hedged = kmp.mlDsa44Sign()
        assertTrue(NobleMlDsa.ml_dsa44.verify(uint8(hedged), uint8(Inputs.message1k), noble.mlDsa.publicKey) as Boolean)
        assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, bytes(noble.mlDsa44Sign())))
        assertTrue(noble.mlDsa44Verify())
        if (node.hasPostQuantum) {
            assertTrue(nodeCrypto.verify(null, Inputs.message1k, node.mlDsaPublic, hedged) as Boolean)
            assertTrue(MlDsa44.verify(kmp.mlDsa.publicKey, Inputs.message1k, bytes(node.mlDsa44Sign())))
            assertTrue(node.mlDsa44Verify())
        }
        assertTrue(kmp.mlDsa44Verify())
    }

    @Test
    fun mlDsa87() {
        same(kmp.mlDsa87KeyGen(), noble.mlDsa87KeyGen())
        if (node.hasPostQuantum) same(kmp.mlDsa87KeyGen(), node.mlDsa87KeyGenFromSeed())

        // Deterministic signing gives the same bytes.
        val deterministic = MlDsa87.sign(kmp.mlDsa87.privateKey, Inputs.message1k, deterministic = true)
        same(deterministic, NobleMlDsa.ml_dsa87.sign(uint8(Inputs.message1k), noble.mlDsa87.secretKey, js("({ extraEntropy: false })")) as Any)

        // Hedged: each one's signature verifies in the others.
        val hedged = kmp.mlDsa87Sign()
        assertTrue(NobleMlDsa.ml_dsa87.verify(uint8(hedged), uint8(Inputs.message1k), noble.mlDsa87.publicKey) as Boolean)
        assertTrue(MlDsa87.verify(kmp.mlDsa87.publicKey, Inputs.message1k, bytes(noble.mlDsa87Sign())))
        assertTrue(noble.mlDsa87Verify())
        if (node.hasPostQuantum) {
            assertTrue(nodeCrypto.verify(null, Inputs.message1k, node.mlDsa87Public, hedged) as Boolean)
            assertTrue(MlDsa87.verify(kmp.mlDsa87.publicKey, Inputs.message1k, bytes(node.mlDsa87Sign())))
            assertTrue(node.mlDsa87Verify())
        }
        assertTrue(kmp.mlDsa87Verify())
    }

    @Test
    fun xWing() {
        same(kmp.xWingKeyGen(), noble.xWingKeyGen())
        val fresh = XWing.encapsulate(kmp.xWingPublic)
        same(fresh.sharedSecret, NobleHybrid.ml_kem768_x25519.decapsulate(uint8(fresh.ciphertext), noble.xWingSeed) as Any)
        val nobleFresh = NobleHybrid.ml_kem768_x25519.encapsulate(noble.xWingPublic)
        same(XWing.decapsulate(Inputs.xWingSeed, bytes(nobleFresh.cipherText)), nobleFresh.sharedSecret as Any)
    }

    @Test
    fun hpke(): Promise<Unit> {
        val hpke = HpkeJs().apply { setup() }
        val checks =
            listOf(
                // hpke-js opens crypto-kmp's messages, and crypto-kmp opens hpke-js's.
                hpke.open(hpke.xWingSuite, hpke.xWing).then { same(Inputs.hpkeMessage, it!!) },
                hpke.open(hpke.x25519Suite, hpke.x25519).then { same(Inputs.hpkeMessage, it!!) },
                hpke.seal(hpke.xWingSuite, hpke.xWing).then { sealed ->
                    val s: dynamic = sealed
                    val opened = kmp.hpkeXWing.open(bytes(s.enc), kmp.hpkeXWingKeys.first, Inputs.hpkeInfo, Inputs.aad, bytes(s.ct))
                    same(Inputs.hpkeMessage, opened)
                },
                hpke.seal(hpke.x25519Suite, hpke.x25519).then { sealed ->
                    val s: dynamic = sealed
                    val opened = kmp.hpkeX25519.open(bytes(s.enc), kmp.hpkeX25519Keys.first, Inputs.hpkeInfo, Inputs.aad, bytes(s.ct))
                    same(Inputs.hpkeMessage, opened)
                },
                hpke.hpkeXWingDeriveKeyPair().then { assertTrue(it != null) },
            )
        return Promise.all(checks.toTypedArray()).then { }
    }

    private fun same(
        expected: ByteArray,
        vararg others: Any,
    ) {
        for (other in others) assertEquals(hex(uint8(expected)), hex(other))
    }

    /** A Uint8Array, Buffer or ArrayBuffer as a ByteArray (a Kotlin/JS ByteArray is an Int8Array). */
    private fun bytes(value: dynamic): ByteArray = js("new Int8Array(value.buffer === undefined ? value : value.buffer, value.byteOffset || 0, value.byteLength)")

    private fun hex(value: Any): String {
        val v: dynamic = value
        val buffer: dynamic = if (v.buffer == undefined) js("Buffer").from(v) else js("Buffer").from(v.buffer, v.byteOffset, v.byteLength)
        return buffer.toString("hex") as String
    }
}
