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
package com.vitorpamplona.crypto.xwing

import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3256

/**
 * X-Wing, the hybrid ML-KEM-768 + X25519 KEM of draft-connolly-cfrg-xwing-kem-06 (HPKE KEM id
 * 0x647a, the "MLKEM768-X25519" of draft-ietf-hpke-pq): a 32-byte private key (the seed both
 * halves are expanded from), a 1,216-byte public key (ML-KEM-768 encapsulation key || X25519
 * public key), a 1,120-byte ciphertext and a 32-byte shared secret,
 * SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
 *
 * As the draft specifies, a low-order X25519 ciphertext half is not rejected: its all-zero
 * X25519 secret is hashed like any other. Encapsulation checks the ML-KEM half of the public key
 * (FIPS 203 §7.2) and throws [IllegalArgumentException] when it fails.
 */
public object XWing {
    public const val PRIVATE_KEY_SIZE: Int = 32
    public const val PUBLIC_KEY_SIZE: Int = 1216
    public const val CIPHERTEXT_SIZE: Int = 1120
    public const val SHARED_SECRET_SIZE: Int = 32
    public const val ENCAPSULATION_RANDOMNESS_SIZE: Int = 64

    /** The HPKE KEM identifier registered for X-Wing. */
    public const val HPKE_KEM_ID: Int = 0x647a

    // "\.//^\"
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    private class Expanded(
        val mlkemDecapsulationKey: ByteArray,
        val mlkemEncapsulationKey: ByteArray,
        val x25519Private: ByteArray,
        val x25519Public: ByteArray,
    ) {
        fun wipe() {
            mlkemDecapsulationKey.fill(0)
            x25519Private.fill(0)
        }
    }

    private fun expand(privateKey: ByteArray): Expanded {
        require(privateKey.size == PRIVATE_KEY_SIZE) { "X-Wing private key must be 32 bytes" }
        val shake = Shake.shake256().update(privateKey)
        val seed = shake.squeeze(MlKem768.SEED_SIZE)
        val skX = shake.squeeze(32)
        val kp = MlKem768.keyPairFromSeed(seed)
        seed.fill(0)
        kp.seed.fill(0)
        return Expanded(kp.decapsulationKey, kp.encapsulationKey, skX, X25519.publicFromPrivate(skX))
    }

    /** A new key pair: 32 random bytes and the public key they expand to. */
    public fun generateKeyPair(): XWingKeyPair {
        val sk = RandomInstance.bytes(PRIVATE_KEY_SIZE)
        return XWingKeyPair(sk, publicKey(sk))
    }

    /** The 1,216-byte public key of [privateKey]. */
    public fun publicKey(privateKey: ByteArray): ByteArray {
        val e = expand(privateKey)
        val pk = e.mlkemEncapsulationKey + e.x25519Public
        e.wipe()
        return pk
    }

    /**
     * True when [publicKey] is 1,216 bytes, its ML-KEM half passes the FIPS 203 modulus check
     * and its X25519 half is not a low-order point (gives a non-zero shared secret): the checks
     * a sender runs before trusting a key it will encapsulate to.
     */
    public fun isValidPublicKey(publicKey: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE) return false
        if (!MlKem768.isValidEncapsulationKey(publicKey.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE))) return false
        val probe = RandomInstance.bytes(32)
        val ss = X25519.dhUnchecked(probe, publicKey.copyOfRange(MlKem768.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE))
        var acc = 0
        for (b in ss) acc = acc or b.toInt()
        probe.fill(0)
        return acc != 0
    }

    /** Encapsulates a fresh shared secret to [publicKey]. */
    public fun encapsulate(publicKey: ByteArray): XWingEncapsulation {
        val eseed = RandomInstance.bytes(ENCAPSULATION_RANDOMNESS_SIZE)
        try {
            return encapsulate(publicKey, eseed)
        } finally {
            eseed.fill(0)
        }
    }

    /**
     * Encapsulation with the given 64-byte [randomness] (32 bytes for ML-KEM, then the X25519
     * ephemeral key), for test vectors and derandomized HPKE. Never reuse it.
     */
    public fun encapsulate(
        publicKey: ByteArray,
        randomness: ByteArray,
    ): XWingEncapsulation {
        require(publicKey.size == PUBLIC_KEY_SIZE) { "X-Wing public key must be 1216 bytes" }
        require(randomness.size == ENCAPSULATION_RANDOMNESS_SIZE) { "X-Wing randomness must be 64 bytes" }
        val pkM = publicKey.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE)
        val pkX = publicKey.copyOfRange(MlKem768.ENCAPSULATION_KEY_SIZE, PUBLIC_KEY_SIZE)
        val m = randomness.copyOfRange(0, 32)
        val ekX = randomness.copyOfRange(32, 64)
        val mlkem = MlKem768.encapsulate(pkM, m)
        val ctX = X25519.publicFromPrivate(ekX)
        val ssX = X25519.dhUnchecked(ekX, pkX)
        val ss = combiner(mlkem.sharedSecret, ssX, ctX, pkX)
        m.fill(0)
        ekX.fill(0)
        ssX.fill(0)
        mlkem.sharedSecret.fill(0)
        return XWingEncapsulation(ss, mlkem.ciphertext + ctX)
    }

    /** The shared secret [ciphertext] carries for [privateKey]. */
    public fun decapsulate(
        privateKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) { "X-Wing ciphertext must be 1120 bytes" }
        val e = expand(privateKey)
        val ctM = ciphertext.copyOfRange(0, MlKem768.CIPHERTEXT_SIZE)
        val ctX = ciphertext.copyOfRange(MlKem768.CIPHERTEXT_SIZE, CIPHERTEXT_SIZE)
        val ssM = MlKem768.decapsulate(e.mlkemDecapsulationKey, ctM)
        val ssX = X25519.dhUnchecked(e.x25519Private, ctX)
        val ss = combiner(ssM, ssX, ctX, e.x25519Public)
        e.wipe()
        ssM.fill(0)
        ssX.fill(0)
        return ss
    }

    private fun combiner(
        ssM: ByteArray,
        ssX: ByteArray,
        ctX: ByteArray,
        pkX: ByteArray,
    ): ByteArray {
        val input = ssM + ssX + ctX + pkX + LABEL
        val out = sha3256(input)
        input.fill(0)
        return out
    }
}

/** An X-Wing key pair: the 32-byte [privateKey] seed and its 1,216-byte [publicKey]. */
public class XWingKeyPair(
    public val privateKey: ByteArray,
    public val publicKey: ByteArray,
) {
    override fun toString(): String = "XWingKeyPair(privateKey=<secret>, publicKey=<${publicKey.size} bytes>)"
}

/** The result of an X-Wing encapsulation. */
public class XWingEncapsulation(
    public val sharedSecret: ByteArray,
    public val ciphertext: ByteArray,
) {
    override fun toString(): String = "XWingEncapsulation(ciphertext=<${ciphertext.size} bytes>, sharedSecret=<secret>)"
}
