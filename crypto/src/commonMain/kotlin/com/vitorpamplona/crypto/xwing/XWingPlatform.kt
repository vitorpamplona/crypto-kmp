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
import com.vitorpamplona.crypto.mlkem.platformMlKem768
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.useOnce

/**
 * X-Wing's key expansion and decapsulation with its ML-KEM half on the platform's ML-KEM
 * ([platformMlKem768]), which takes the 64-byte ML-KEM seed as it is (a PKCS#8 seed key) and
 * expands it itself. The X25519 half is [X25519]'s. Each function returns null when there is no
 * platform ML-KEM, the platform cannot do it or the input has the wrong size, and [XWing] then
 * runs its Kotlin code, which gives the same bytes and throws the same exceptions.
 * (Encapsulation needs nothing here: [MlKem768.encapsulate] already calls the platform.)
 */
internal object XWingPlatform {
    /** The 1,216-byte public key of [privateKey]. */
    fun publicKey(privateKey: ByteArray): ByteArray? {
        val backend = platformMlKem768 ?: return null
        if (privateKey.size != XWing.PRIVATE_KEY_SIZE) return null
        val seed = ByteArray(MlKem768.SEED_SIZE)
        val skX = ByteArray(32)
        try {
            expand(privateKey, seed, skX)
            val pkM = backend.encapsulationKeyFromSeed(seed) ?: return null
            return pkM + X25519.publicFromPrivate(skX)
        } finally {
            seed.fill(0)
            skX.fill(0)
        }
    }

    /** The shared secret a 1,120-byte [ciphertext] carries for [privateKey]. */
    fun decapsulate(
        privateKey: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? {
        val backend = platformMlKem768 ?: return null
        if (privateKey.size != XWing.PRIVATE_KEY_SIZE || ciphertext.size != XWing.CIPHERTEXT_SIZE) return null
        val seed = ByteArray(MlKem768.SEED_SIZE)
        val skX = ByteArray(32)
        var ssM: ByteArray? = null
        var ssX = ByteArray(0)
        try {
            expand(privateKey, seed, skX)
            // The provider's key, made for this call, is destroyed with the seed it came from.
            ssM = backend.decapsulationKeyFromSeed(seed).useOnce { backend.decapsulate(it, ciphertext.copyOfRange(0, MlKem768.CIPHERTEXT_SIZE)) } ?: return null
            val ctX = ciphertext.copyOfRange(MlKem768.CIPHERTEXT_SIZE, XWing.CIPHERTEXT_SIZE)
            ssX = X25519.dhUnchecked(skX, ctX)
            return XWing.combiner(ssM, ssX, ctX, X25519.publicFromPrivate(skX))
        } finally {
            seed.fill(0)
            skX.fill(0)
            ssM?.fill(0)
            ssX.fill(0)
        }
    }

    /** SHAKE256(sk, 96) = ML-KEM seed || X25519 key, as XWing's expand; the sponge is wiped. */
    private fun expand(
        privateKey: ByteArray,
        seed: ByteArray,
        skX: ByteArray,
    ) {
        val shake = Shake.shake256()
        try {
            shake.update(privateKey).squeeze(seed)
            shake.squeeze(skX)
        } finally {
            shake.reset()
        }
    }
}
