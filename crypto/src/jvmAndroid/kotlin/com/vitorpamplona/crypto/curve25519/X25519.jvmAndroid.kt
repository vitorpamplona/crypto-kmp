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
package com.vitorpamplona.crypto.curve25519

import com.vitorpamplona.crypto.KotlinOnly
import com.vitorpamplona.crypto.detectOrNull
import com.vitorpamplona.crypto.hexBytes
import com.vitorpamplona.crypto.jcaOrNull
import java.security.KeyFactory
import java.security.Provider
import java.security.Security
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

internal actual val platformX25519: X25519Backend?
    get() = if (KotlinOnly.isActive) null else JcaX25519.selected

/**
 * JCA's X25519 ("XDH") from one named [provider], with keys in RFC 8410's PKCS#8 and X.509
 * encodings, which every provider parses (Android's XECPrivateKeySpec needs API 33). The public
 * key's top bit is cleared first, as RFC 7748 §5 says to ignore it; a u at or above p goes in as
 * is. Providers refuse a low-order point rather than return the all-zero secret, so that call
 * returns null and the Kotlin ladder answers (and [X25519.dh] rejects it).
 */
internal class JcaX25519(
    private val provider: Provider,
) : X25519Backend {
    override fun scalarMult(
        privateKey: ByteArray,
        publicKey: ByteArray,
    ): ByteArray? =
        jcaOrNull {
            val factory = KeyFactory.getInstance("XDH", provider)
            val der = PKCS8 + privateKey
            val private =
                try {
                    factory.generatePrivate(PKCS8EncodedKeySpec(der))
                } finally {
                    der.fill(0)
                }
            val u = X509 + publicKey
            u[u.size - 1] = (u[u.size - 1].toInt() and 0x7f).toByte()
            val agreement = KeyAgreement.getInstance("XDH", provider)
            agreement.init(private)
            agreement.doPhase(factory.generatePublic(X509EncodedKeySpec(u)), true)
            agreement.generateSecret().takeIf { it.size == 32 }
        }

    /**
     * Whether the provider's X25519 matches the Kotlin ladder on RFC 7748 §5.2's vector, a u with
     * the top bit set, a non-canonical u (p + 9, which is 9) and a few more: checked once.
     * A provider that refuses a non-canonical u (returns null) still passes, since such a call
     * falls back to the Kotlin ladder.
     */
    private fun agreesWithKotlin(): Boolean {
        val rfcScalar = hexBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val rfcU = hexBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        val rfcOut = hexBytes("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        if (scalarMult(rfcScalar, rfcU)?.contentEquals(rfcOut) != true) return false
        val topBit = rfcU.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() }
        // p + 9 = 2^255 - 10, little-endian: 0xf6, then 0xff, the top byte 0x7f.
        val nonCanonical =
            ByteArray(32) { 0xff.toByte() }.also {
                it[0] = 0xf6.toByte()
                it[31] = 0x7f
            }
        for (u in listOf(rfcU, topBit, nonCanonical, ByteArray(32).also { it[0] = 9 })) {
            for (seed in 1..3) {
                val k = ByteArray(32) { (it * seed + 17 * seed).toByte() }
                val expected = KotlinOnly.run { X25519.dhUnchecked(k, u) }
                val got = scalarMult(k, u)
                if (got != null && !got.contentEquals(expected)) return false
                if (got == null && u !== nonCanonical) return false
            }
        }
        return true
    }

    companion object {
        // RFC 8410: PKCS#8 and SubjectPublicKeyInfo for id-X25519 (1.3.101.110).
        private val PKCS8 = hexBytes("302e020100300506032b656e04220420")
        private val X509 = hexBytes("302a300506032b656e032100")

        /**
         * The providers worth calling: Android's platform Conscrypt (BoringSSL in C), on the
         * versions whose Conscrypt has XDH, and a bundled Conscrypt. Not OpenJDK's SunEC, whose
         * X25519 is pure Java and slower than the Kotlin ladder: 1.3x in BENCHMARKS.md's JDK 21
         * run, and 1.4-1.5x on JDK 17, 21 and 25 in a rougher timing loop.
         */
        private val CANDIDATES = listOf("AndroidOpenSSL", "Conscrypt")

        /** The backend in use; null runs the Kotlin ladder. Tests may swap it. */
        @Volatile
        internal var selected: X25519Backend? = null

        init {
            selected = find()
        }

        /** The first candidate that is present and passes [agreesWithKotlin]; else null. */
        fun find(): JcaX25519? = CANDIDATES.firstNotNullOfOrNull { name -> Security.getProvider(name)?.let { forProvider(it) } }

        /** [provider]'s X25519 if it agrees with the Kotlin ladder, else null. */
        fun forProvider(provider: Provider): JcaX25519? = detectOrNull { JcaX25519(provider).takeIf { it.agreesWithKotlin() } }
    }
}
