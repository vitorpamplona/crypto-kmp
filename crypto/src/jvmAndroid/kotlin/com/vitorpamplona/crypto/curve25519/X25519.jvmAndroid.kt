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

import com.vitorpamplona.crypto.JcaKey
import com.vitorpamplona.crypto.KotlinOnly
import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.detectOrNull
import com.vitorpamplona.crypto.hexBytes
import com.vitorpamplona.crypto.jcaOrNull
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Provider
import java.security.Security
import java.security.spec.EncodedKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

internal actual val platformX25519: X25519Backend?
    get() = if (KotlinOnly.isActive) null else JcaX25519.selected

/**
 * JCA's X25519 ("XDH") from one named [provider]. Keys go in as Conscrypt's "raw" encoded keys
 * (the 32 bytes, no DER to build or parse) where the provider takes them, else in RFC 8410's
 * PKCS#8 and X.509 encodings, which every provider parses (Android's XECPrivateKeySpec needs
 * API 33): [forProvider] picks the form once, and the check runs on the form picked. The public
 * key's top bit is cleared first, as RFC 7748 §5 says to ignore it; a u at or above p goes in as
 * is. Providers refuse a low-order point rather than return the all-zero secret, so that call
 * returns null and the Kotlin ladder answers (and [X25519.dh] rejects it).
 */
internal class JcaX25519 internal constructor(
    private val provider: Provider,
    /** True for Conscrypt's "raw" key specs, false for RFC 8410's DER. */
    internal val raw: Boolean,
) : X25519Backend {
    override fun privateKey(privateKey: ByteArray): PlatformKey? = jcaOrNull { importPrivate(privateKey) }

    override fun scalarMult(
        key: PlatformKey,
        publicKey: ByteArray,
    ): ByteArray? = jcaOrNull { agree(key, publicKey) }

    private fun importPrivate(k: ByteArray): JcaKey {
        val factory = KeyFactory.getInstance("XDH", provider)
        // The spec keeps its own copy of the bytes it is given; ours is wiped.
        if (raw) return JcaKey(factory.generatePrivate(RawKeySpec(k)))
        val der = PKCS8 + k
        try {
            return JcaKey(factory.generatePrivate(PKCS8EncodedKeySpec(der)))
        } finally {
            der.fill(0)
        }
    }

    private fun agree(
        key: PlatformKey,
        publicKey: ByteArray,
    ): ByteArray? {
        val private = (key as? JcaKey)?.key as? PrivateKey ?: return null
        val u = if (raw) publicKey.copyOf() else X509 + publicKey
        u[u.size - 1] = (u[u.size - 1].toInt() and 0x7f).toByte()
        val public = KeyFactory.getInstance("XDH", provider).generatePublic(if (raw) RawKeySpec(u) else X509EncodedKeySpec(u))
        val agreement = KeyAgreement.getInstance("XDH", provider)
        agreement.init(private)
        agreement.doPhase(public, true)
        return agreement.generateSecret().takeIf { it.size == 32 }
    }

    /** Conscrypt's "raw" encoded key: the 32 bytes of an X25519 key as they are. */
    private class RawKeySpec(
        bytes: ByteArray,
    ) : EncodedKeySpec(bytes) {
        override fun getFormat(): String = "raw"
    }

    /**
     * Whether the provider's X25519 matches the Kotlin ladder on RFC 7748 §5.2's vector, a u with
     * the top bit set, a non-canonical u (p + 9, which is 9) and u = 9 under three scalars, each
     * through a parsed private key as every call makes one: checked once. The expected answers
     * are the ladder's, kept in [CHECK_RFC_U] and [CHECK_NINE] (a test recomputes them), so the
     * check runs no Kotlin ladder on first use. A provider that refuses a non-canonical u
     * (returns null) still passes, since such a call falls back to the Kotlin ladder.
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
        val nine = ByteArray(32).also { it[0] = 9 }
        for ((u, answers) in listOf(rfcU to CHECK_RFC_U, topBit to CHECK_RFC_U, nonCanonical to CHECK_NINE, nine to CHECK_NINE)) {
            for (seed in 1..3) {
                val got = scalarMult(checkScalar(seed), u)
                if (got != null && !got.contentEquals(hexBytes(answers[seed - 1]))) return false
                if (got == null && u !== nonCanonical) return false
            }
        }
        return true
    }

    companion object {
        // RFC 8410: PKCS#8 and SubjectPublicKeyInfo for id-X25519 (1.3.101.110).
        private val PKCS8 = hexBytes("302e020100300506032b656e04220420")
        private val X509 = hexBytes("302a300506032b656e032100")

        /** The check's scalar for [seed] 1, 2 and 3. */
        internal fun checkScalar(seed: Int): ByteArray = ByteArray(32) { (it * seed + 17 * seed).toByte() }

        /** The Kotlin ladder's X25519([checkScalar], RFC 7748 §5.2's u) for seeds 1, 2 and 3. */
        internal val CHECK_RFC_U =
            listOf(
                "d24a9b8412fd100aa60657c72dc8e6972589d0dcd3e4027de15819d1ae980245",
                "1534700b8e076473dc72e2eab031a6ff95d558084e184c39daa8d557b54fbc33",
                "538ca19e26524232f4ef3e60b092f577554bd9702f31df975b69d1eaec76a766",
            )

        /** The Kotlin ladder's X25519([checkScalar], 9) for seeds 1, 2 and 3. */
        internal val CHECK_NINE =
            listOf(
                "4d27bcee3135c4944b28d27dd809b07be10c35160d20131caa7e85575498d07c",
                "8dfde4220e2dafa714ef20f113246f9131cb09bcbfb6ad0d0ddd4d6af6e5197f",
                "25cf9a27ac3ffc63d900dd37038f2553f4a2847d8c7fcdef2009e20d590fa130",
            )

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
        fun find(): JcaX25519? = detectOrNull { CANDIDATES.firstNotNullOfOrNull { name -> Security.getProvider(name)?.let { forProvider(it) } } }

        /**
         * [provider]'s X25519 if it agrees with the Kotlin ladder, else null: with raw keys where
         * the provider takes them and agrees that way, else with DER ones.
         */
        fun forProvider(provider: Provider): JcaX25519? =
            detectOrNull {
                JcaX25519(provider, raw = true).takeIf { it.agreesWithKotlin() }
                    ?: JcaX25519(provider, raw = false).takeIf { it.agreesWithKotlin() }
            }
    }
}
