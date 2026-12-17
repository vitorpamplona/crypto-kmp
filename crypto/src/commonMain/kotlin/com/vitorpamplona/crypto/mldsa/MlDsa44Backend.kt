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
package com.vitorpamplona.crypto.mldsa

import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.useOnce

/**
 * A platform's ML-DSA-44, which [MlDsa44] calls in place of the Kotlin code for the pure FIPS 204
 * interface with an empty context, the only one JCA offers. Sizes are already checked. Every
 * method returns null when the platform cannot do it, and the caller then runs the Kotlin code,
 * which gives the same bytes and the same answers.
 */
internal interface MlDsa44Backend {
    /** The 2,560-byte [privateKey], parsed. */
    fun privateKey(privateKey: ByteArray): PlatformKey?

    /** The 1,312-byte [publicKey], parsed. */
    fun publicKey(publicKey: ByteArray): PlatformKey?

    /** ML-DSA.Sign(sk, M, ctx = empty) with the 32 bytes [rnd] (all zero: deterministic). */
    fun sign(
        key: PlatformKey,
        message: ByteArray,
        rnd: ByteArray,
    ): ByteArray?

    /**
     * Whether [verify] should also take a parsed [MlDsa44.PublicKey]. The Kotlin code verifies
     * with such a key without expanding A, so a backend that expands A on every call (OpenJDK's)
     * is slower there and says false; the byte-array [MlDsa44.verify] uses it either way.
     */
    val verifiesParsedKeys: Boolean get() = true

    /** ML-DSA.Verify(pk, M, sigma, ctx = empty) for a 2,420-byte [signature]. */
    fun verify(
        key: PlatformKey,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean?
}

/**
 * [sign] with a key parsed for this call and destroyed afterwards. Null for a [privateKey] whose
 * s1 or s2 is out of range, which only the Kotlin code rejects.
 */
internal fun MlDsa44Backend.sign(
    privateKey: ByteArray,
    message: ByteArray,
    rnd: ByteArray,
): ByteArray? = if (!etaInRange(privateKey)) null else privateKey(privateKey).useOnce { sign(it, message, rnd) }

/**
 * Whether every s1 and s2 coefficient of a 2,560-byte [privateKey] decodes to [-eta, eta], the
 * check [MlDsa44.sign] makes ("malformed ML-DSA-44 private key") and JCA does not (FIPS 204 leaves
 * malformed keys to the implementation). Branch-free over the secret coefficients, like it.
 */
internal fun etaInRange(privateKey: ByteArray): Boolean {
    val p = IntArray(MlDsaPoly.N)
    var bad = 0
    // s1 then s2: eight polynomials of 96 bytes from offset 128, three bits per coefficient.
    for (i in 0 until 8) {
        MlDsaPoly.unpackBits(p, privateKey, 128 + i * 96, 3)
        for (c in p) bad = bad or ((4 - c) ushr 31)
    }
    p.fill(0)
    return bad == 0
}

internal fun MlDsa44Backend.verify(
    publicKey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean? = publicKey(publicKey).useOnce { verify(it, message, signature) }

/** JCA's ML-DSA-44 on the JVM and Android where it is present, agrees and is faster; else null. */
internal expect val platformMlDsa44: MlDsa44Backend?
