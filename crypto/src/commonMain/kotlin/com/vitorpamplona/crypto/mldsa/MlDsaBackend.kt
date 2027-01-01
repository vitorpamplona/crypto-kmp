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
 * A platform's ML-DSA for one parameter set, which [MlDsaCore] calls in place of the Kotlin code
 * for the pure FIPS 204 interface with an empty context, the only one JCA offers. Sizes are
 * already checked. Every method returns null when the platform cannot do it, and the caller then
 * runs the Kotlin code, which gives the same bytes and the same answers.
 */
internal interface MlDsaBackend {
    /** The [privateKey], parsed. */
    fun privateKey(privateKey: ByteArray): PlatformKey?

    /** The [publicKey], parsed. */
    fun publicKey(publicKey: ByteArray): PlatformKey?

    /** ML-DSA.Sign(sk, M, ctx = empty) with the 32 bytes [rnd] (all zero: deterministic). */
    fun sign(
        key: PlatformKey,
        message: ByteArray,
        rnd: ByteArray,
    ): ByteArray?

    /**
     * Whether [verify] should also take a parsed [MlDsaPublicKey]. The Kotlin code verifies
     * with such a key without expanding A, so a backend that expands A on every call (OpenJDK's)
     * is slower there and says false; the byte-array [MlDsaCore.verify] uses it either way.
     */
    val verifiesParsedKeys: Boolean get() = true

    /** ML-DSA.Verify(pk, M, sigma, ctx = empty) for a [signature] of the right size. */
    fun verify(
        key: PlatformKey,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean?
}

/**
 * [sign] with a key of [core]'s parameter set parsed for this call and destroyed afterwards; null
 * for one whose s1 or s2 is out of range, which JCA does not check and the Kotlin code rejects.
 */
internal fun MlDsaBackend.sign(
    core: MlDsaCore,
    privateKey: ByteArray,
    message: ByteArray,
    rnd: ByteArray,
): ByteArray? = if (core.etaInRange(privateKey)) privateKey(privateKey).useOnce { sign(it, message, rnd) } else null

internal fun MlDsaBackend.verify(
    publicKey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean? = publicKey(publicKey).useOnce { verify(it, message, signature) }

/** JCA's ML-DSA-44 on the JVM and Android where it is present, agrees and is faster; else null. */
internal expect val platformMlDsa44: MlDsaBackend?

/** [platformMlDsa44] if it verifies with parsed keys; null, without loading or checking it, where that is known not to. */
internal expect val platformMlDsa44ForParsedVerify: MlDsaBackend?

/** JCA's ML-DSA-87 on the same terms as [platformMlDsa44]. */
internal expect val platformMlDsa87: MlDsaBackend?

/** [platformMlDsa87] if it verifies with parsed keys; null, without loading or checking it, where that is known not to. */
internal expect val platformMlDsa87ForParsedVerify: MlDsaBackend?
