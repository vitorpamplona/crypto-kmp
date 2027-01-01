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
package com.vitorpamplona.crypto.mlkem

import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.useOnce

/**
 * A platform's ML-KEM for one parameter set, which [MlKemCore] (and X-Wing's ML-KEM half) calls
 * in place of the Kotlin code. Every input is already checked: sizes, FIPS 203's
 * encapsulation-key modulus check and decapsulation-key hash check. Every method returns null
 * when the platform cannot do it (an operation it lacks, a key it would not take, an exception),
 * and the caller then runs the Kotlin code, which gives the same bytes and the same exceptions.
 */
internal interface MlKemBackend {
    /** The [encapsulationKey], parsed. */
    fun encapsulationKey(encapsulationKey: ByteArray): PlatformKey?

    /** The [decapsulationKey], parsed. */
    fun decapsulationKey(decapsulationKey: ByteArray): PlatformKey?

    /** The decapsulation key the 64-byte [seed] d || z expands to (FIPS 203 KeyGen_internal). */
    fun decapsulationKeyFromSeed(seed: ByteArray): PlatformKey?

    /** The encapsulation key the 64-byte [seed] d || z expands to. */
    fun encapsulationKeyFromSeed(seed: ByteArray): ByteArray?

    /** ML-KEM.Encaps_internal(ek, m) with the 32-byte [randomness] m. */
    fun encapsulate(
        key: PlatformKey,
        randomness: ByteArray,
    ): MlKemEncapsulation?

    /** ML-KEM.Decaps of a [ciphertext], implicit rejection included. */
    fun decapsulate(
        key: PlatformKey,
        ciphertext: ByteArray,
    ): ByteArray?

    /**
     * Whether the backend runs FIPS 203's key checks itself and returns null for a key that fails
     * them: an encapsulation key with a coefficient at or above q (§7.2) and a decapsulation key
     * whose embedded H(ek) does not match (§7.3). The byte-array calls then hand it keys of the
     * right size unchecked, and the Kotlin code, which throws, answers when it returns null.
     */
    val checksKeys: Boolean get() = false

    /**
     * Whether calls with a parsed [MlKemPublicKey] or [MlKemSecretKey] go to the backend too. The
     * Kotlin code runs those without expanding A, so a backend that expands it on every call can
     * be no faster there, and then says false; the byte-array and seed calls use it either way.
     */
    val takesParsedKeys: Boolean get() = true
}

/** [encapsulate] with a key parsed for this call. Sizes are checked; §7.2 is, unless [MlKemBackend.checksKeys]. */
internal fun MlKemBackend.encapsulate(
    encapsulationKey: ByteArray,
    randomness: ByteArray,
): MlKemEncapsulation? = encapsulationKey(encapsulationKey).useOnce { encapsulate(it, randomness) }

/** [decapsulate] with a key parsed for this call and destroyed afterwards. */
internal fun MlKemBackend.decapsulate(
    decapsulationKey: ByteArray,
    ciphertext: ByteArray,
): ByteArray? = decapsulationKey(decapsulationKey).useOnce { decapsulate(it, ciphertext) }

/** JCA's ML-KEM-768 on the JVM where it is present, agrees and is faster; null runs Kotlin. */
internal expect val platformMlKem768: MlKemBackend?

/** JCA's ML-KEM-1024 on the same terms as [platformMlKem768]. */
internal expect val platformMlKem1024: MlKemBackend?

/** [platformMlKem1024] if it takes parsed keys; null, without loading or checking it, where that is known not to. */
internal expect val platformMlKem1024ForParsedKeys: MlKemBackend?
