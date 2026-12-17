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

import com.vitorpamplona.crypto.PlatformKey
import com.vitorpamplona.crypto.useOnce

/**
 * A platform's X25519 function, which [X25519] calls in place of its Kotlin ladder. Sizes are
 * already checked. Returns null when the platform cannot compute it (some reject a low-order
 * point instead of returning zeros), and the caller then runs the Kotlin ladder.
 */
internal interface X25519Backend {
    /** The 32-byte [privateKey] k, parsed. */
    fun privateKey(privateKey: ByteArray): PlatformKey?

    /** X25519(k, u) as RFC 7748 §5 defines it, the all-zero output included. */
    fun scalarMult(
        key: PlatformKey,
        publicKey: ByteArray,
    ): ByteArray?
}

/** [X25519Backend.scalarMult] with a key parsed for this call and destroyed afterwards. */
internal fun X25519Backend.scalarMult(
    privateKey: ByteArray,
    publicKey: ByteArray,
): ByteArray? = privateKey(privateKey).useOnce { scalarMult(it, publicKey) }

/** Android's X25519 (BoringSSL) where it is present and agrees; null runs the Kotlin ladder. */
internal expect val platformX25519: X25519Backend?
