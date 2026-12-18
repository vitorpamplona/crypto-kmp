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

import java.security.Key
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.SecureRandomSpi
import javax.security.auth.Destroyable

/*
 * What the JCA backends of ML-KEM, ML-DSA and X25519 share. Each backend is found once, on first
 * use: a named provider (never whichever is registered first), on a platform where it was
 * measured faster than the Kotlin code, whose output for fixed inputs matches the Kotlin code's
 * byte for byte. An operation that fails that check, and any call that throws, runs the Kotlin
 * code instead. Side channels are then the platform's business, as for AES-GCM and SHA-2 here:
 * OpenJDK's ML-KEM and ML-DSA (Java, selecting ML-KEM's implicit-rejection key by mask as the
 * Kotlin code does) and BoringSSL's X25519 and ML-DSA (C) are the vendors' own implementations.
 */

/** A JCA key as a [PlatformKey]. */
internal class JcaKey(
    val key: Key,
) : PlatformKey {
    override fun destroy() {
        if (key is PrivateKey) destroyQuietly(key)
    }
}

/**
 * A [SecureRandom] that hands out [bytes] once and no more: how a caller's ML-KEM m or ML-DSA rnd
 * reaches JCA, whose KEM and Signature draw them from the SecureRandom they are given. Asking for
 * more than [bytes] throws, and [allUsed] tells whether the provider took all of it; a result
 * that did not is discarded. It keeps [bytes] by reference, so the caller's wipe reaches it.
 */
internal class GivenBytes private constructor(
    private val spi: Spi,
) : SecureRandom(spi, null) {
    constructor(bytes: ByteArray) : this(Spi(bytes))

    val allUsed: Boolean get() = spi.position == spi.bytes.size

    private class Spi(
        val bytes: ByteArray,
    ) : SecureRandomSpi() {
        var position = 0

        override fun engineSetSeed(seed: ByteArray): Unit = throw UnsupportedOperationException("fixed bytes take no seed")

        override fun engineNextBytes(out: ByteArray) {
            check(position + out.size <= bytes.size) { "asked for more than the given bytes" }
            bytes.copyInto(out, 0, position, position + out.size)
            position += out.size
        }

        override fun engineGenerateSeed(numBytes: Int): ByteArray = throw UnsupportedOperationException("fixed bytes make no seed")
    }
}

/**
 * The running Java's feature version (17, 21, 25), from java.specification.version, which Android
 * reports as 0.9: 0 there and on anything unparsable.
 */
internal val javaFeatureVersion: Int =
    System
        .getProperty("java.specification.version")
        ?.substringBefore('.')
        ?.toIntOrNull()
        ?.takeIf { it >= 9 }
        ?: 0

/** [block]'s result, or null when the provider threw: the caller then runs the Kotlin code. */
internal inline fun <T> jcaOrNull(block: () -> T): T? =
    try {
        block()
    } catch (e: Exception) {
        // GeneralSecurityException, a provider's RuntimeException, a reflective call's
        // InvocationTargetException: none is the caller's error, so Kotlin answers instead.
        null
    }

/**
 * [block]'s result, or null when the platform lacks a class or method it needs, or throws anything
 * at all: how a backend is found and checked. An Error is caught too (a StackOverflowError or an
 * OutOfMemoryError while a provider loads), so that a failed check leaves the Kotlin code in use
 * rather than the backend's class failing to initialize, which would make every later call throw
 * NoClassDefFoundError.
 */
internal inline fun <T> detectOrNull(block: () -> T): T? =
    try {
        block()
    } catch (e: Throwable) {
        null
    }

/**
 * Whether this thread runs the Kotlin code alone: [run] turns the ML-KEM, ML-DSA and X25519 JCA
 * backends off for its block, so their checks compare against the Kotlin code, and tests run the
 * shared vectors through either.
 */
internal object KotlinOnly {
    private val active = ThreadLocal<Boolean>()

    val isActive: Boolean get() = active.get() == true

    fun <T> run(block: () -> T): T {
        val previous = active.get()
        active.set(true)
        try {
            return block()
        } finally {
            if (previous == null) active.remove() else active.set(previous)
        }
    }
}

/**
 * Wipes a JCA private or secret key where the provider can (JDK 24+'s private keys, Conscrypt's
 * X25519 ones); others throw, ignored.
 */
internal fun destroyQuietly(key: Destroyable) {
    try {
        key.destroy()
    } catch (e: Exception) {
        // DestroyFailedException: its bytes stay until the key is collected.
    } catch (e: LinkageError) {
        // A platform without Destroyable keys: the same.
    }
}

/** A hex constant's bytes. */
internal fun hexBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
