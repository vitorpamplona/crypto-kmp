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

import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * A key a platform backend parsed once and can use again (a JCA `Key` on the JVM and Android),
 * opaque to common code. A backend made it from bytes the Kotlin code had already checked, so a
 * prepared key can hold one beside its own parsed form and skip the platform's parsing per call.
 */
internal interface PlatformKey {
    /** Wipes what the platform holds of a private key, where it can; a public key ignores it. */
    fun destroy() {}
}

/**
 * [block] with the key [make] gave, destroyed afterwards: how a byte-array call uses a platform
 * key it made for one call. Null, without calling [block], when [make] gave none.
 */
internal inline fun <T> PlatformKey?.useOnce(block: (PlatformKey) -> T?): T? {
    val key = this ?: return null
    try {
        return block(key)
    } finally {
        key.destroy()
    }
}

/**
 * Where a prepared key keeps its [PlatformKey]: made on first use by the backend in use and
 * reused while that backend stays the one in use (tests swap backends). A backend that would not
 * take the key is remembered too, so the Kotlin code runs without asking again. [clear] drops and
 * destroys the handle, which [get] makes again if asked; a wiped key asks no more.
 *
 * Exactly one handle is kept: when threads race to make the first one, the one installed first
 * wins and every other is destroyed before [get] returns, and a handle replaced by another
 * backend's is destroyed too, so a private key's copies never outlive the slot that made them.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class PlatformKeySlot {
    private class Entry(
        val backend: Any,
        val key: PlatformKey?,
    )

    private val entry = AtomicReference<Entry?>(null)

    /** [backend]'s key, made by [make] the first time; null when the backend would not take it. */
    fun get(
        backend: Any,
        make: () -> PlatformKey?,
    ): PlatformKey? {
        while (true) {
            val current = entry.load()
            if (current != null && current.backend === backend) return current.key
            val key = make()
            if (entry.compareAndSet(current, Entry(backend, key))) {
                // Another backend's handle (tests swap them): nobody asks for it again.
                current?.key?.destroy()
                return key
            }
            // Another thread installed one first: keep its key, destroy ours, read again.
            key?.destroy()
        }
    }

    /** Drops the handle and destroys it. */
    fun clear() {
        entry.exchange(null)?.key?.destroy()
    }
}
