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

import kotlin.concurrent.Volatile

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
 * Where a prepared key keeps its [PlatformKey]: made on first use by the backend in use and
 * reused while that backend stays the one in use (tests swap backends). A backend that would not
 * take the key is remembered too, so the Kotlin code runs without asking again. [clear] drops and
 * destroys the handle, which [get] makes again if asked; a wiped key asks no more.
 */
internal class PlatformKeySlot {
    private class Entry(
        val backend: Any,
        val key: PlatformKey?,
    )

    @Volatile
    private var entry: Entry? = null

    /** [backend]'s key, made by [make] the first time; null when the backend would not take it. */
    fun get(
        backend: Any,
        make: () -> PlatformKey?,
    ): PlatformKey? {
        val current = entry
        if (current != null && current.backend === backend) return current.key
        // Two threads may both make one; either is fine, and the other is left to the collector.
        val key = make()
        entry = Entry(backend, key)
        return key
    }

    /** Drops the handle and destroys it. */
    fun clear() {
        val current = entry
        entry = null
        current?.key?.destroy()
    }
}
