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

/**
 * The backend [B] in use for one algorithm. [find] looks for it, loading and checking a provider's
 * code, which takes 0.1 s on a cold JVM: so it runs on the first use of [selected], not before.
 */
internal abstract class JcaSelection<B : Any> {
    private val found: B? by lazy { find() }

    private class Swapped<B>(
        val backend: B?,
    )

    @Volatile private var swapped: Swapped<B>? = null

    /** The backend in use; null runs the Kotlin code. Tests may swap it. */
    internal var selected: B?
        get() = swapped.let { if (it != null) it.backend else found }
        set(value) {
            swapped = Swapped(value)
        }

    /** The first candidate that is present, worth it, and passes its check; else null. */
    abstract fun find(): B?

    /** [selected], but null without looking for it where [useless] and no test swapped it. */
    protected fun selectedUnless(useless: Boolean): B? = if (useless && swapped == null) null else selected
}
