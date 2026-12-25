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

import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** A [PlatformKeySlot] keeps one key per backend and destroys every other it was handed. */
class PlatformKeySlotTest {
    private class Recorded : PlatformKey {
        @Volatile var destroyed = false

        override fun destroy() {
            destroyed = true
        }
    }

    @Test
    fun racingThreadsKeepOneKeyAndDestroyTheRest() {
        repeat(20) { round ->
            val slot = PlatformKeySlot()
            val backend = Any()
            val threads = 8
            val made = Collections.synchronizedList(mutableListOf<Recorded>())
            // Every thread makes its key before any installs one: the race the slot must settle.
            val allMaking = CountDownLatch(threads)
            val pool = Executors.newFixedThreadPool(threads)
            val got =
                (1..threads)
                    .map {
                        pool.submit<PlatformKey?> {
                            slot.get(backend) {
                                allMaking.countDown()
                                allMaking.await(10, TimeUnit.SECONDS)
                                Recorded().also { made += it }
                            }
                        }
                    }.map { it.get(30, TimeUnit.SECONDS) }
            pool.shutdown()
            assertEquals(threads, made.size, "round $round")
            // Every caller got the one key kept, and every other key made is destroyed.
            val kept = got.first()
            for (key in got) assertSame(kept, key, "round $round")
            assertEquals(threads - 1, made.count { it.destroyed }, "round $round")
            assertFalse((kept as Recorded).destroyed, "round $round")
            assertSame(kept, slot.get(backend) { error("made again") })
            slot.clear()
            assertTrue(made.all { it.destroyed }, "round $round: none undestroyed after clear()")
        }
    }

    @Test
    fun anotherBackendsKeyReplacesAndDestroysTheOld() {
        val slot = PlatformKeySlot()
        val first = Recorded()
        val second = Recorded()
        val makes = AtomicInteger()
        assertSame(first, slot.get("a") { makes.incrementAndGet().let { first } })
        assertSame(first, slot.get("a") { error("made again") })
        assertSame(second, slot.get("b") { makes.incrementAndGet().let { second } })
        assertTrue(first.destroyed)
        assertFalse(second.destroyed)
        assertEquals(2, makes.get())
        slot.clear()
        assertTrue(second.destroyed)
    }

    @Test
    fun aBackendThatTookNoKeyIsRemembered() {
        val slot = PlatformKeySlot()
        var makes = 0
        repeat(3) { assertEquals(null, slot.get("a") { makes++.let { null } }) }
        assertEquals(1, makes)
        // Made again after clear().
        val key = Recorded()
        slot.clear()
        assertSame(key, slot.get("a") { key })
    }

    @Test
    fun useOnceDestroysTheKeyItWasGiven() {
        val key = Recorded()
        assertEquals(7, key.useOnce { 7 })
        assertTrue(key.destroyed)
        val thrown = Recorded()
        val _ = runCatching { thrown.useOnce<Int> { error("boom") } }
        assertTrue(thrown.destroyed)
        assertEquals(null, (null as PlatformKey?).useOnce { error("not called") })
    }
}
