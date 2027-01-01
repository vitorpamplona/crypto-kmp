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
package com.vitorpamplona.crypto.kdf

import com.vitorpamplona.crypto.blake2.Blake2b
import com.vitorpamplona.crypto.mulHiUnsigned
import com.vitorpamplona.crypto.toUnsignedLong

/**
 * One Argon2id computation over its [memory] (RFC 9106 §3.2): [start] with H0, [pass] for each of
 * the [iterations], [finish], then [wipe]. [Argon2id] checks the parameters and drives it; the
 * tests stop after each pass to compare the memory with the RFC's.
 *
 * The [lanes] run one after the other. A slice's lanes don't read each other's blocks, so their
 * order doesn't change the result (§3.4).
 */
internal class Argon2idFill(
    memoryKiB: Int,
    private val iterations: Int,
    private val lanes: Int,
) {
    private val segmentLength = memoryKiB / (SLICES * lanes)
    private val laneLength = segmentLength * SLICES

    /** m', the memory size rounded down to four equal slices per lane. */
    val blocks = laneLength * lanes

    // Three more blocks for the password-independent addresses: zeros, their input and themselves.
    private val zeroBlock = blocks
    private val inputBlock = blocks + 1
    private val addressBlock = blocks + 2
    val memory = Argon2Memory(blocks + EXTRA_BLOCKS)

    /** The first two blocks of every lane, from the 64-byte [h0] (§3.2, steps 3 and 4). */
    fun start(h0: ByteArray) {
        val seed = h0.copyOf(h0.size + 8)
        val block = ByteArray(BLOCK_SIZE)
        try {
            for (lane in 0 until lanes) {
                writeIntLe(seed, h0.size + 4, lane)
                for (column in 0..1) {
                    writeIntLe(seed, h0.size, column)
                    variableHash(seed, block)
                    memory.load(lane * laneLength + column, block)
                }
            }
        } finally {
            seed.fill(0)
            block.fill(0)
        }
    }

    /** Fills or, after the first, overwrites the whole memory: pass number [pass], from 0 (steps 5 and 6). */
    fun pass(pass: Int) {
        for (slice in 0 until SLICES) {
            for (lane in 0 until lanes) fillSegment(pass, lane, slice)
        }
    }

    /** The tag: the lanes' last blocks XORed and hashed to [out]'s size (steps 7 and 8). */
    fun finish(out: ByteArray) {
        val last = laneLength - 1
        for (lane in 1 until lanes) memory.xor(last, lane * laneLength + last)
        val block = ByteArray(BLOCK_SIZE)
        try {
            memory.store(last, block)
            variableHash(block, out)
        } finally {
            block.fill(0)
        }
    }

    fun wipe() {
        memory.wipe()
    }

    private fun fillSegment(
        pass: Int,
        lane: Int,
        slice: Int,
    ) {
        // §3.4.1.3: Argon2i's addresses in the first half of the first pass, Argon2d's after it.
        val independent = pass == 0 && slice < SLICES / 2
        if (independent) startAddresses(lane, slice)
        // Blocks 0 and 1 of each lane came from H0.
        val first = if (pass == 0 && slice == 0) 2 else 0
        val laneStart = lane * laneLength
        for (i in first until segmentLength) {
            val column = slice * segmentLength + i
            val previous = laneStart + (if (column == 0) laneLength else column) - 1
            val word = i and (WORDS - 1)
            if (independent && (word == 0 || i == first)) nextAddresses(i / WORDS + 1)
            val from = if (independent) addressBlock else previous
            val at = if (independent) word else 0
            val reference = reference(pass, lane, slice, i, memory.low(from, at), memory.high(from, at))
            memory.compress(previous, reference, laneStart + column, accumulate = pass > 0)
        }
    }

    /** §3.4.1.2's Z for a segment; [nextAddresses] adds the counter. */
    private fun startAddresses(
        lane: Int,
        slice: Int,
    ) {
        // The pass number, word 0, and the words from 7 on stay 0.
        memory.set(inputBlock, 1, lane)
        memory.set(inputBlock, 2, slice)
        memory.set(inputBlock, 3, blocks)
        memory.set(inputBlock, 4, iterations)
        memory.set(inputBlock, 5, ARGON2ID)
    }

    private fun nextAddresses(counter: Int) {
        memory.set(inputBlock, 6, counter)
        memory.compress(zeroBlock, inputBlock, addressBlock, accumulate = false)
        memory.compress(zeroBlock, addressBlock, addressBlock, accumulate = false)
    }

    /** §3.4.2: the block that [j1] and [j2] pick for block [i] of the segment. */
    private fun reference(
        pass: Int,
        lane: Int,
        slice: Int,
        i: Int,
        j1: Int,
        j2: Int,
    ): Int {
        // The first slice has no other lane to read from yet.
        val refLane = if (lanes == 1 || (pass == 0 && slice == 0)) lane else (j2.toUnsignedLong() % lanes).toInt()
        // The blocks finished before this segment: all earlier slices, or three of them from the second pass on.
        val finished = if (pass == 0) slice * segmentLength else laneLength - segmentLength
        val window =
            when {
                refLane == lane -> finished + i - 1
                i == 0 -> finished - 1
                else -> finished
            }
        val x = mulHiUnsigned(j1, j1)
        val fromEnd = mulHiUnsigned(window, x)
        // The window starts at the oldest block still in use.
        val windowStart = if (pass == 0) 0 else (slice + 1) % SLICES * segmentLength
        return refLane * laneLength + (windowStart + window - 1 - fromEnd) % laneLength
    }

    companion object {
        const val VERSION = 0x13
        const val ARGON2ID = 2
        const val SLICES = 4
        const val EXTRA_BLOCKS = 3
        private const val BLOCK_SIZE = 1024
        private const val WORDS = 128
        private const val H0_SIZE = 64

        /** H0 (§3.2, step 1): every parameter and input, each input after its length. */
        fun initialHash(
            password: ByteArray,
            salt: ByteArray,
            memoryKiB: Int,
            iterations: Int,
            lanes: Int,
            outputLength: Int,
            secret: ByteArray,
            associatedData: ByteArray,
        ): ByteArray {
            val hash = Blake2b(H0_SIZE)
            hash.updateIntLe(lanes)
            hash.updateIntLe(outputLength)
            hash.updateIntLe(memoryKiB)
            hash.updateIntLe(iterations)
            hash.updateIntLe(VERSION)
            hash.updateIntLe(ARGON2ID)
            for (input in arrayOf(password, salt, secret, associatedData)) {
                hash.updateIntLe(input.size)
                hash.update(input)
            }
            return ByteArray(H0_SIZE).also { hash.digestInto(it) }
        }

        /** §3.3's H': [input] hashed to all of [out], whatever its size. */
        fun variableHash(
            input: ByteArray,
            out: ByteArray,
        ) {
            if (out.size <= Blake2b.MAX_DIGEST_SIZE) {
                val hash = Blake2b(out.size)
                hash.updateIntLe(out.size)
                hash.update(input)
                hash.digestInto(out)
                return
            }
            // A chain of 64-byte hashes, half of each going out, and the last one whole.
            val hash = Blake2b(Blake2b.MAX_DIGEST_SIZE)
            val v = ByteArray(Blake2b.MAX_DIGEST_SIZE)
            hash.updateIntLe(out.size)
            hash.update(input)
            hash.digestInto(v)
            v.copyInto(out, 0, 0, HALF)
            var written = HALF
            while (out.size - written > Blake2b.MAX_DIGEST_SIZE) {
                hash.update(v)
                hash.digestInto(v)
                v.copyInto(out, written, 0, HALF)
                written += HALF
            }
            val last = Blake2b(out.size - written)
            last.update(v)
            last.digestInto(out, written)
            v.fill(0)
        }

        private const val HALF = Blake2b.MAX_DIGEST_SIZE / 2

        private fun writeIntLe(
            out: ByteArray,
            offset: Int,
            value: Int,
        ) {
            for (i in 0 until 4) out[offset + i] = (value ushr (8 * i)).toByte()
        }
    }
}
