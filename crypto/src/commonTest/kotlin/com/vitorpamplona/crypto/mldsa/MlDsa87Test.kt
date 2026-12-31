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

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.pqvectors.ACVP_MLDSA87_KEYGEN
import com.vitorpamplona.crypto.pqvectors.ACVP_MLDSA87_SIGGEN
import com.vitorpamplona.crypto.pqvectors.ACVP_MLDSA87_SIGVER
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLDSA87_NOSEED_KEYS
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLDSA87_SIGN_NOSEED
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLDSA87_SIGN_SEED
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLDSA87_VERIFY
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLDSA87_VERIFY_KEYS
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.toHexKey
import kotlin.math.abs
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * ML-DSA-87 (FIPS 204, pure) against NIST's ACVP vectors (key generation, deterministic and
 * hedged signing through the external, internal and external-mu interfaces, verification)
 * and Project Wycheproof's (boundary conditions, invalid hint encodings, infinity-norm
 * violations, malformed keys and wrong lengths).
 */
class MlDsa87Test {
    private fun matches(
        expected: String,
        bytes: ByteArray,
    ): Boolean = if (expected.startsWith("#")) expected.substring(1) == sha256(bytes).toHexKey() else expected == bytes.toHexKey()

    private fun messagePrime(
        message: ByteArray,
        context: ByteArray,
    ) = byteArrayOf(0, context.size.toByte()) + context + message

    @Test
    fun acvpKeyGen() {
        for (row in ACVP_MLDSA87_KEYGEN) {
            val (tc, seed, pk, sk) = row.split("|")
            val pair = MlDsa87.keyPairFromSeed(seed.hexToByteArray())
            assertTrue(matches(pk, pair.publicKey), "keyGen $tc pk")
            assertTrue(matches(sk, pair.privateKey), "keyGen $tc sk")
        }
    }

    @Test
    fun acvpSigGen() {
        for (row in ACVP_MLDSA87_SIGGEN) {
            val p = row.split("|")
            val (tc, kind, skHex, messageHex) = p
            val sk = skHex.hexToByteArray()
            val message = messageHex.hexToByteArray()
            val context = p[4].hexToByteArray()
            val rnd = p[5].hexToByteArray()
            val signature =
                when (kind) {
                    "ext" -> MlDsa87.core.signInternal(sk, messagePrime(message, context), rnd)
                    "int" -> MlDsa87.core.signInternal(sk, message, rnd)
                    "mu" -> MlDsa87.core.signMu(sk, message, rnd)
                    else -> fail("unknown interface $kind")
                }
            assertTrue(matches(p[6], signature), "sigGen $tc ($kind)")
            if (kind == "ext" && rnd.all { it.toInt() == 0 }) {
                assertContentEquals(signature, MlDsa87.sign(sk, message, context, deterministic = true), "sigGen $tc public API")
            }
        }
    }

    @Test
    fun acvpSigVer() {
        for (row in ACVP_MLDSA87_SIGVER) {
            val p = row.split("|")
            val (tc, kind, passed, pkHex) = p
            val pk = pkHex.hexToByteArray()
            val message = p[4].hexToByteArray()
            val signature = p[6].hexToByteArray()
            val ok =
                when (kind) {
                    "ext" -> MlDsa87.verify(pk, message, signature, p[5].hexToByteArray())
                    "int" -> MlDsa87.core.verifyInternal(pk, message, signature)
                    "mu" -> MlDsa87.core.verifyMu(pk, message, signature)
                    else -> fail("unknown interface $kind")
                }
            assertEquals(passed == "true", ok, "sigVer $tc ($kind)")
        }
    }

    /** One Wycheproof signing row against [keyPair] (null when the key itself was rejected). */
    private fun checkSign(
        p: List<String>,
        keyPair: () -> Pair<ByteArray, ByteArray>,
    ) {
        val (tc, result, flags) = p
        val msg = p[4]
        val mu = p[5]
        val ctx = p[6].hexToByteArray()
        val expected = p[7]
        val signature =
            try {
                val (sk, _) = keyPair()
                if (msg.isEmpty() && mu.isNotEmpty()) {
                    MlDsa87.core.signMu(sk, mu.hexToByteArray(), ByteArray(32))
                } else {
                    MlDsa87.sign(sk, msg.hexToByteArray(), ctx, deterministic = true)
                }
            } catch (e: IllegalArgumentException) {
                null
            }
        when {
            result != "valid" -> {
                assertEquals(null, signature, "tc $tc ($flags) must be rejected")
            }

            "Randomized" in flags -> {
                // The expected signature was hedged; it must verify, and so must ours.
                val pk = keyPair().second
                assertTrue(MlDsa87.verify(pk, msg.hexToByteArray(), expected.hexToByteArray(), ctx), "tc $tc expected verifies")
                assertTrue(signature != null && MlDsa87.verify(pk, msg.hexToByteArray(), signature, ctx), "tc $tc ours verifies")
            }

            else -> {
                assertTrue(signature != null && matches(expected, signature), "tc $tc ($flags)")
            }
        }
    }

    @Test
    fun wycheproofSignFromSeed() {
        for (row in WYCHEPROOF_MLDSA87_SIGN_SEED) {
            val p = row.split("|")
            checkSign(p) { MlDsa87.keyPairFromSeed(p[3].hexToByteArray()).let { it.privateKey to it.publicKey } }
        }
    }

    @Test
    fun wycheproofSignFromExpandedKey() {
        for (row in WYCHEPROOF_MLDSA87_SIGN_NOSEED) {
            val p = row.split("|")
            val (sk, pk) = WYCHEPROOF_MLDSA87_NOSEED_KEYS[p[3].toInt()].split("|")
            checkSign(p) { sk.hexToByteArray() to pk.hexToByteArray() }
        }
    }

    @Test
    fun wycheproofVerify() {
        for (row in WYCHEPROOF_MLDSA87_VERIFY) {
            val p = row.split("|")
            val (tc, result, flags, index) = p
            val pk = WYCHEPROOF_MLDSA87_VERIFY_KEYS[index.toInt()].hexToByteArray()
            val msg = p[4]
            val mu = p[5]
            val sig = p[7].hexToByteArray()
            val ok =
                if (msg.isEmpty() && mu.isNotEmpty()) {
                    MlDsa87.core.verifyMu(pk, mu.hexToByteArray(), sig)
                } else {
                    MlDsa87.verify(pk, msg.hexToByteArray(), sig, p[6].hexToByteArray())
                }
            assertEquals(result == "valid", ok, "tc $tc ($flags)")
        }
    }

    /** ACVP and Wycheproof through the parsed keys: the same signatures, verdicts and rejections as the byte-array calls. */
    @Test
    fun parsedKeysOnEveryVector() {
        for (row in ACVP_MLDSA87_SIGGEN) {
            val p = row.split("|")
            val (tc, kind, skHex, messageHex) = p
            val sk = MlDsa87.PrivateKey.fromBytes(skHex.hexToByteArray())
            assertEquals(skHex, sk.toByteArray().toHexKey(), "sigGen $tc encoding")
            val message = messageHex.hexToByteArray()
            val context = p[4].hexToByteArray()
            val rnd = p[5].hexToByteArray()
            val signature =
                when (kind) {
                    "ext" -> MlDsa87.core.signInternal(sk.key, messagePrime(message, context), rnd)
                    "int" -> MlDsa87.core.signInternal(sk.key, message, rnd)
                    "mu" -> MlDsa87.core.signMu(sk.key, message, rnd)
                    else -> fail("unknown interface $kind")
                }
            assertTrue(matches(p[6], signature), "sigGen $tc ($kind)")
            if (kind == "ext" && rnd.all { it.toInt() == 0 }) {
                assertContentEquals(signature, MlDsa87.sign(sk, message, context, deterministic = true), "sigGen $tc public API")
            }
        }
        for (row in ACVP_MLDSA87_SIGVER) {
            val p = row.split("|")
            val (tc, kind, passed, pkHex) = p
            val pk = MlDsa87.PublicKey.fromBytes(pkHex.hexToByteArray())
            val message = p[4].hexToByteArray()
            val signature = p[6].hexToByteArray()
            val ok =
                when (kind) {
                    "ext" -> MlDsa87.verify(pk, message, signature, p[5].hexToByteArray())
                    "int" -> MlDsa87.core.verifyInternal(pk.key, message, signature)
                    "mu" -> MlDsa87.core.verifyMu(pk.key, message, signature)
                    else -> fail("unknown interface $kind")
                }
            assertEquals(passed == "true", ok, "sigVer $tc ($kind)")
        }
        for (row in WYCHEPROOF_MLDSA87_SIGN_NOSEED) {
            val p = row.split("|")
            val (tc, _, flags) = p
            val skHex = WYCHEPROOF_MLDSA87_NOSEED_KEYS[p[3].toInt()].split("|")[0]
            val parsed =
                try {
                    MlDsa87.PrivateKey.fromBytes(skHex.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            val bytes = signOrNull { MlDsa87.sign(skHex.hexToByteArray(), p[4].hexToByteArray(), p[6].hexToByteArray(), deterministic = true) }
            if (parsed == null) {
                assertEquals(null, bytes, "tc $tc ($flags): the key fails to parse, so the byte call must reject it")
            } else if (p[4].isNotEmpty() || p[5].isEmpty()) {
                val ours = signOrNull { MlDsa87.sign(parsed, p[4].hexToByteArray(), p[6].hexToByteArray(), deterministic = true) }
                assertEquals(bytes?.toHexKey(), ours?.toHexKey(), "tc $tc ($flags)")
            }
        }
        for (row in WYCHEPROOF_MLDSA87_VERIFY) {
            val p = row.split("|")
            val (tc, result, flags, index) = p
            val pkBytes = WYCHEPROOF_MLDSA87_VERIFY_KEYS[index.toInt()].hexToByteArray()
            val pk =
                try {
                    MlDsa87.PublicKey.fromBytes(pkBytes)
                } catch (e: IllegalArgumentException) {
                    assertEquals(false, pkBytes.size == MlDsa87.PUBLIC_KEY_SIZE, "tc $tc only a wrong length fails to parse")
                    assertEquals("invalid", result, "tc $tc ($flags)")
                    continue
                }
            val msg = p[4]
            val mu = p[5]
            val sig = p[7].hexToByteArray()
            val ok =
                if (msg.isEmpty() && mu.isNotEmpty()) {
                    MlDsa87.core.verifyMu(pk.key, mu.hexToByteArray(), sig)
                } else {
                    MlDsa87.verify(pk, msg.hexToByteArray(), sig, p[6].hexToByteArray())
                }
            assertEquals(result == "valid", ok, "tc $tc ($flags)")
        }
    }

    private fun signOrNull(block: () -> ByteArray): ByteArray? =
        try {
            block()
        } catch (e: IllegalArgumentException) {
            null
        }

    /** One parsed key pair for 100 signatures: deterministic ones match the byte call, hedged ones verify. */
    @Test
    fun oneKeyManyCalls() {
        val pair = MlDsa87.keyPairFromSeed(ByteArray(32) { (it * 13).toByte() })
        val sk = MlDsa87.PrivateKey.fromBytes(pair.privateKey)
        val pk = MlDsa87.PublicKey.fromBytes(pair.publicKey)
        val context = "ctx".encodeToByteArray()
        repeat(100) { i ->
            val message = ByteArray(i) { (it * i).toByte() }
            val deterministic = MlDsa87.sign(sk, message, context, deterministic = true)
            assertContentEquals(MlDsa87.sign(pair.privateKey, message, context, deterministic = true), deterministic, "call $i")
            assertTrue(MlDsa87.verify(pk, message, deterministic, context), "call $i")
            val hedged = MlDsa87.sign(sk, message)
            assertTrue(MlDsa87.verify(pk, message, hedged), "hedged call $i")
            assertTrue(MlDsa87.verify(pair.publicKey, message, hedged), "hedged call $i, byte verify")
            assertFalse(MlDsa87.verify(pk, message, hedged, context), "hedged call $i, other context")
        }
        assertContentEquals(pair.privateKey, sk.toByteArray())
        assertContentEquals(pair.publicKey, pk.toByteArray())
        assertFailsWith<IllegalArgumentException> { MlDsa87.sign(sk, ByteArray(0), ByteArray(256)) }
        assertFalse(MlDsa87.verify(pk, ByteArray(0), ByteArray(MlDsa87.SIGNATURE_SIZE), ByteArray(256)))
        assertFalse(MlDsa87.verify(pk, ByteArray(0), ByteArray(MlDsa87.SIGNATURE_SIZE - 1)))
        assertFailsWith<IllegalArgumentException> { MlDsa87.PrivateKey.fromBytes(ByteArray(4895)) }
        assertFailsWith<IllegalArgumentException> { MlDsa87.PublicKey.fromBytes(ByteArray(2593)) }
        // An s1 coefficient of 7 (3-bit 0b111, above 2 * eta) is malformed: parsing rejects it as signing does.
        val malformed = pair.privateKey.copyOf().also { it[128] = 0x07 }
        assertFailsWith<IllegalArgumentException> { MlDsa87.PrivateKey.fromBytes(malformed) }
        assertFailsWith<IllegalArgumentException> { MlDsa87.sign(malformed, ByteArray(0)) }

        sk.use { MlDsa87.sign(it, ByteArray(1)) }
        assertFailsWith<IllegalStateException> { MlDsa87.sign(sk, ByteArray(1)) }
        assertFailsWith<IllegalStateException> { sk.toByteArray() }
        assertEquals("MlDsa87.PrivateKey(<secret>)", sk.toString())
        assertEquals("MlDsa87.PublicKey(<2592 bytes>)", pk.toString())
    }

    @Test
    fun hedgedRoundTripAndTampering() {
        val pair = MlDsa87.generateKeyPair()
        val message = "marmot".encodeToByteArray()
        val context = "ctx".encodeToByteArray()
        val first = MlDsa87.sign(pair.privateKey, message, context)
        val second = MlDsa87.sign(pair.privateKey, message, context)
        assertFalse(first.contentEquals(second), "hedged signatures differ")
        assertTrue(MlDsa87.verify(pair.publicKey, message, first, context))
        assertTrue(MlDsa87.verify(pair.publicKey, message, second, context))
        assertFalse(MlDsa87.verify(pair.publicKey, message, first), "another context")
        assertFalse(MlDsa87.verify(pair.publicKey, "marmoT".encodeToByteArray(), first, context))
        val flipped = first.copyOf().also { it[100] = (it[100].toInt() xor 4).toByte() }
        assertFalse(MlDsa87.verify(pair.publicKey, message, flipped, context))
        assertFailsWith<IllegalArgumentException> { MlDsa87.sign(pair.privateKey, message, ByteArray(256)) }
        assertFalse(MlDsa87.verify(pair.publicKey, message, first, ByteArray(256)))
        assertFailsWith<IllegalArgumentException> { MlDsa87.keyPairFromSeed(ByteArray(31)) }
    }

    /** FIPS 204 Algorithm 36 (Decompose) for gamma2 = (q - 1) / 32, written from the definition. */
    private fun decompose(r: Int): Pair<Int, Int> {
        val q = MlDsaPoly.Q
        val alpha = 2 * ((q - 1) / 32)
        var r0 = r % alpha
        if (r0 > alpha / 2) r0 -= alpha
        return if (r - r0 == q - 1) 0 to r0 - 1 else (r - r0) / alpha to r0
    }

    @Test
    fun decomposeAndHintsMatchTheDefinition() {
        val n = MlDsaPoly.N
        val gamma2 = (MlDsaPoly.Q - 1) / 32
        val a = IntArray(n)
        val a1 = IntArray(n)
        val a0 = IntArray(n)
        val h = IntArray(n)
        // Every 7th value of Z_q plus the edges of every decomposition interval.
        val values = (0 until MlDsaPoly.Q step 7).toMutableList()
        for (k in 0..16) for (d in -2..2) (k * 2 * gamma2 + d).takeIf { it in 0 until MlDsaPoly.Q }?.let { values.add(it) }
        values.add(MlDsaPoly.Q - 1)
        for (chunk in values.chunked(n)) {
            for (i in 0 until n) a[i] = chunk[i % chunk.size]
            MlDsaPoly.decompose32(a1, a0, a)
            for (i in 0 until n) assertEquals(decompose(a[i]), a1[i] to a0[i], "Decompose(${a[i]})")
            MlDsaPoly.makeHint(h, a0, a1, gamma2)
            for (i in 0 until n) {
                val expected = a0[i] > gamma2 || a0[i] < -gamma2 || (a0[i] == -gamma2 && a1[i] != 0)
                assertEquals(if (expected) 1 else 0, h[i], "MakeHint(${a0[i]}, ${a1[i]})")
            }
        }
    }

    /** HighBits(r) of FIPS 204 Algorithm 37, from [decompose] (the definition). */
    private fun highBits(r: Int): Int = decompose(r).first

    /**
     * MakeHint as signing calls it, against FIPS 204 Algorithm 39 itself: the reference's
     * makeHint(a0, a1) with a0 = LowBits(v) + t and a1 = HighBits(v) must be
     * HighBits(v + t) != HighBits(v), for v = w - cs2 with |LowBits(v)| < gamma2 - beta and
     * t = ct0 with |t| < gamma2 (what signing's rejection checks guarantee). Covers the
     * (a0 == -gamma2 and a1 != 0) term, which [decomposeAndHintsMatchTheDefinition] compares
     * against itself.
     */
    @Test
    fun makeHintMatchesAlgorithm39() {
        val q = MlDsaPoly.Q
        val n = MlDsaPoly.N
        val gamma2 = (q - 1) / 32
        val beta = 120
        val random = Random(204)
        val cases = mutableListOf<Pair<Int, Int>>()
        // Edges: every high part, the extreme low parts, and the t that lands on -gamma2 exactly.
        for (r1 in 0..15) {
            for (r0 in listOf(-(gamma2 - beta - 1), -100, -1, 0, 1, 100, gamma2 - beta - 1)) {
                val v = (r1 * 2 * gamma2 + r0 + q) % q
                if (abs(decompose(v).second) >= gamma2 - beta) continue
                for (t in listOf(-(gamma2 - 1), -gamma2 - r0, -gamma2 - r0 + 1, -gamma2 - r0 - 1, -1, 0, 1, gamma2 - r0, gamma2 - r0 + 1, gamma2 - 1)) {
                    if (t > -gamma2 && t < gamma2) cases.add(v to t)
                }
            }
        }
        while (cases.size % n != 0 || cases.size < 40 * n) {
            val v = random.nextInt(q)
            if (abs(decompose(v).second) < gamma2 - beta) cases.add(v to random.nextInt(-(gamma2 - 1), gamma2))
        }
        val a0 = IntArray(n)
        val a1 = IntArray(n)
        val h = IntArray(n)
        var hintsOnMinusGamma2 = 0
        for (chunk in cases.chunked(n)) {
            for (i in 0 until n) {
                val (v, t) = chunk[i % chunk.size]
                val (r1, r0) = decompose(v)
                a1[i] = r1
                a0[i] = r0 + t
                if (a0[i] == -gamma2 && r1 != 0) hintsOnMinusGamma2++
            }
            MlDsaPoly.makeHint(h, a0, a1, gamma2)
            for (i in 0 until n) {
                val (v, t) = chunk[i % chunk.size]
                val expected = if (highBits(((v + t) % q + q) % q) != highBits(v)) 1 else 0
                assertEquals(expected, h[i], "MakeHint(t = $t, v = $v)")
            }
        }
        assertTrue(hintsOnMinusGamma2 > 0, "the a0 == -gamma2 case is covered")
    }

    /** A signature's hint section (omega index bytes, then the K running counts) from [counts] and [indices]. */
    private fun hintSection(
        indices: List<Int>,
        counts: List<Int>,
    ): ByteArray {
        val omega = 75
        val section = ByteArray(omega + 8)
        for ((i, idx) in indices.withIndex()) section[i] = idx.toByte()
        for ((i, c) in counts.withIndex()) section[omega + i] = c.toByte()
        return section
    }

    private fun unpack(section: ByteArray): Array<IntArray>? {
        val h = Array(8) { IntArray(MlDsaPoly.N) }
        return if (MlDsa87.core.unpackHints(h, section, 0)) h else null
    }

    @Test
    fun hintDecodingIsCanonical() {
        // The canonical encoding of h[0][9] = h[6][9] = 1: indices [9, 9], counts [1, 1, 1, 1, 1, 1, 2, 2].
        val canonical = unpack(hintSection(listOf(9, 9), listOf(1, 1, 1, 1, 1, 1, 2, 2)))
        assertTrue(canonical != null)
        assertEquals(1, canonical[0][9])
        assertEquals(1, canonical[6][9])
        assertEquals(2, canonical.sumOf { it.sum() })
        // Counts that go down, at the start and at the end: a second encoding of the same hints.
        assertEquals(null, unpack(hintSection(listOf(9), listOf(1, 0, 1, 1, 1, 1, 1, 1))), "count goes down")
        assertEquals(null, unpack(hintSection(listOf(9), listOf(1, 1, 1, 1, 1, 1, 1, 0))), "last count goes down")
        // A count past omega would read beyond the index bytes.
        assertEquals(null, unpack(hintSection(listOf(1), listOf(1, 1, 1, 1, 1, 1, 1, 76))), "count past omega")
        assertEquals(null, unpack(hintSection(listOf(1), listOf(1, 1, 1, 1, 1, 1, 1, 255))), "count past omega")
        // A non-zero unused index byte.
        assertEquals(null, unpack(hintSection(listOf(1, 0, 7), List(8) { 1 })), "non-zero padding")
        assertEquals(null, unpack(hintSection(List(75) { if (it == 74) 5 else 0 }, List(8) { 0 })), "padding at the end")
        // Indices not strictly increasing within one polynomial.
        assertEquals(null, unpack(hintSection(listOf(5, 5), List(8) { 2 })), "repeated index")
        assertEquals(null, unpack(hintSection(listOf(6, 5), List(8) { 2 })), "decreasing index")
        // But increasing across polynomials may restart, and omega hints in all is allowed.
        assertTrue(unpack(hintSection(listOf(6, 5), listOf(1, 2, 2, 2, 2, 2, 2, 2))) != null)
        val full = unpack(hintSection(List(75) { it % 10 }, listOf(10, 20, 30, 40, 50, 60, 70, 75)))
        assertTrue(full != null)
        assertEquals(75, full.sumOf { it.sum() })
        assertTrue(unpack(hintSection(emptyList(), List(8) { 0 })) != null)
    }

    /** [MlDsaPoly.pack4] and [MlDsaPoly.unpack20] against the general bit packers, at an offset and at the extreme values. */
    @Test
    fun fixedWidthPackersMatchTheGeneralOnes() {
        val random = Random(87)
        repeat(50) { round ->
            fun values(bits: Int) =
                IntArray(MlDsaPoly.N) {
                    when (round) {
                        0 -> 0
                        1 -> (1 shl bits) - 1
                        else -> random.nextInt(1 shl bits)
                    }
                }
            val w1 = values(4)
            val packed = ByteArray(3 + 128 + 3)
            val expected = ByteArray(packed.size)
            MlDsaPoly.pack4(packed, 3, w1)
            MlDsaPoly.packBits(expected, 3, w1, 4)
            assertContentEquals(expected, packed)

            val z = values(20)
            val encoded = ByteArray(5 + 640)
            MlDsaPoly.packBits(encoded, 5, z, 20)
            val decoded = IntArray(MlDsaPoly.N)
            MlDsaPoly.unpack20(decoded, encoded, 5)
            assertContentEquals(z, decoded)
        }
    }

    /** Every size but the right one: keys and seeds throw, signatures and public keys to verify with are just not valid. */
    @Test
    fun wrongSizes() {
        val pair = MlDsa87.keyPairFromSeed(ByteArray(32) { it.toByte() })
        val message = byteArrayOf(1, 2, 3)
        val signature = MlDsa87.sign(pair.privateKey, message)
        assertEquals(MlDsa87.PUBLIC_KEY_SIZE, pair.publicKey.size)
        assertEquals(MlDsa87.PRIVATE_KEY_SIZE, pair.privateKey.size)
        assertEquals(MlDsa87.SIGNATURE_SIZE, signature.size)
        for (size in listOf(0, 31, 33, 64)) assertFailsWith<IllegalArgumentException> { MlDsa87.keyPairFromSeed(ByteArray(size)) }
        for (size in listOf(0, 1, MlDsa44.PRIVATE_KEY_SIZE, 4895, 4897)) {
            assertFailsWith<IllegalArgumentException> { MlDsa87.PrivateKey.fromBytes(pair.privateKey.copyOf(size)) }
            assertFailsWith<IllegalArgumentException> { MlDsa87.sign(pair.privateKey.copyOf(size), message) }
        }
        for (size in listOf(0, 1, MlDsa44.PUBLIC_KEY_SIZE, 2591, 2593)) {
            assertFailsWith<IllegalArgumentException> { MlDsa87.PublicKey.fromBytes(pair.publicKey.copyOf(size)) }
            assertFalse(MlDsa87.verify(pair.publicKey.copyOf(size), message, signature))
        }
        for (size in listOf(0, 1, MlDsa44.SIGNATURE_SIZE, 4626, 4628)) {
            assertFalse(MlDsa87.verify(pair.publicKey, message, signature.copyOf(size)))
        }
        // A context of 255 bytes is the longest.
        val longest = ByteArray(MlDsa87.MAX_CONTEXT_SIZE) { it.toByte() }
        assertTrue(MlDsa87.verify(pair.publicKey, message, MlDsa87.sign(pair.privateKey, message, longest), longest))
    }

    /** One changed bit anywhere in the signature, the public key, the message or the context is noticed. */
    @Test
    fun everyPartCounts() {
        val pair = MlDsa87.keyPairFromSeed(ByteArray(32) { (it + 1).toByte() })
        val message = ByteArray(20) { it.toByte() }
        val context = ByteArray(5) { it.toByte() }
        val signature = MlDsa87.sign(pair.privateKey, message, context, deterministic = true)
        val pk = MlDsa87.PublicKey.fromBytes(pair.publicKey)

        fun ByteArray.flipped(
            at: Int,
            bit: Int = at % 8,
        ) = copyOf().also { it[at] = (it[at].toInt() xor (1 shl bit)).toByte() }
        assertTrue(MlDsa87.verify(pk, message, signature, context))
        // Every part of the signature: c-tilde (64 bytes), z (7 * 640) and the hints (83).
        for (at in (0 until 64 step 7) + (64 until 4544 step 61) + (4544 until 4627)) {
            assertFalse(MlDsa87.verify(pk, message, signature.flipped(at), context), "signature byte $at")
        }
        for (at in 0 until 2592 step 101) assertFalse(MlDsa87.verify(pair.publicKey.flipped(at), message, signature, context), "public key byte $at")
        for (at in message.indices) assertFalse(MlDsa87.verify(pk, message.flipped(at), signature, context), "message byte $at")
        for (at in context.indices) assertFalse(MlDsa87.verify(pk, message, signature, context.flipped(at)), "context byte $at")
    }

    /** No call changes what it is given, and a parsed key keeps its own copy. */
    @Test
    fun inputsStayUnchanged() {
        val seed = ByteArray(32) { (it * 7).toByte() }
        val pair = MlDsa87.keyPairFromSeed(seed)
        assertContentEquals(ByteArray(32) { (it * 7).toByte() }, seed)
        val privateKey = pair.privateKey.copyOf()
        val publicKey = pair.publicKey.copyOf()
        val message = ByteArray(9) { it.toByte() }
        val context = byteArrayOf(4, 5)
        val signature = MlDsa87.sign(privateKey, message, context, deterministic = true)
        val given = signature.copyOf()
        assertTrue(MlDsa87.verify(publicKey, message, given, context))
        assertContentEquals(pair.privateKey, privateKey)
        assertContentEquals(pair.publicKey, publicKey)
        assertContentEquals(ByteArray(9) { it.toByte() }, message)
        assertContentEquals(byteArrayOf(4, 5), context)
        assertContentEquals(signature, given)

        val sk = MlDsa87.PrivateKey.fromBytes(privateKey)
        val pk = MlDsa87.PublicKey.fromBytes(publicKey)
        privateKey.fill(0)
        publicKey.fill(0)
        assertContentEquals(signature, MlDsa87.sign(sk, message, context, deterministic = true))
        assertTrue(MlDsa87.verify(pk, message, signature, context))
    }

    /** s1 or s2 out of [-2, 2] at any of the 15 polynomials is refused, before the key is used. */
    @Test
    fun malformedPrivateKeys() {
        val pair = MlDsa87.keyPairFromSeed(ByteArray(32) { (it * 5).toByte() })
        for (poly in 0 until 15) {
            for (at in listOf(0, 95)) {
                val bad = pair.privateKey.copyOf().also { it[128 + poly * 96 + at] = 0xFF.toByte() }
                assertFailsWith<IllegalArgumentException>("polynomial $poly") { MlDsa87.PrivateKey.fromBytes(bad) }
                assertFailsWith<IllegalArgumentException>("polynomial $poly") { MlDsa87.sign(bad, ByteArray(1)) }
            }
        }
    }
}
