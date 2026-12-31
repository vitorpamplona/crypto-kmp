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

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM1024_DECAP
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM1024_DK_CHECK
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM1024_EK_CHECK
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM1024_ENCAP
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM1024_KEYGEN
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM1024
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM1024_ENCAPS
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM1024_SEMI_EXPANDED_DECAPS
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * ML-KEM-1024 (FIPS 203) against NIST's ACVP vectors (key generation from d and z,
 * deterministic encapsulation, decapsulation including implicit rejection, and both key
 * checks) and Project Wycheproof's (malleable and wrong-length ciphertexts, modulus
 * overflows in the encapsulation key, corrupted decapsulation keys).
 */
class MlKem1024Test {
    /** The hex of [bytes], or the '#'-prefixed SHA-256 hex when [expected] is a hash. */
    private fun matches(
        expected: String,
        bytes: ByteArray,
    ): Boolean = if (expected.startsWith("#")) expected.substring(1) == sha256(bytes).toHexKey() else expected == bytes.toHexKey()

    @Test
    fun acvpKeyGen() {
        for (row in ACVP_MLKEM1024_KEYGEN) {
            val (tc, d, z, ek, dk) = row.split("|")
            val pair = MlKem1024.keyPairFromSeed((d + z).hexToByteArray())
            assertTrue(matches(ek, pair.encapsulationKey), "keyGen $tc ek")
            assertTrue(matches(dk, pair.decapsulationKey), "keyGen $tc dk")
        }
    }

    @Test
    fun acvpEncapsulation() {
        for (row in ACVP_MLKEM1024_ENCAP) {
            val (tc, ek, m, c, k) = row.split("|")
            val result = MlKem1024.encapsulate(ek.hexToByteArray(), m.hexToByteArray())
            assertTrue(matches(c, result.ciphertext), "encap $tc c")
            assertEquals(k, result.sharedSecret.toHexKey(), "encap $tc k")
        }
    }

    @Test
    fun acvpDecapsulation() {
        for (row in ACVP_MLKEM1024_DECAP) {
            val (tc, dk, c, k) = row.split("|")
            assertEquals(k, MlKem1024.decapsulate(dk.hexToByteArray(), c.hexToByteArray()).toHexKey(), "decap $tc")
        }
    }

    @Test
    fun acvpKeyChecks() {
        for (row in ACVP_MLKEM1024_EK_CHECK) {
            val (tc, passed, ek) = row.split("|")
            assertEquals(passed == "true", MlKem1024.isValidEncapsulationKey(ek.hexToByteArray()), "ek check $tc")
        }
        for (row in ACVP_MLKEM1024_DK_CHECK) {
            val (tc, passed, dk) = row.split("|")
            assertEquals(passed == "true", MlKem1024.isValidDecapsulationKey(dk.hexToByteArray()), "dk check $tc")
        }
    }

    @Test
    fun wycheproofKeyGenAndDecapsulation() {
        for (row in WYCHEPROOF_MLKEM1024) {
            val p = row.split("|")
            val (tc, result, flags, seed) = p
            val ek = p[4]
            val c = p[5]
            val k = p[6]
            val pair =
                try {
                    MlKem1024.keyPairFromSeed(seed.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    if (result == "valid") fail("tc $tc ($flags): $e")
                    continue
                }
            if (ek.isNotEmpty()) assertTrue(matches(ek, pair.encapsulationKey), "tc $tc ek")
            val shared =
                try {
                    MlKem1024.decapsulate(pair.decapsulationKey, c.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            when (result) {
                "valid" -> assertEquals(k, shared?.toHexKey(), "tc $tc ($flags)")
                else -> assertTrue(shared == null || shared.toHexKey() != k || k.isEmpty(), "tc $tc ($flags) must be rejected")
            }
        }
    }

    @Test
    fun wycheproofEncapsulation() {
        for (row in WYCHEPROOF_MLKEM1024_ENCAPS) {
            val p = row.split("|")
            val (tc, result, flags, ek) = p
            val m = p[4]
            val c = p[5]
            val k = p[6]
            val sealed =
                try {
                    MlKem1024.encapsulate(ek.hexToByteArray(), m.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (result == "valid") {
                assertTrue(sealed != null && matches(c, sealed.ciphertext), "tc $tc ($flags) c")
                assertEquals(k, sealed.sharedSecret.toHexKey(), "tc $tc ($flags) k")
            } else {
                assertEquals(null, sealed, "tc $tc ($flags) must be rejected")
                if ("ModulusOverflow" in flags || ek.length != 2 * MlKem1024.ENCAPSULATION_KEY_SIZE) {
                    assertFalse(MlKem1024.isValidEncapsulationKey(ek.hexToByteArray()), "tc $tc ($flags) key check")
                }
            }
        }
    }

    @Test
    fun wycheproofSemiExpandedDecapsulation() {
        for (row in WYCHEPROOF_MLKEM1024_SEMI_EXPANDED_DECAPS) {
            val p = row.split("|")
            val (tc, result, flags, dk) = p
            val shared =
                try {
                    MlKem1024.decapsulate(dk.hexToByteArray(), p[4].hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (result == "valid") {
                assertEquals(p[5], shared?.toHexKey(), "tc $tc ($flags)")
            } else {
                assertEquals(null, shared, "tc $tc ($flags) must be rejected")
            }
        }
    }

    @Test
    fun roundTripAndImplicitRejection() {
        val pair = MlKem1024.generateKeyPair()
        val sent = MlKem1024.encapsulate(pair.encapsulationKey)
        assertContentEquals(sent.sharedSecret, MlKem1024.decapsulate(pair.decapsulationKey, sent.ciphertext))
        val tampered = sent.ciphertext.copyOf().also { it[17] = (it[17].toInt() xor 1).toByte() }
        val rejected = MlKem1024.decapsulate(pair.decapsulationKey, tampered)
        assertFalse(rejected.contentEquals(sent.sharedSecret))
        // Implicit rejection is deterministic: J(z || c).
        assertContentEquals(rejected, MlKem1024.decapsulate(pair.decapsulationKey, tampered))
    }

    /** A key from [MlKem1024.decapsulationKeyFromSeed] (the path X-Wing takes) agrees with the byte-array calls and with a parsed key. */
    @Test
    fun keyFromSeedMatchesTheByteCalls() {
        val seed = ByteArray(64) { (it * 5 + 1).toByte() }
        val pair = MlKem1024.keyPairFromSeed(seed)
        val fromSeed = MlKem1024.decapsulationKeyFromSeed(seed)
        val parsed = MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey)
        assertContentEquals(pair.decapsulationKey, fromSeed.toByteArray())
        assertContentEquals(pair.decapsulationKey, parsed.toByteArray())
        assertContentEquals(pair.encapsulationKey, fromSeed.encapsulationKey.toByteArray())
        val m = ByteArray(32) { it.toByte() }
        val sent = MlKem1024.encapsulate(pair.encapsulationKey, m)
        for (ek in listOf(fromSeed.encapsulationKey, parsed.encapsulationKey, MlKem1024.EncapsulationKey.fromBytes(pair.encapsulationKey))) {
            val again = MlKem1024.encapsulate(ek, m)
            assertContentEquals(sent.ciphertext, again.ciphertext)
            assertContentEquals(sent.sharedSecret, again.sharedSecret)
        }
        for (at in listOf(-1, 0, 1407, 1408, 1567)) {
            val ct = sent.ciphertext.copyOf().also { if (at >= 0) it[at] = (it[at].toInt() xor 0x40).toByte() }
            val expected = MlKem1024.decapsulate(pair.decapsulationKey, ct)
            assertContentEquals(expected, MlKem1024.decapsulate(fromSeed, ct), "changed at $at")
            assertContentEquals(expected, MlKem1024.decapsulate(parsed, ct), "changed at $at")
            assertEquals(at < 0, expected.contentEquals(sent.sharedSecret), "changed at $at")
        }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(fromSeed, ByteArray(1567)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(fromSeed.encapsulationKey, ByteArray(31)) }
    }

    /** Every ACVP and Wycheproof vector through the parsed-key API gives the byte-array API's answer. */
    @Test
    fun parsedKeysOnEveryVector() {
        for (row in ACVP_MLKEM1024_ENCAP) {
            val (tc, ek, m, c, k) = row.split("|")
            val result = MlKem1024.encapsulate(MlKem1024.EncapsulationKey.fromBytes(ek.hexToByteArray()), m.hexToByteArray())
            assertTrue(matches(c, result.ciphertext), "encap $tc c")
            assertEquals(k, result.sharedSecret.toHexKey(), "encap $tc k")
        }
        for (row in ACVP_MLKEM1024_DECAP) {
            val (tc, dk, c, k) = row.split("|")
            assertEquals(k, MlKem1024.decapsulate(MlKem1024.DecapsulationKey.fromBytes(dk.hexToByteArray()), c.hexToByteArray()).toHexKey(), "decap $tc")
        }
        for (row in ACVP_MLKEM1024_KEYGEN) {
            val (tc, d, z, ek, dk) = row.split("|")
            val key = MlKem1024.decapsulationKeyFromSeed((d + z).hexToByteArray())
            assertTrue(matches(ek, key.encapsulationKey.toByteArray()), "keyGen $tc ek")
            assertTrue(matches(dk, key.toByteArray()), "keyGen $tc dk")
        }
        // Parsing rejects exactly the keys the checks reject.
        for (row in ACVP_MLKEM1024_EK_CHECK) {
            val (tc, passed, ek) = row.split("|")
            assertEquals(passed == "true", parses { MlKem1024.EncapsulationKey.fromBytes(ek.hexToByteArray()) }, "ek check $tc")
        }
        for (row in ACVP_MLKEM1024_DK_CHECK) {
            val (tc, passed, dk) = row.split("|")
            assertEquals(passed == "true", parses { MlKem1024.DecapsulationKey.fromBytes(dk.hexToByteArray()) }, "dk check $tc")
        }
        for (row in WYCHEPROOF_MLKEM1024_ENCAPS) {
            val p = row.split("|")
            val (tc, result, flags, ek) = p
            val sealed =
                try {
                    MlKem1024.encapsulate(MlKem1024.EncapsulationKey.fromBytes(ek.hexToByteArray()), p[4].hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            val bytes =
                try {
                    MlKem1024.encapsulate(ek.hexToByteArray(), p[4].hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            assertEquals(bytes?.ciphertext?.toHexKey(), sealed?.ciphertext?.toHexKey(), "tc $tc ($flags)")
            assertEquals(result == "valid", sealed != null, "tc $tc ($flags)")
        }
        for (row in WYCHEPROOF_MLKEM1024_SEMI_EXPANDED_DECAPS) {
            val p = row.split("|")
            val (tc, result, flags, dk) = p
            val shared =
                try {
                    MlKem1024.decapsulate(MlKem1024.DecapsulationKey.fromBytes(dk.hexToByteArray()), p[4].hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (result == "valid") assertEquals(p[5], shared?.toHexKey(), "tc $tc ($flags)") else assertEquals(null, shared, "tc $tc ($flags)")
        }
    }

    private fun parses(block: () -> Any): Boolean =
        try {
            val _ = block()
            true
        } catch (e: IllegalArgumentException) {
            false
        }

    /** One parsed key pair used for 100 encapsulations, each decapsulated with one parsed decapsulation key. */
    @Test
    fun oneKeyManyCalls() {
        val pair = MlKem1024.keyPairFromSeed(ByteArray(64) { (it * 3).toByte() })
        val ek = MlKem1024.EncapsulationKey.fromBytes(pair.encapsulationKey)
        val dk = MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey)
        val seen = HashSet<String>()
        repeat(100) { i ->
            val m = ByteArray(32) { (it + 7 * i).toByte() }
            val sent = MlKem1024.encapsulate(ek, m)
            assertContentEquals(MlKem1024.encapsulate(pair.encapsulationKey, m).ciphertext, sent.ciphertext, "call $i")
            assertContentEquals(sent.sharedSecret, MlKem1024.decapsulate(dk, sent.ciphertext), "call $i")
            assertTrue(seen.add(sent.sharedSecret.toHexKey()), "call $i")
            val fresh = MlKem1024.encapsulate(ek)
            assertContentEquals(fresh.sharedSecret, MlKem1024.decapsulate(dk, fresh.ciphertext), "fresh call $i")
        }
        // The key's own bytes are unchanged by use.
        assertContentEquals(pair.encapsulationKey, ek.toByteArray())
        assertContentEquals(pair.decapsulationKey, dk.toByteArray())
    }

    @Test
    fun wipedKeyFailsCleanly() {
        val pair = MlKem1024.keyPairFromSeed(ByteArray(64) { it.toByte() })
        val dk = MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey)
        val sent = MlKem1024.encapsulate(pair.encapsulationKey)
        dk.use { assertContentEquals(sent.sharedSecret, MlKem1024.decapsulate(it, sent.ciphertext)) }
        assertFailsWith<IllegalStateException> { MlKem1024.decapsulate(dk, sent.ciphertext) }
        assertFailsWith<IllegalStateException> { dk.toByteArray() }
        // Its encapsulation key is public and still works.
        assertContentEquals(pair.encapsulationKey, dk.encapsulationKey.toByteArray())
        MlKem1024.encapsulate(dk.encapsulationKey)
        dk.wipe()
        assertEquals("MlKem1024.DecapsulationKey(<secret>)", dk.toString())
        assertEquals("MlKem1024.EncapsulationKey(<1568 bytes>)", dk.encapsulationKey.toString())
    }

    /**
     * A decapsulation key whose embedded ek fails the modulus check still decapsulates (FIPS 203
     * §7.3 checks only the hash), but its embedded encapsulation key cannot encapsulate.
     */
    @Test
    fun embeddedKeyFailingTheModulusCheck() {
        val pair = MlKem1024.keyPairFromSeed(ByteArray(64) { (it + 9).toByte() })
        val dk = pair.decapsulationKey.copyOf()
        // The first ek coefficient becomes 0xFFF, then H(ek) is recomputed.
        dk[1536] = 0xff.toByte()
        dk[1537] = (dk[1537].toInt() or 0x0f).toByte()
        sha3256(dk.copyOfRange(1536, 1536 + 1568)).copyInto(dk, 1536 + 1568)
        assertTrue(MlKem1024.isValidDecapsulationKey(dk))
        val key = MlKem1024.DecapsulationKey.fromBytes(dk)
        val ct = ByteArray(1568) { it.toByte() }
        assertContentEquals(MlKem1024.decapsulate(dk, ct), MlKem1024.decapsulate(key, ct))
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(key.encapsulationKey, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.EncapsulationKey.fromBytes(key.encapsulationKey.toByteArray()) }
    }

    @Test
    fun sizesAreChecked() {
        assertFailsWith<IllegalArgumentException> { MlKem1024.keyPairFromSeed(ByteArray(63)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(ByteArray(1567)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(ByteArray(1568), ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(ByteArray(3168), ByteArray(1567)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(ByteArray(3167), ByteArray(1568)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.EncapsulationKey.fromBytes(ByteArray(1567)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.DecapsulationKey.fromBytes(ByteArray(3169)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulationKeyFromSeed(ByteArray(65)) }
    }

    /** Compress_d(x) = round(2^d / q * x) mod 2^d, exactly, for every x in Z_q and both representatives. */
    private fun compress(
        x: Int,
        d: Int,
    ): Int = (((x.toLong() shl d) * 2 + MlKemPoly.Q) / (2L * MlKemPoly.Q)).toInt() and ((1 shl d) - 1)

    /** The [d]-bit field number [i] of the little-endian bit string [bytes]. */
    private fun field(
        bytes: ByteArray,
        i: Int,
        d: Int,
    ): Int {
        var value = 0
        for (b in 0 until d) {
            val bit = i * d + b
            value = value or (((bytes[bit / 8].toInt() ushr (bit % 8)) and 1) shl b)
        }
        return value
    }

    @Test
    fun compressionMatchesTheDefinitionEverywhere() {
        val n = MlKemPoly.N
        for (start in 0 until MlKemPoly.Q step n) {
            for (negative in listOf(false, true)) {
                val values = IntArray(n) { (start + it).coerceAtMost(MlKemPoly.Q - 1) }
                val input = IntArray(n) { if (negative && values[it] > 0) values[it] - MlKemPoly.Q else values[it] }
                val out5 = ByteArray(160)
                MlKemPoly.compress5(out5, 0, input)
                val out11 = ByteArray(352)
                MlKemPoly.compress11(out11, 0, input)
                for (i in 0 until n) {
                    assertEquals(compress(values[i], 5), field(out5, i, 5), "Compress_5(${values[i]})")
                    assertEquals(compress(values[i], 11), field(out11, i, 11), "Compress_11(${values[i]})")
                }
            }
        }
    }

    /** Decompress_d(y) = round(q / 2^d * y), for every y in every one of a byte group's eight positions. */
    @Test
    fun decompressionMatchesTheDefinitionEverywhere() {
        val n = MlKemPoly.N
        for ((d, decompress) in listOf<Pair<Int, (IntArray, ByteArray, Int) -> Unit>>(5 to MlKemPoly::decompress5, 11 to MlKemPoly::decompress11)) {
            for (start in 0 until (1 shl d)) {
                val values = IntArray(n) { (start + it * 37) and ((1 shl d) - 1) }
                val packed = ByteArray(n * d / 8 + 1)
                for (bit in 0 until n * d) {
                    val at = bit / 8 + 1
                    packed[at] = (packed[at].toInt() or (((values[bit / d] ushr (bit % d)) and 1) shl (bit % 8))).toByte()
                }
                val out = IntArray(n)
                decompress(out, packed, 1)
                for (i in 0 until n) assertEquals((2 * values[i] * MlKemPoly.Q + (1 shl d)) shr (d + 1), out[i], "Decompress_$d(${values[i]}) at $i")
            }
        }
    }

    /** The two parameter sets share their code but not their keys: each refuses the other's, whatever the call. */
    @Test
    fun theOtherParameterSetsKeysAreRefused() {
        val seed = ByteArray(64) { (it * 7 + 2).toByte() }
        val small = MlKem768.keyPairFromSeed(seed)
        val large = MlKem1024.keyPairFromSeed(seed)
        assertFalse(MlKem1024.isValidEncapsulationKey(small.encapsulationKey))
        assertFalse(MlKem768.isValidEncapsulationKey(large.encapsulationKey))
        assertFalse(MlKem1024.isValidDecapsulationKey(small.decapsulationKey))
        assertFalse(MlKem768.isValidDecapsulationKey(large.decapsulationKey))
        assertFailsWith<IllegalArgumentException> { MlKem1024.encapsulate(small.encapsulationKey) }
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(large.encapsulationKey) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(small.decapsulationKey, ByteArray(1568)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulate(large.decapsulationKey, ByteArray(1088)) }
        assertFailsWith<IllegalArgumentException> { MlKem1024.decapsulate(large.decapsulationKey, MlKem768.encapsulate(small.encapsulationKey).ciphertext) }
    }

    /** No call changes its arguments, and a pair does not alias the seed it was given. */
    @Test
    fun inputsAreLeftAlone() {
        val seed = ByteArray(64) { (it + 40).toByte() }
        val seedCopy = seed.copyOf()
        val pair = MlKem1024.keyPairFromSeed(seed)
        assertContentEquals(seedCopy, seed)
        val m = ByteArray(32) { (it + 3).toByte() }
        val mCopy = m.copyOf()
        val ekCopy = pair.encapsulationKey.copyOf()
        val dkCopy = pair.decapsulationKey.copyOf()
        val sent = MlKem1024.encapsulate(pair.encapsulationKey, m)
        val ctCopy = sent.ciphertext.copyOf()
        val first = MlKem1024.decapsulate(pair.decapsulationKey, sent.ciphertext)
        val key = MlKem1024.DecapsulationKey.fromBytes(pair.decapsulationKey)
        assertContentEquals(first, MlKem1024.decapsulate(key, sent.ciphertext))
        key.wipe()
        assertContentEquals(mCopy, m)
        assertContentEquals(ekCopy, pair.encapsulationKey)
        assertContentEquals(dkCopy, pair.decapsulationKey)
        assertContentEquals(ctCopy, sent.ciphertext)
        seed.fill(0)
        assertContentEquals(seedCopy, pair.seed)
        assertContentEquals(first, MlKem1024.decapsulate(pair.decapsulationKey, sent.ciphertext))
    }

    /** One changed bit anywhere in the ciphertext gives another key, by implicit rejection and never by an error. */
    @Test
    fun everyCiphertextByteCounts() {
        val key = MlKem1024.decapsulationKeyFromSeed(ByteArray(64) { (it * 9).toByte() })
        val sent = MlKem1024.encapsulate(key.encapsulationKey, ByteArray(32) { it.toByte() })
        val seen = HashSet<String>()
        seen.add(sent.sharedSecret.toHexKey())
        for (at in 0 until MlKem1024.CIPHERTEXT_SIZE step 7) {
            val changed = sent.ciphertext.copyOf().also { it[at] = (it[at].toInt() xor (1 shl (at % 8))).toByte() }
            assertTrue(seen.add(MlKem1024.decapsulate(key, changed).toHexKey()), "changed at $at")
        }
    }
}
