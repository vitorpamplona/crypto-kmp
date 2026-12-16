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
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM768_DECAP
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM768_DK_CHECK
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM768_EK_CHECK
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM768_ENCAP
import com.vitorpamplona.crypto.pqvectors.ACVP_MLKEM768_KEYGEN
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM768
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM768_ENCAPS
import com.vitorpamplona.crypto.pqvectors.WYCHEPROOF_MLKEM768_SEMI_EXPANDED_DECAPS
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * ML-KEM-768 (FIPS 203) against NIST's ACVP vectors (key generation from d and z,
 * deterministic encapsulation, decapsulation including implicit rejection, and both key
 * checks) and Project Wycheproof's (malleable and wrong-length ciphertexts, modulus
 * overflows in the encapsulation key, corrupted decapsulation keys).
 */
class MlKem768Test {
    /** The hex of [bytes], or the '#'-prefixed SHA-256 hex when [expected] is a hash. */
    private fun matches(
        expected: String,
        bytes: ByteArray,
    ): Boolean = if (expected.startsWith("#")) expected.substring(1) == sha256(bytes).toHexKey() else expected == bytes.toHexKey()

    @Test
    fun acvpKeyGen() {
        for (row in ACVP_MLKEM768_KEYGEN) {
            val (tc, d, z, ek, dk) = row.split("|")
            val pair = MlKem768.keyPairFromSeed((d + z).hexToByteArray())
            assertTrue(matches(ek, pair.encapsulationKey), "keyGen $tc ek")
            assertTrue(matches(dk, pair.decapsulationKey), "keyGen $tc dk")
        }
    }

    @Test
    fun acvpEncapsulation() {
        for (row in ACVP_MLKEM768_ENCAP) {
            val (tc, ek, m, c, k) = row.split("|")
            val result = MlKem768.encapsulate(ek.hexToByteArray(), m.hexToByteArray())
            assertTrue(matches(c, result.ciphertext), "encap $tc c")
            assertEquals(k, result.sharedSecret.toHexKey(), "encap $tc k")
        }
    }

    @Test
    fun acvpDecapsulation() {
        for (row in ACVP_MLKEM768_DECAP) {
            val (tc, dk, c, k) = row.split("|")
            assertEquals(k, MlKem768.decapsulate(dk.hexToByteArray(), c.hexToByteArray()).toHexKey(), "decap $tc")
        }
    }

    @Test
    fun acvpKeyChecks() {
        for (row in ACVP_MLKEM768_EK_CHECK) {
            val (tc, passed, ek) = row.split("|")
            assertEquals(passed == "true", MlKem768.isValidEncapsulationKey(ek.hexToByteArray()), "ek check $tc")
        }
        for (row in ACVP_MLKEM768_DK_CHECK) {
            val (tc, passed, dk) = row.split("|")
            assertEquals(passed == "true", MlKem768.isValidDecapsulationKey(dk.hexToByteArray()), "dk check $tc")
        }
    }

    @Test
    fun wycheproofKeyGenAndDecapsulation() {
        for (row in WYCHEPROOF_MLKEM768) {
            val p = row.split("|")
            val (tc, result, flags, seed) = p
            val ek = p[4]
            val c = p[5]
            val k = p[6]
            val pair =
                try {
                    MlKem768.keyPairFromSeed(seed.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    if (result == "valid") fail("tc $tc ($flags): $e")
                    continue
                }
            if (ek.isNotEmpty()) assertTrue(matches(ek, pair.encapsulationKey), "tc $tc ek")
            val shared =
                try {
                    MlKem768.decapsulate(pair.decapsulationKey, c.hexToByteArray())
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
        for (row in WYCHEPROOF_MLKEM768_ENCAPS) {
            val p = row.split("|")
            val (tc, result, flags, ek) = p
            val m = p[4]
            val c = p[5]
            val k = p[6]
            val sealed =
                try {
                    MlKem768.encapsulate(ek.hexToByteArray(), m.hexToByteArray())
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (result == "valid") {
                assertTrue(sealed != null && matches(c, sealed.ciphertext), "tc $tc ($flags) c")
                assertEquals(k, sealed.sharedSecret.toHexKey(), "tc $tc ($flags) k")
            } else {
                assertEquals(null, sealed, "tc $tc ($flags) must be rejected")
                if ("ModulusOverflow" in flags || ek.length != 2 * MlKem768.ENCAPSULATION_KEY_SIZE) {
                    assertFalse(MlKem768.isValidEncapsulationKey(ek.hexToByteArray()), "tc $tc ($flags) key check")
                }
            }
        }
    }

    @Test
    fun wycheproofSemiExpandedDecapsulation() {
        for (row in WYCHEPROOF_MLKEM768_SEMI_EXPANDED_DECAPS) {
            val p = row.split("|")
            val (tc, result, flags, dk) = p
            val shared =
                try {
                    MlKem768.decapsulate(dk.hexToByteArray(), p[4].hexToByteArray())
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
        val pair = MlKem768.generateKeyPair()
        val sent = MlKem768.encapsulate(pair.encapsulationKey)
        assertContentEquals(sent.sharedSecret, MlKem768.decapsulate(pair.decapsulationKey, sent.ciphertext))
        val tampered = sent.ciphertext.copyOf().also { it[17] = (it[17].toInt() xor 1).toByte() }
        val rejected = MlKem768.decapsulate(pair.decapsulationKey, tampered)
        assertFalse(rejected.contentEquals(sent.sharedSecret))
        // Implicit rejection is deterministic: J(z || c).
        assertContentEquals(rejected, MlKem768.decapsulate(pair.decapsulationKey, tampered))
    }

    /** The path X-Wing decapsulation takes (A from key generation, no H(ek) recheck) agrees with [MlKem768.decapsulate]. */
    @Test
    fun freshKeyDecapsulationMatches() {
        val seed = ByteArray(64) { (it * 5 + 1).toByte() }
        val dk = MlKem768.keyPairFromSeed(seed).decapsulationKey
        val sent = MlKem768.encapsulate(MlKem768.keyPairFromSeed(seed).encapsulationKey, ByteArray(32) { it.toByte() })
        for (at in listOf(-1, 0, 959, 960, 1087)) {
            val ct = sent.ciphertext.copyOf().also { if (at >= 0) it[at] = (it[at].toInt() xor 0x40).toByte() }
            val expected = MlKem768.decapsulate(dk, ct)
            assertContentEquals(expected, MlKem768.decapsulateFreshKey(MlKem768.keyGen(seed), ct), "changed at $at")
            assertEquals(at < 0, expected.contentEquals(sent.sharedSecret), "changed at $at")
        }
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulateFreshKey(MlKem768.keyGen(seed), ByteArray(1087)) }
    }

    @Test
    fun sizesAreChecked() {
        assertFailsWith<IllegalArgumentException> { MlKem768.keyPairFromSeed(ByteArray(63)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(ByteArray(1183)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.encapsulate(ByteArray(1184), ByteArray(31)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulate(ByteArray(2400), ByteArray(1087)) }
        assertFailsWith<IllegalArgumentException> { MlKem768.decapsulate(ByteArray(2399), ByteArray(1088)) }
    }

    /** Compress_d(x) = round(2^d / q * x) mod 2^d, exactly, for every x in Z_q and both representatives. */
    private fun compress(
        x: Int,
        d: Int,
    ): Int = (((x.toLong() shl d) * 2 + MlKemPoly.Q) / (2L * MlKemPoly.Q)).toInt() and ((1 shl d) - 1)

    @Test
    fun compressionMatchesTheDefinitionEverywhere() {
        val n = MlKemPoly.N
        for (start in 0 until MlKemPoly.Q step n) {
            for (negative in listOf(false, true)) {
                val values = IntArray(n) { (start + it).coerceAtMost(MlKemPoly.Q - 1) }
                val input = IntArray(n) { if (negative && values[it] > 0) values[it] - MlKemPoly.Q else values[it] }
                val out4 = ByteArray(128)
                MlKemPoly.compress4(out4, 0, input)
                val out10 = ByteArray(320)
                MlKemPoly.compress10(out10, 0, input)
                for (i in 0 until n) {
                    val got4 = ((out4[i / 2].toInt() and 0xFF) ushr (4 * (i % 2))) and 0xF
                    assertEquals(compress(values[i], 4), got4, "Compress_4(${values[i]})")
                    val bit = 10 * i
                    var word = 0
                    for (b in 0 until 3) {
                        val idx = bit / 8 + b
                        if (idx < out10.size) word = word or ((out10[idx].toInt() and 0xFF) shl (8 * b))
                    }
                    assertEquals(compress(values[i], 10), (word ushr (bit % 8)) and 0x3FF, "Compress_10(${values[i]})")
                }
            }
        }
    }
}
