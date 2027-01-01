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
package com.vitorpamplona.crypto.ec

import com.vitorpamplona.crypto.hexToByteArray
import com.vitorpamplona.crypto.toHexKey
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * P-384 ECDH on every platform: RFC 5903's example, NIST CAVP's CDH vectors (Wycheproof's run in
 * WycheproofTest), agreement between random key pairs, every rejected input, and the group law.
 */
class P384Test {
    private val curve = P384.curve
    private val g =
        (
            "04" +
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7" +
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
        ).hexToByteArray()
    private val order = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973".hexToByteArray()

    @Test
    fun rfc5903Section8_2() {
        val i = "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194".hexToByteArray()
        val r = "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc".hexToByteArray()
        val gi = "04667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c"
        val gr = "04e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c"
        val girx = "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4d603135569b9e9d09cf5d4a270f59746"
        assertEquals(gi, P384.publicFromPrivate(i).toHexKey())
        assertEquals(gr, P384.publicFromPrivate(r).toHexKey())
        assertEquals(girx, P384.dh(i, gr.hexToByteArray()).toHexKey())
        assertEquals(girx, P384.dh(r, gi.hexToByteArray()).toHexKey())
    }

    @Test
    fun nistCavpCdhPrimitive() {
        for (vector in CAVP_P384_CDH_VECTORS) {
            val (count, qCavsX, qCavsY, dIut, qIutX) = vector.split('|')
            val (qIutY, zIut) = vector.split('|').drop(5)
            val label = "COUNT $count"
            assertEquals(zIut, P384.dh(dIut.hexToByteArray(), "04$qCavsX$qCavsY".hexToByteArray()).toHexKey(), label)
            assertEquals("04$qIutX$qIutY", P384.publicFromPrivate(dIut.hexToByteArray()).toHexKey(), label)
        }
        assertEquals(25, CAVP_P384_CDH_VECTORS.size)
    }

    @Test
    fun keyPairsAgree() {
        repeat(4) {
            val alice = P384.generateKeyPair()
            val bob = P384.generateKeyPair()
            assertEquals(48, alice.privateKey.size)
            assertEquals(97, alice.publicKey.size)
            assertEquals(0x04, alice.publicKey[0].toInt())
            assertContentEquals(alice.publicKey, P384.publicFromPrivate(alice.privateKey))
            val shared = P384.dh(alice.privateKey, bob.publicKey)
            assertEquals(48, shared.size)
            assertContentEquals(shared, P384.dh(bob.privateKey, alice.publicKey))
            assertNotEquals(alice, bob)
        }
    }

    @Test
    fun theEdgesOfTheScalarRange() {
        val one = ByteArray(48).also { it[47] = 1 }
        assertContentEquals(g, P384.publicFromPrivate(one))
        // (n - 1)·G = -G: G's x, and p - Gy.
        val nMinus1 = order.copyOf().also { it[47] = (it[47] - 1).toByte() }
        assertEquals(
            "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7" +
                "c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0",
            P384.publicFromPrivate(nMinus1).toHexKey(),
        )
        assertEquals("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", P384.dh(one, g).toHexKey())
    }

    @Test
    fun rejectsInvalidPrivateKeys() {
        val nPlus1 = order.copyOf().also { it[47] = (it[47] + 1).toByte() }
        val bad = listOf(ByteArray(48), order, nPlus1, ByteArray(48) { -1 }, ByteArray(47) { 1 }, ByteArray(49) { 1 }, ByteArray(0))
        for (key in bad) {
            assertFailsWith<IllegalArgumentException>(key.toHexKey()) { P384.publicFromPrivate(key) }
            assertFailsWith<IllegalArgumentException>(key.toHexKey()) { P384.dh(key, g) }
        }
    }

    @Test
    fun rejectsInvalidPublicKeys() {
        val key = ByteArray(48).also { it[47] = 7 }
        val p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
        val x = g.copyOfRange(1, 49).toHexKey()
        val y = g.copyOfRange(49, 97).toHexKey()
        // (0, y0) is on the curve: x = 0 is accepted as 32 zero bytes, and only as those.
        val y0 = "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1"
        P384.dh(key, ("04" + "00".repeat(48) + y0).hexToByteArray())
        val bad =
            listOf(
                "",
                "00",
                // Compressed G: not supported.
                "03$x",
                "02$x",
                // Uncompressed G with the wrong prefix, truncated, or with a byte too many.
                "02$x$y",
                "06$x$y",
                "04$x${y.dropLast(2)}",
                "04$x${y}00",
                // A coordinate at or above p: x = p, y = p, and (0, y0) with x written as 0 + p,
                // which would decode to that curve point if it were reduced instead of rejected.
                "04$p$y",
                "04$x$p",
                "04$p$y0",
                // (0, 0) and off-curve points.
                "04" + "00".repeat(96),
                "04$x" + y.dropLast(2) + "5e",
                "04$y$x",
            )
        for (encoded in bad) {
            assertFailsWith<IllegalArgumentException>(encoded) { P384.dh(key, encoded.hexToByteArray()) }
        }
    }

    @Test
    fun theGroupLaw() {
        val random = Random(384)
        val points = List(3) { curve.scalarMult(randomScalar(random), curve.generator()) }
        for (p in points) {
            // Doubling is adding a point to itself, and the identity changes nothing.
            val doubled = EcPoint(p384Field)
            val added = EcPoint(p384Field)
            curve.double(doubled, p)
            curve.add(added, p, p)
            assertTrue(samePoint(doubled, added))
            curve.add(added, p, EcPoint(p384Field))
            assertTrue(samePoint(added, p))
        }
        // Addition commutes and associates.
        val ab = EcPoint(p384Field).also { curve.add(it, points[0], points[1]) }
        val ba = EcPoint(p384Field).also { curve.add(it, points[1], points[0]) }
        assertTrue(samePoint(ab, ba))
        val abC = EcPoint(p384Field).also { curve.add(it, ab, points[2]) }
        val bc = EcPoint(p384Field).also { curve.add(it, points[1], points[2]) }
        val aBc = EcPoint(p384Field).also { curve.add(it, points[0], bc) }
        assertTrue(samePoint(abC, aBc))
        // n·G is the identity: G has order n.
        assertEquals(1, p384Field.isZero(curve.scalarMult(order, curve.generator()).z))
        assertFalse(samePoint(points[0], points[1]))
    }

    @Test
    fun theGeneratorCombAgreesWithTheWindow() {
        val random = Random(3840)
        val one = ByteArray(48).also { it[47] = 1 }
        // Scalars with only the top tooth set, only the bottom one, and every bit set.
        val edges = listOf(one, ByteArray(48).also { it[0] = 0x80.toByte() }, ByteArray(48) { -1 })
        for (k in List(8) { randomScalar(random) } + edges) {
            assertTrue(samePoint(curve.generatorMult(k), curve.scalarMult(k, curve.generator())), k.toHexKey())
        }
        assertEquals(1, p384Field.isZero(curve.generatorMult(order).z))
    }

    @Test
    fun keyPairsHideTheirKeys() {
        val pair = P384.generateKeyPair()
        assertEquals("P384KeyPair(privateKey=<48 bytes>, publicKey=<97 bytes>)", pair.toString())
        assertEquals(pair, P384KeyPair(pair.privateKey.copyOf(), pair.publicKey.copyOf()))
        assertEquals(pair.hashCode(), P384KeyPair(pair.privateKey.copyOf(), pair.publicKey.copyOf()).hashCode())
    }

    /** No call changes its inputs, and one changed bit anywhere in a scalar changes the shared secret. */
    @Test
    fun inputsStayUnchangedAndEveryBitCounts() {
        val random = Random(5903)
        val scalar = randomScalar(random)
        val peer = P384.publicFromPrivate(randomScalar(random))
        val scalarBefore = scalar.copyOf()
        val peerBefore = peer.copyOf()
        val shared = P384.dh(scalar, peer)
        P384.publicFromPrivate(scalar)
        assertContentEquals(scalarBefore, scalar)
        assertContentEquals(peerBefore, peer)
        assertContentEquals(shared, P384.dh(scalar, peer))
        for (bit in listOf(0, 1, 7, 8, 95, 96, 191, 192, 287, 288, 382)) {
            val changed = scalar.copyOf().also { it[47 - bit / 8] = (it[47 - bit / 8].toInt() xor (1 shl (bit % 8))).toByte() }
            assertFalse(shared.contentEquals(P384.dh(changed, peer)), "bit $bit")
        }
        // A changed bit in a coordinate leaves the curve.
        for (at in 1 until 97 step 5) {
            val changed = peer.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            assertFailsWith<IllegalArgumentException>("byte $at") { P384.dh(scalar, changed) }
        }
    }

    /** The keys and points of the other curve are refused, for their size. */
    @Test
    fun theOtherCurveIsRefused() {
        val p256 = P256.generateKeyPair()
        val p384 = P384.generateKeyPair()
        assertFailsWith<IllegalArgumentException> { P384.dh(p384.privateKey, p256.publicKey) }
        assertFailsWith<IllegalArgumentException> { P384.dh(p256.privateKey, p384.publicKey) }
        assertFailsWith<IllegalArgumentException> { P256.dh(p256.privateKey, p384.publicKey) }
        assertFailsWith<IllegalArgumentException> { P384.publicFromPrivate(p256.privateKey) }
    }

    private fun randomScalar(random: Random): ByteArray = random.nextBytes(48).also { it[0] = (it[0].toInt() and 0x7f).toByte() }

    /** Whether two projective points are the same: X1·Z2 = X2·Z1 and Y1·Z2 = Y2·Z1. */
    private fun samePoint(
        a: EcPoint<IntArray>,
        b: EcPoint<IntArray>,
    ): Boolean = sameProduct(a.x, b.z, b.x, a.z) && sameProduct(a.y, b.z, b.y, a.z)

    private fun sameProduct(
        a: IntArray,
        b: IntArray,
        c: IntArray,
        d: IntArray,
    ): Boolean {
        val l = p384Field.zero()
        val r = p384Field.zero()
        p384Field.mul(l, a, b)
        p384Field.mul(r, c, d)
        p384Field.sub(l, l, r)
        return p384Field.isZero(l) == 1
    }
}
