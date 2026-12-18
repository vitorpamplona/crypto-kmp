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
package com.vitorpamplona.crypto.curve25519

import com.vitorpamplona.crypto.PlatformKeySlot
import com.vitorpamplona.crypto.equalsConstantTime
import com.vitorpamplona.crypto.random.RandomInstance

/*
 * The Montgomery ladder follows TweetNaCl's crypto_scalarmult by Daniel J.
 * Bernstein, Bernard van Gastel, Wesley Janssen, Tanja Lange, Peter Schwabe and
 * Sjaak Smetsers (public domain), over the ref10-style field in
 * [Curve25519Field], with the conditional swaps merged as in RFC 7748 §5.
 * Public keys come from ref10's fixed-base multiplication in [Ed25519Group].
 */

/**
 * X25519 Diffie-Hellman key exchange (RFC 7748).
 *
 * The shared secret is a pure-Kotlin Montgomery ladder, with TweetNaCl's
 * structure over [Curve25519Field]'s ref10-style radix-2^25.5 field, except on
 * an Android whose platform provider has X25519 (BoringSSL, through JCA's XDH
 * with raw or RFC 8410-encoded keys), which runs once it has matched the ladder
 * on fixed vectors. A JVM keeps the ladder: OpenJDK's XDH is pure Java and slower.
 * Public keys come from Ed25519's fixed-base multiplication everywhere.
 * `dh()` rejects an all-zero shared secret per RFC 7748 §6.1. The ladder relies
 * on branch-free, mask-based selection but, being pure Kotlin, carries no
 * hardware constant-time guarantee.
 */
public object X25519 {
    private const val KEY_LENGTH = 32

    /**
     * Generate a new X25519 key pair.
     * @return pair of (privateKey: 32 bytes, publicKey: 32 bytes)
     */
    public fun generateKeyPair(): X25519KeyPair {
        val privateKey = RandomInstance.bytes(KEY_LENGTH)
        val publicKey = publicFromPrivate(privateKey)
        return X25519KeyPair(privateKey, publicKey)
    }

    /**
     * Perform X25519 Diffie-Hellman key agreement.
     *
     * The public key is taken as RFC 7748 §5 says: the top bit is ignored and a
     * u-coordinate at or above p is used as is, which reduces it mod p.
     *
     * @param privateKey 32-byte private key
     * @param publicKey 32-byte public key
     * @return 32-byte shared secret
     * @throws IllegalArgumentException if either key is not 32 bytes, or if the
     *   shared secret is all zeros, which happens exactly when [publicKey] is a
     *   point of small order (RFC 7748 §6.1). The check runs in constant time.
     */
    public fun dh(
        privateKey: ByteArray,
        publicKey: ByteArray,
    ): ByteArray {
        require(privateKey.size == KEY_LENGTH) { "Private key must be 32 bytes" }
        require(publicKey.size == KEY_LENGTH) { "Public key must be 32 bytes" }

        val result = platformX25519?.scalarMult(privateKey, publicKey) ?: scalarmult(privateKey, publicKey)

        // OR every byte together: an early exit would leak how many leading
        // bytes of the shared secret are zero.
        var acc = 0
        for (b in result) acc = acc or b.toInt()
        require(acc != 0) { "DH produced all-zero shared secret (small-order public key)" }

        return result
    }

    /**
     * X25519(k, u) without [dh]'s all-zero check, for constructions that hash the shared
     * secret together with both public values and so accept a low-order [publicKey] (X-Wing,
     * draft-connolly-cfrg-xwing-kem §5.3). Same constant-time ladder as [dh].
     */
    internal fun dhUnchecked(
        privateKey: ByteArray,
        publicKey: ByteArray,
    ): ByteArray {
        require(privateKey.size == KEY_LENGTH) { "Private key must be 32 bytes" }
        require(publicKey.size == KEY_LENGTH) { "Public key must be 32 bytes" }
        return platformX25519?.scalarMult(privateKey, publicKey) ?: scalarmult(privateKey, publicKey)
    }

    /**
     * [dhUnchecked] for a private key used many times (X-Wing's prepared key): the platform
     * backend's parsed key is kept in [slot], made on first use, so it is not imported again.
     */
    internal fun dhUnchecked(
        slot: PlatformKeySlot,
        privateKey: ByteArray,
        publicKey: ByteArray,
    ): ByteArray {
        require(privateKey.size == KEY_LENGTH) { "Private key must be 32 bytes" }
        require(publicKey.size == KEY_LENGTH) { "Public key must be 32 bytes" }
        platformX25519?.let { backend ->
            val handle = slot.get(backend) { backend.privateKey(privateKey) }
            if (handle != null) backend.scalarMult(handle, publicKey)?.let { return it }
        }
        return scalarmult(privateKey, publicKey)
    }

    /**
     * Derive the public key from a private key.
     *
     * This is X25519(k, 9), computed on the Edwards form of the curve with
     * [Ed25519Group.scalarMultBase]'s precomputed table rather than with the
     * ladder: the base point u = 9 is the image of Ed25519's B, and the map
     * from (x, y) to u = (1 + y) / (1 - y) respects the group law, so
     * X25519(k, 9) is the u of [k]B. k is the clamped scalar taken whole, not
     * reduced mod L, exactly as the ladder takes it; its top bit is clear,
     * which the fixed-base multiplication needs. [k]B is never the identity
     * (where 1 - y = 0), since L does not divide a clamped k.
     *
     * @param privateKey 32-byte private key
     * @return 32-byte public key
     */
    public fun publicFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_LENGTH) { "Private key must be 32 bytes" }
        val k = clamp(privateKey)
        val point = GeP3()
        Ed25519Group.scalarMultBase(point, k)

        // u = (1 + y) / (1 - y) = (Z + Y) / (Z - Y)
        val num = LongArray(Curve25519Field.LIMBS)
        val den = LongArray(Curve25519Field.LIMBS)
        Curve25519Field.addInto(num, point.z, point.y)
        Curve25519Field.subInto(den, point.z, point.y)
        Curve25519Field.inv25519Into(den, den)
        Curve25519Field.mulInto(num, num, den)
        val out = Curve25519Field.pack25519(num)

        k.fill(0)
        point.wipe()
        num.fill(0)
        den.fill(0)
        return out
    }

    /** A copy of [n], clamped per RFC 7748 §5. */
    private fun clamp(n: ByteArray): ByteArray {
        val z = n.copyOf()
        z[0] = (z[0].toInt() and 248).toByte()
        z[31] = ((z[31].toInt() and 127) or 64).toByte()
        return z
    }

    /**
     * X25519 scalar multiplication via Montgomery ladder (RFC 7748).
     *
     * Computes [n]P on Curve25519 in Montgomery form.
     * Based on the TweetNaCl algorithm by Bernstein et al.
     */
    private fun scalarmult(
        n: ByteArray,
        p: ByteArray,
    ): ByteArray {
        val z = clamp(n)

        val x = Curve25519Field.unpack25519(p)
        val a = Curve25519Field.GF1.copyOf()
        val b = x.copyOf()
        val c = Curve25519Field.GF0.copyOf()
        val d = Curve25519Field.GF1.copyOf()

        // The ladder's entire working set, allocated ONCE. Every field
        // operation in the loop writes into one of these, so 255 iterations
        // allocate nothing at all — where the allocating form produced a fresh
        // element per operation, about 1.3 MB of garbage per call.
        val e = LongArray(10)
        val f = LongArray(10)
        val g = LongArray(10)
        val h = LongArray(10)
        val dd = LongArray(10)
        val ff = LongArray(10)
        val da = LongArray(10)
        val cb = LongArray(10)
        val cc = LongArray(10)
        val tmp = LongArray(10)

        // TweetNaCl swaps a with b and c with d before every step and back
        // after it. RFC 7748's ladder defers the swap back instead: two
        // neighbouring bits that agree cancel, so each step swaps once, by the
        // XOR of its bit and the previous one, and a last swap after the loop
        // undoes the final bit's.
        var swap = 0L
        for (i in 254 downTo 0) {
            val r = ((z[i shr 3].toInt() shr (i and 7)) and 1).toLong()
            swap = swap xor r
            Curve25519Field.sel25519(a, b, swap)
            Curve25519Field.sel25519(c, d, swap)
            swap = r

            // a, b, c and d are read only by these four lines; from here on
            // they are dead and can be overwritten with the new values.
            Curve25519Field.addInto(e, a, c)
            Curve25519Field.subInto(g, a, c)
            Curve25519Field.addInto(f, b, d)
            Curve25519Field.subInto(h, b, d)

            Curve25519Field.sqrInto(dd, e)
            Curve25519Field.sqrInto(ff, g)
            Curve25519Field.mulInto(da, h, e)
            Curve25519Field.mulInto(cb, f, g)

            // e := da + cb and g := da - cb. Reusing e and g is safe: both
            // held inputs to the four products above, which are now computed.
            Curve25519Field.addInto(e, da, cb)
            Curve25519Field.subInto(g, da, cb)

            Curve25519Field.sqrInto(b, e)
            Curve25519Field.sqrInto(g, g)
            Curve25519Field.mulInto(d, g, x)

            Curve25519Field.mulInto(a, dd, ff)
            Curve25519Field.subInto(cc, dd, ff)
            Curve25519Field.mulA24Into(tmp, cc)
            Curve25519Field.addInto(tmp, dd, tmp)
            Curve25519Field.mulInto(c, cc, tmp)
        }
        Curve25519Field.sel25519(a, b, swap)
        Curve25519Field.sel25519(c, d, swap)

        // c := 1/c, then a := a/c.
        Curve25519Field.inv25519Into(c, c)
        Curve25519Field.mulInto(a, a, c)
        val out = Curve25519Field.pack25519(a)

        // The clamped scalar and every element the ladder touched: a holds the
        // result, and the rest are steps on the way to it.
        z.fill(0)
        for (t in arrayOf(a, b, c, d, e, f, g, h, dd, ff, da, cb, cc, tmp)) t.fill(0)
        return out
    }
}

/**
 * An X25519 key pair: a 32-byte [privateKey] scalar and its 32-byte [publicKey]
 * u-coordinate.
 *
 * Equality and hash code go by the key bytes, not by array identity; the
 * private keys are compared in constant time. [toString] prints no key bytes,
 * so a pair that ends up in a log or an exception message leaks nothing.
 */
public data class X25519KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is X25519KeyPair) return false
        return privateKey.equalsConstantTime(other.privateKey) && publicKey.contentEquals(other.publicKey)
    }

    override fun hashCode(): Int {
        var result = privateKey.contentHashCode()
        result = 31 * result + publicKey.contentHashCode()
        return result
    }

    override fun toString(): String = "X25519KeyPair(privateKey=<${privateKey.size} bytes>, publicKey=<${publicKey.size} bytes>)"
}
