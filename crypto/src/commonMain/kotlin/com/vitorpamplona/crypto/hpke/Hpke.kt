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
package com.vitorpamplona.crypto.hpke

import com.vitorpamplona.crypto.aes.AESGCM
import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.sha3.shake256
import com.vitorpamplona.crypto.xwing.XWing

/** An HPKE KEM (RFC 9180 §7.1): its identifier and sizes. */
public enum class HpkeKem(
    public val id: Int,
    public val secretSize: Int,
    public val encSize: Int,
    public val publicKeySize: Int,
    public val privateKeySize: Int,
) {
    /** DHKEM(X25519, HKDF-SHA256), RFC 9180. */
    DHKEM_X25519_HKDF_SHA256(0x0020, 32, 32, 32, 32),

    /** X-Wing (MLKEM768-X25519), draft-connolly-cfrg-xwing-kem-06 / draft-ietf-hpke-pq. */
    XWING(XWing.HPKE_KEM_ID, 32, XWing.CIPHERTEXT_SIZE, XWing.PUBLIC_KEY_SIZE, XWing.PRIVATE_KEY_SIZE),
}

/** An HPKE KDF (RFC 9180 §7.2). */
public enum class HpkeKdf(
    public val id: Int,
    internal val hmac: String,
    public val hashSize: Int,
) {
    HKDF_SHA256(0x0001, "HmacSHA256", 32),
    HKDF_SHA384(0x0002, "HmacSHA384", 48),
    HKDF_SHA512(0x0003, "HmacSHA512", 64),
}

/** An HPKE AEAD (RFC 9180 §7.3). [EXPORT_ONLY] contexts can export but not seal or open. */
public enum class HpkeAead(
    public val id: Int,
    public val keySize: Int,
    public val nonceSize: Int,
) {
    AES_128_GCM(0x0001, 16, 12),
    AES_256_GCM(0x0002, 32, 12),
    CHACHA20_POLY1305(0x0003, 32, 12),
    EXPORT_ONLY(0xFFFF, 0, 0),
}

/** The output of a single-shot [Hpke.seal]: the encapsulated key and the ciphertext. */
public class HpkeSealed(
    public val enc: ByteArray,
    public val ciphertext: ByteArray,
)

/**
 * RFC 9180 HPKE in Base mode (no PSK, no sender authentication) for one ciphersuite: a KEM, a
 * KDF and an AEAD. [seal] and [open] are the single-shot API (RFC 9180 §6.1); [setupSender] and
 * [setupReceiver] give a context for several messages and for [HpkeContext.export].
 *
 * Wrong sizes and failed authentication throw [IllegalArgumentException]; [openOrNull] returns
 * null for exactly the latter. A DHKEM shared secret that is all zero (a low-order public key)
 * throws, as RFC 9180 §7.1.4 requires.
 *
 * With [HpkeKem.XWING], a key used many times can be parsed once: the overloads that take an
 * [XWing.PublicKey] or an expanded [XWing.PrivateKey] skip the key's parsing or expansion on
 * every message.
 */
public class Hpke(
    public val kem: HpkeKem,
    public val kdf: HpkeKdf,
    public val aead: HpkeAead,
) {
    private val suiteId: ByteArray =
        "HPKE".encodeToByteArray() + i2osp(kem.id, 2) + i2osp(kdf.id, 2) + i2osp(aead.id, 2)
    private val kemSuiteId: ByteArray = "KEM".encodeToByteArray() + i2osp(kem.id, 2)

    /** A new KEM key pair: (private key, public key). */
    public fun generateKeyPair(): Pair<ByteArray, ByteArray> =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> X25519.generateKeyPair().let { it.privateKey to it.publicKey }
            HpkeKem.XWING -> XWing.generateKeyPair().let { it.privateKey to it.publicKey }
        }

    /**
     * DeriveKeyPair(ikm): (private key, public key). For DHKEM(X25519) it is RFC 9180 §7.1.3. For
     * X-Wing it is draft-ietf-hpke-pq's: the 32-byte private seed is
     * `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` under the KEM's suite id, that is
     * `SHAKE256(ikm || "HPKE-v1" || "KEM" || I2OSP(kem_id, 2) || I2OSP(13, 2) || "DeriveKeyPair" || I2OSP(32, 2), 32)`,
     * and the public key is the one X-Wing expands from that seed.
     */
    public fun deriveKeyPair(ikm: ByteArray): Pair<ByteArray, ByteArray> =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
                val dkpPrk = labeledExtract(kemSuiteId, ByteArray(0), "dkp_prk", ikm, HKDF_SHA256_KEM)
                val sk = labeledExpand(kemSuiteId, dkpPrk, "sk", ByteArray(0), 32, HKDF_SHA256_KEM)
                dkpPrk.fill(0)
                sk to X25519.publicFromPrivate(sk)
            }

            HpkeKem.XWING -> {
                val label = "DeriveKeyPair".encodeToByteArray()
                val labeled = ikm + VERSION + kemSuiteId + i2osp(label.size, 2) + label + i2osp(XWing.PRIVATE_KEY_SIZE, 2)
                val sk = shake256(labeled, XWing.PRIVATE_KEY_SIZE)
                labeled.fill(0)
                sk to XWing.publicKey(sk)
            }
        }

    /** The public key of [privateKey]. */
    public fun publicKey(privateKey: ByteArray): ByteArray =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> X25519.publicFromPrivate(privateKey)
            HpkeKem.XWING -> XWing.publicKey(privateKey)
        }

    /** SetupBaseS(pkR, info) with fresh ephemeral randomness: (enc, context). */
    public fun setupSender(
        recipientPublicKey: ByteArray,
        info: ByteArray,
    ): Pair<ByteArray, HpkeContext> = setupSender(recipientPublicKey, info, null)

    /**
     * SetupBaseS with a fixed ephemeral: for DHKEM(X25519) [ephemeral] is the ikmE that
     * DeriveKeyPair turns into the ephemeral key, for X-Wing the 64 bytes of encapsulation
     * randomness. For test vectors; never reuse one.
     */
    public fun setupSender(
        recipientPublicKey: ByteArray,
        info: ByteArray,
        ephemeral: ByteArray?,
    ): Pair<ByteArray, HpkeContext> {
        require(recipientPublicKey.size == kem.publicKeySize) { "HPKE recipient key must be ${kem.publicKeySize} bytes" }
        val (sharedSecret, enc) = encap(recipientPublicKey, ephemeral)
        val ctx = keySchedule(sharedSecret, info)
        sharedSecret.fill(0)
        return enc to ctx
    }

    /** SetupBaseR(enc, skR, info). */
    public fun setupReceiver(
        enc: ByteArray,
        recipientPrivateKey: ByteArray,
        info: ByteArray,
    ): HpkeContext {
        require(enc.size == kem.encSize) { "HPKE enc must be ${kem.encSize} bytes" }
        require(recipientPrivateKey.size == kem.privateKeySize) { "HPKE private key must be ${kem.privateKeySize} bytes" }
        val sharedSecret = decap(enc, recipientPrivateKey)
        val ctx = keySchedule(sharedSecret, info)
        sharedSecret.fill(0)
        return ctx
    }

    /** Single-shot SealBase. */
    public fun seal(
        recipientPublicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): HpkeSealed {
        val (enc, ctx) = setupSender(recipientPublicKey, info)
        return HpkeSealed(enc, ctx.seal(aad, plaintext))
    }

    /** Single-shot OpenBase; throws [IllegalArgumentException] when authentication fails. */
    public fun open(
        enc: ByteArray,
        recipientPrivateKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = setupReceiver(enc, recipientPrivateKey, info).open(aad, ciphertext)

    /** [open], returning null when authentication fails. */
    public fun openOrNull(
        enc: ByteArray,
        recipientPrivateKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? = setupReceiver(enc, recipientPrivateKey, info).openOrNull(aad, ciphertext)

    /** SetupBaseS to a parsed X-Wing [recipientPublicKey] with fresh randomness: (enc, context). */
    public fun setupSender(
        recipientPublicKey: XWing.PublicKey,
        info: ByteArray,
    ): Pair<ByteArray, HpkeContext> = setupSender(recipientPublicKey, info, null)

    /**
     * SetupBaseS to a parsed X-Wing [recipientPublicKey], with [ephemeral] the 64 bytes of
     * encapsulation randomness (or null for fresh ones): the same bytes as the byte-array
     * [setupSender], without parsing the key again. Throws [IllegalArgumentException] unless
     * [kem] is [HpkeKem.XWING].
     */
    public fun setupSender(
        recipientPublicKey: XWing.PublicKey,
        info: ByteArray,
        ephemeral: ByteArray?,
    ): Pair<ByteArray, HpkeContext> {
        require(kem == HpkeKem.XWING) { "an X-Wing key needs the X-Wing HPKE KEM" }
        val e = if (ephemeral != null) XWing.encapsulate(recipientPublicKey, ephemeral) else XWing.encapsulate(recipientPublicKey)
        val ctx = keySchedule(e.sharedSecret, info)
        e.sharedSecret.fill(0)
        return e.ciphertext to ctx
    }

    /**
     * SetupBaseR(enc, skR, info) with an expanded X-Wing [recipientPrivateKey]: the same context
     * as the byte-array [setupReceiver], without expanding the key again. Throws
     * [IllegalArgumentException] unless [kem] is [HpkeKem.XWING].
     */
    public fun setupReceiver(
        enc: ByteArray,
        recipientPrivateKey: XWing.PrivateKey,
        info: ByteArray,
    ): HpkeContext {
        require(kem == HpkeKem.XWING) { "an X-Wing key needs the X-Wing HPKE KEM" }
        require(enc.size == kem.encSize) { "HPKE enc must be ${kem.encSize} bytes" }
        val sharedSecret = XWing.decapsulate(recipientPrivateKey, enc)
        val ctx = keySchedule(sharedSecret, info)
        sharedSecret.fill(0)
        return ctx
    }

    /** Single-shot SealBase to a parsed X-Wing [recipientPublicKey]. */
    public fun seal(
        recipientPublicKey: XWing.PublicKey,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): HpkeSealed {
        val (enc, ctx) = setupSender(recipientPublicKey, info)
        return HpkeSealed(enc, ctx.seal(aad, plaintext))
    }

    /** Single-shot OpenBase with an expanded X-Wing [recipientPrivateKey]; throws [IllegalArgumentException] when authentication fails. */
    public fun open(
        enc: ByteArray,
        recipientPrivateKey: XWing.PrivateKey,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = setupReceiver(enc, recipientPrivateKey, info).open(aad, ciphertext)

    /** [open] with an expanded X-Wing key, returning null when authentication fails. */
    public fun openOrNull(
        enc: ByteArray,
        recipientPrivateKey: XWing.PrivateKey,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? = setupReceiver(enc, recipientPrivateKey, info).openOrNull(aad, ciphertext)

    private fun encap(
        pkR: ByteArray,
        ephemeral: ByteArray?,
    ): Pair<ByteArray, ByteArray> =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
                val (skE, pkE) = if (ephemeral != null) deriveKeyPair(ephemeral) else X25519.generateKeyPair().let { it.privateKey to it.publicKey }
                // dh throws for a low-order pkR: skE is wiped either way.
                try {
                    val dh = X25519.dh(skE, pkR)
                    try {
                        extractAndExpand(dh, pkE + pkR) to pkE
                    } finally {
                        dh.fill(0)
                    }
                } finally {
                    skE.fill(0)
                }
            }

            HpkeKem.XWING -> {
                val e = if (ephemeral != null) XWing.encapsulate(pkR, ephemeral) else XWing.encapsulate(pkR)
                e.sharedSecret to e.ciphertext
            }
        }

    private fun decap(
        enc: ByteArray,
        skR: ByteArray,
    ): ByteArray =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
                val dh = X25519.dh(skR, enc)
                try {
                    extractAndExpand(dh, enc + X25519.publicFromPrivate(skR))
                } finally {
                    dh.fill(0)
                }
            }

            HpkeKem.XWING -> {
                XWing.decapsulate(skR, enc)
            }
        }

    private fun extractAndExpand(
        dh: ByteArray,
        kemContext: ByteArray,
    ): ByteArray {
        val prk = labeledExtract(kemSuiteId, ByteArray(0), "eae_prk", dh, HKDF_SHA256_KEM)
        val ss = labeledExpand(kemSuiteId, prk, "shared_secret", kemContext, kem.secretSize, HKDF_SHA256_KEM)
        prk.fill(0)
        return ss
    }

    private fun keySchedule(
        sharedSecret: ByteArray,
        info: ByteArray,
    ): HpkeContext {
        val hkdf = Hkdf(kdf.hmac)
        val pskIdHash = labeledExtract(suiteId, ByteArray(0), "psk_id_hash", ByteArray(0), hkdf)
        val infoHash = labeledExtract(suiteId, ByteArray(0), "info_hash", info, hkdf)
        val context = byteArrayOf(MODE_BASE.toByte()) + pskIdHash + infoHash
        val secret = labeledExtract(suiteId, sharedSecret, "secret", ByteArray(0), hkdf)
        val key = labeledExpand(suiteId, secret, "key", context, aead.keySize, hkdf)
        val baseNonce = labeledExpand(suiteId, secret, "base_nonce", context, aead.nonceSize, hkdf)
        val exporter = labeledExpand(suiteId, secret, "exp", context, kdf.hashSize, hkdf)
        secret.fill(0)
        return HpkeContext(aead, key, baseNonce, exporter, suiteId, hkdf)
    }

    internal companion object {
        const val MODE_BASE = 0x00
        val HKDF_SHA256_KEM = Hkdf("HmacSHA256")
        private val VERSION = "HPKE-v1".encodeToByteArray()

        fun i2osp(
            value: Int,
            length: Int,
        ): ByteArray = ByteArray(length) { i -> (value ushr (8 * (length - 1 - i))).toByte() }

        fun labeledExtract(
            suiteId: ByteArray,
            salt: ByteArray,
            label: String,
            ikm: ByteArray,
            hkdf: Hkdf,
        ): ByteArray {
            val labeled = VERSION + suiteId + label.encodeToByteArray() + ikm
            val out = hkdf.extract(labeled, salt)
            labeled.fill(0)
            return out
        }

        fun labeledExpand(
            suiteId: ByteArray,
            prk: ByteArray,
            label: String,
            info: ByteArray,
            length: Int,
            hkdf: Hkdf,
        ): ByteArray {
            if (length == 0) return ByteArray(0)
            val labeled = i2osp(length, 2) + VERSION + suiteId + label.encodeToByteArray() + info
            return hkdf.expand(prk, labeled, length)
        }
    }
}

/**
 * An HPKE encryption context (RFC 9180 §5.2): seals or opens a sequence of messages, each with
 * the next nonce, and exports secrets. A sender's context only seals and a receiver's only
 * opens, by convention; both can export.
 *
 * Not thread-safe: [seal] and [open] read and advance one sequence number, so two threads
 * sealing on the same context could encrypt two messages under the same nonce, which breaks
 * the AEAD. Use one context per sender (or serialize the calls). An [HpkeAead.EXPORT_ONLY]
 * context throws [IllegalArgumentException] on [seal] and [open], and so does a context whose
 * sequence number is exhausted (RFC 9180's MessageLimitReachedError).
 */
public class HpkeContext internal constructor(
    private val aead: HpkeAead,
    private val key: ByteArray,
    private val baseNonce: ByteArray,
    private val exporterSecret: ByteArray,
    private val suiteId: ByteArray,
    private val hkdf: Hkdf,
) {
    /** The next message's sequence number; internal so tests can start near the limit. */
    internal var sequence = 0L

    public fun seal(
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        require(aead != HpkeAead.EXPORT_ONLY) { "export-only HPKE context cannot seal" }
        val nonce = nextNonce()
        val ct =
            when (aead) {
                HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM -> AESGCM(key, nonce).encrypt(plaintext, aad)
                HpkeAead.CHACHA20_POLY1305 -> ChaCha20Poly1305.encrypt(plaintext, aad, nonce, key)
                HpkeAead.EXPORT_ONLY -> throw IllegalArgumentException("export-only HPKE context cannot seal")
            }
        sequence++
        return ct
    }

    public fun open(
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = openOrNull(aad, ciphertext) ?: throw IllegalArgumentException("HPKE authentication failed")

    public fun openOrNull(
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? {
        require(aead != HpkeAead.EXPORT_ONLY) { "export-only HPKE context cannot open" }
        val nonce = nextNonce()
        val pt =
            when (aead) {
                HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM -> AESGCM(key, nonce).decryptOrNull(ciphertext, aad)
                HpkeAead.CHACHA20_POLY1305 -> ChaCha20Poly1305.decryptOrNull(ciphertext, aad, nonce, key)
                HpkeAead.EXPORT_ONLY -> throw IllegalArgumentException("export-only HPKE context cannot open")
            }
        if (pt != null) sequence++
        return pt
    }

    /** Export(exporter_context, L): a secret of [length] bytes bound to this context. */
    public fun export(
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray {
        require(length in 0..255 * hkdf.hashLen) { "HPKE export length out of range" }
        return Hpke.labeledExpand(suiteId, exporterSecret, "sec", exporterContext, length, hkdf)
    }

    private fun nextNonce(): ByteArray {
        // The counter must not wrap: a wrapped sequence number would reuse nonces.
        require(sequence != Long.MAX_VALUE) { "HPKE message limit reached" }
        val nonce = baseNonce.copyOf()
        for (i in 0 until 8) {
            val idx = nonce.size - 1 - i
            nonce[idx] = (nonce[idx].toInt() xor (sequence ushr (8 * i)).toInt()).toByte()
        }
        return nonce
    }
}
