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
package com.vitorpamplona.crypto.fullvectors

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mldsa.MlDsaCore
import com.vitorpamplona.crypto.mldsa.MlDsaPoly
import com.vitorpamplona.crypto.mldsa.MlDsaPrivateKey
import com.vitorpamplona.crypto.mldsa.MlDsaPublicKey
import com.vitorpamplona.crypto.sha3.Shake
import kotlin.math.abs
import kotlin.test.Test

/**
 * Every ML-DSA-44 and ML-DSA-87 vector of NIST ACVP (keyGen, sigGen FIPS204 and FIPS204-tr1, sigVer),
 * Wycheproof (sign with seed, sign with an expanded key, verify) and CCTV's accumulated tests.
 * HashML-DSA (pre-hash) groups and ML-DSA-65 are counted as not applicable.
 *
 * Signing is checked through each interface ACVP names: the external one through
 * ML-DSA.Sign_internal on M' = 0 || |ctx| || ctx || M (and the public [MlDsa44.sign] for the
 * deterministic groups), the internal one on M' directly, and external mu through
 * [MlDsaCore.signMu]; every signature produced is verified again.
 */
class MlDsaFullVectorsTest {
    private val zeros32 = ByteArray(32)

    /** The public and internal calls of one parameter set, with parsed keys as the core's own. */
    private class Dsa(
        private val core: MlDsaCore,
        val sign: (ByteArray, ByteArray, ByteArray) -> ByteArray,
        val verify: (ByteArray, ByteArray, ByteArray, ByteArray) -> Boolean,
    ) {
        val publicKeySize = core.publicKeySize

        fun keyPairFromSeed(seed: ByteArray) = core.keyPairFromSeed(seed)

        fun privateKey(sk: ByteArray) = core.privateKey(sk)

        fun publicKey(pk: ByteArray) = core.publicKey(pk)

        fun sign(
            sk: MlDsaPrivateKey,
            msg: ByteArray,
            ctx: ByteArray,
        ) = core.sign(sk, msg, ctx, deterministic = true)

        fun verify(
            pk: MlDsaPublicKey,
            msg: ByteArray,
            sig: ByteArray,
            ctx: ByteArray,
        ) = core.verify(pk, msg, sig, ctx)

        fun signInternal(
            sk: ByteArray,
            m: ByteArray,
            rnd: ByteArray,
        ) = core.signInternal(sk, m, rnd)

        fun signInternal(
            sk: MlDsaPrivateKey,
            m: ByteArray,
            rnd: ByteArray,
        ) = core.signInternal(sk, m, rnd)

        fun signMu(
            sk: ByteArray,
            mu: ByteArray,
            rnd: ByteArray,
        ) = core.signMu(sk, mu, rnd)

        fun signMu(
            sk: MlDsaPrivateKey,
            mu: ByteArray,
            rnd: ByteArray,
        ) = core.signMu(sk, mu, rnd)

        fun verifyInternal(
            pk: ByteArray,
            m: ByteArray,
            sig: ByteArray,
        ) = core.verifyInternal(pk, m, sig)

        fun verifyInternal(
            pk: MlDsaPublicKey,
            m: ByteArray,
            sig: ByteArray,
        ) = core.verifyInternal(pk, m, sig)

        fun verifyMu(
            pk: ByteArray,
            mu: ByteArray,
            sig: ByteArray,
        ) = core.verifyMu(pk, mu, sig)

        fun verifyMu(
            pk: MlDsaPublicKey,
            mu: ByteArray,
            sig: ByteArray,
        ) = core.verifyMu(pk, mu, sig)
    }

    private val sets =
        mapOf(
            "ML-DSA-44" to
                Dsa(
                    MlDsa44.core,
                    { sk, msg, ctx -> MlDsa44.sign(sk, msg, ctx, deterministic = true) },
                    { pk, msg, sig, ctx -> MlDsa44.verify(pk, msg, sig, ctx) },
                ),
            "ML-DSA-87" to
                Dsa(
                    MlDsa87.core,
                    { sk, msg, ctx -> MlDsa87.sign(sk, msg, ctx, deterministic = true) },
                    { pk, msg, sig, ctx -> MlDsa87.verify(pk, msg, sig, ctx) },
                ),
        )

    private fun messagePrime(
        msg: ByteArray,
        ctx: ByteArray,
    ): ByteArray = byteArrayOf(0, ctx.size.toByte()) + ctx + msg

    @Test
    fun acvpKeyGen() {
        val report = VectorReport("ML-DSA")
        val doc = Corpus.json("${Corpus.ACVP}/ML-DSA-keyGen-FIPS204/internalProjection.json").obj()
        for (g in doc.objs("testGroups")) {
            val ps = g.str("parameterSet")
            val s = report.set("ACVP", "keyGen FIPS204 tg${g.int("tgId")} $ps")
            val dsa = sets[ps]
            if (dsa == null) {
                s.na("$ps not implemented", g.list("tests").size)
                continue
            }
            for (t in g.objs("tests")) {
                s.check("tcId=${t.int("tcId")}") {
                    val kp = dsa.keyPairFromSeed(t.bytes("seed"))
                    diff("pk", kp.publicKey, t.str("pk")) ?: diff("sk", kp.privateKey, t.str("sk"))
                }
            }
        }
        report.finish()
    }

    private fun groupName(g: Map<String, Any?>): String =
        buildString {
            append("tg${g.int("tgId")} ${g.str("parameterSet")} ${g.str("signatureInterface")}")
            if (g["preHash"] != null) append(" ${g.str("preHash")}")
            if (g["externalMu"] == true) append(" mu")
            g.strOrNull("keyFormat")?.let { append(" key=$it") }
            if (g.containsKey("deterministic")) append(if (g.bool("deterministic")) " deterministic" else " hedged")
            g.strOrNull("cornerCase")?.takeIf { it != "none" }?.let { append(" corner=$it") }
        }

    @Test
    fun acvpSigGen() {
        val report = VectorReport("ML-DSA")
        for (rev in listOf("ML-DSA-sigGen-FIPS204", "ML-DSA-sigGen-FIPS204-tr1")) {
            val doc = Corpus.json("${Corpus.ACVP}/$rev/internalProjection.json").obj()
            for (g in doc.objs("testGroups")) {
                val ps = g.str("parameterSet")
                val s = report.set("ACVP", "${rev.removePrefix("ML-DSA-")} ${groupName(g)}")
                val n = g.list("tests").size
                val dsa = sets[ps]
                if (dsa == null) {
                    s.na("$ps not implemented", n)
                    continue
                }
                if (g.strOrNull("preHash") == "preHash") {
                    s.na("HashML-DSA (pre-hash) not implemented", n)
                    continue
                }
                val deterministic = g.bool("deterministic")
                val iface = g.str("signatureInterface")
                val mu = g["externalMu"] == true
                for (t in g.objs("tests")) {
                    s.check("tcId=${t.int("tcId")}") {
                        val sk =
                            if (g.strOrNull("keyFormat") == "seed") {
                                val kp = dsa.keyPairFromSeed(t.bytes("seed"))
                                diff("sk from seed", kp.privateKey, t.str("sk"))?.let { return@check it }
                                diff("pk from seed", kp.publicKey, t.str("pk"))?.let { return@check it }
                                kp.privateKey
                            } else {
                                t.bytes("sk")
                            }
                        val pk = t.bytes("pk")
                        val rnd = if (deterministic) zeros32 else t.bytes("rnd")
                        val want = t.str("signature")
                        parsedSign(dsa, sk, pk, mu, iface, t, rnd, want)?.let { return@check it }
                        when {
                            mu -> {
                                val sig = dsa.signMu(sk, t.bytes("mu"), rnd)
                                diff("signature", sig, want) ?: if (dsa.verifyMu(pk, t.bytes("mu"), sig)) null else "verifyMu rejected it"
                            }

                            iface == "internal" -> {
                                val sig = dsa.signInternal(sk, t.bytes("message"), rnd)
                                diff("signature", sig, want) ?: if (dsa.verifyInternal(pk, t.bytes("message"), sig)) null else "verifyInternal rejected it"
                            }

                            else -> {
                                val msg = t.bytes("message")
                                val ctx = t.bytes("context")
                                val sig = dsa.signInternal(sk, messagePrime(msg, ctx), rnd)
                                diff("signature", sig, want)
                                    ?: (if (deterministic) diff("sign(deterministic)", dsa.sign(sk, msg, ctx), want) else null)
                                    ?: if (dsa.verify(pk, msg, sig, ctx)) null else "verify rejected it"
                            }
                        }
                    }
                }
            }
        }
        report.finish()
    }

    /** One ACVP sigGen case through the parsed keys: null when it signs the vector's bytes and verifies. */
    private fun parsedSign(
        dsa: Dsa,
        sk: ByteArray,
        pk: ByteArray,
        mu: Boolean,
        iface: String,
        t: Map<String, Any?>,
        rnd: ByteArray,
        want: String,
    ): String? {
        val key = dsa.privateKey(sk)
        val pkey = dsa.publicKey(pk)
        return when {
            mu -> {
                val sig = dsa.signMu(key, t.bytes("mu"), rnd)
                diff("signature (parsed key)", sig, want) ?: if (dsa.verifyMu(pkey, t.bytes("mu"), sig)) null else "verifyMu (parsed key) rejected it"
            }

            iface == "internal" -> {
                val sig = dsa.signInternal(key, t.bytes("message"), rnd)
                diff("signature (parsed key)", sig, want) ?: if (dsa.verifyInternal(pkey, t.bytes("message"), sig)) null else "verifyInternal (parsed key) rejected it"
            }

            else -> {
                val msg = t.bytes("message")
                val ctx = t.bytes("context")
                val sig = dsa.signInternal(key, messagePrime(msg, ctx), rnd)
                diff("signature (parsed key)", sig, want) ?: if (dsa.verify(pkey, msg, sig, ctx)) null else "verify (parsed key) rejected it"
            }
        }
    }

    @Test
    fun acvpSigVer() {
        val report = VectorReport("ML-DSA")
        val doc = Corpus.json("${Corpus.ACVP}/ML-DSA-sigVer-FIPS204/internalProjection.json").obj()
        for (g in doc.objs("testGroups")) {
            val ps = g.str("parameterSet")
            val s = report.set("ACVP", "sigVer FIPS204 ${groupName(g)}")
            val n = g.list("tests").size
            val dsa = sets[ps]
            if (dsa == null) {
                s.na("$ps not implemented", n)
                continue
            }
            if (g.strOrNull("preHash") == "preHash") {
                s.na("HashML-DSA (pre-hash) not implemented", n)
                continue
            }
            for (t in g.objs("tests")) {
                s.check("tcId=${t.int("tcId")} (${t.strOrNull("reason")})") {
                    val pk = t.bytes("pk")
                    val sig = t.bytes("signature")
                    val got =
                        when {
                            g["externalMu"] == true -> dsa.verifyMu(pk, t.bytes("mu"), sig)
                            g.str("signatureInterface") == "internal" -> dsa.verifyInternal(pk, t.bytes("message"), sig)
                            else -> dsa.verify(pk, t.bytes("message"), sig, t.bytes("context"))
                        }
                    val key = dsa.publicKey(pk)
                    val parsed =
                        when {
                            g["externalMu"] == true -> dsa.verifyMu(key, t.bytes("mu"), sig)
                            g.str("signatureInterface") == "internal" -> dsa.verifyInternal(key, t.bytes("message"), sig)
                            else -> dsa.verify(key, t.bytes("message"), sig, t.bytes("context"))
                        }
                    val want = t.bool("testPassed")
                    if (got != want) {
                        "verify returned $got, want $want"
                    } else if (parsed != want) {
                        "verify (parsed key) returned $parsed, want $want"
                    } else {
                        null
                    }
                }
            }
        }
        report.finish()
    }

    @Test
    fun wycheproof() {
        val report = VectorReport("ML-DSA")

        fun Map<String, Any?>.id() = "tcId=${int("tcId")} ${str("result")}${strOrNull("comment")?.let { " ($it)" } ?: ""} ${this["flags"] ?: "[]"}"

        for ((name, kind) in sets.keys.flatMap { listOf(it to "sign_seed_test", it to "sign_noseed_test") }) {
            val dsa = sets.getValue(name)
            val file = "mldsa_${name.takeLast(2)}_$kind"
            val s = report.set("Wycheproof", file)
            for (g in Corpus.json("${Corpus.WYCHEPROOF}/$file.json").obj().objs("testGroups")) {
                val pk = g.strOrNull("publicKey")?.let { unhex(it) }
                for (t in g.objs("tests")) {
                    val msg = t.strOrNull("msg")?.let { unhex(it) }
                    val ctx = t.strOrNull("ctx")?.let { unhex(it) } ?: ByteArray(0)
                    val mu = t.strOrNull("mu")?.let { unhex(it) }
                    val rnd = t.strOrNull("rnd")?.let { unhex(it) }
                    if (t.str("result") != "valid") {
                        s.check(t.id()) {
                            val rejected =
                                rejects {
                                    val sk = if (g.containsKey("privateSeed")) dsa.keyPairFromSeed(g.bytes("privateSeed")).privateKey else g.bytes("privateKey")
                                    if (msg != null) dsa.sign(sk, msg, ctx) else dsa.signMu(sk, mu!!, rnd ?: zeros32)
                                }
                            val rejectedParsed =
                                rejects {
                                    val sk = if (g.containsKey("privateSeed")) dsa.keyPairFromSeed(g.bytes("privateSeed")).privateKey else g.bytes("privateKey")
                                    val key = dsa.privateKey(sk)
                                    if (msg != null) dsa.sign(key, msg, ctx) else dsa.signMu(key, mu!!, rnd ?: zeros32)
                                }
                            if (!rejected) {
                                "signing succeeded"
                            } else if (!rejectedParsed) {
                                "signing (parsed key) succeeded"
                            } else {
                                null
                            }
                        }
                        continue
                    }
                    if (msg == null && mu == null) {
                        s.na("neither msg nor mu", 1)
                        continue
                    }
                    s.check(t.id()) {
                        val sk =
                            if (g.containsKey("privateSeed")) {
                                val kp = dsa.keyPairFromSeed(g.bytes("privateSeed"))
                                if (pk != null) diff("public key from seed", kp.publicKey, pk.hex())?.let { return@check it }
                                kp.privateKey
                            } else {
                                g.bytes("privateKey")
                            }
                        val want = t.str("sig")
                        val r = rnd ?: zeros32
                        var problem: String? = null
                        if (msg != null) {
                            val sig = dsa.signInternal(sk, messagePrime(msg, ctx), r)
                            problem = diff("signature (msg, ctx)", sig, want)
                            if (problem == null && rnd == null) problem = diff("sign(deterministic)", dsa.sign(sk, msg, ctx), want)
                            if (problem == null && pk != null && !dsa.verify(pk, msg, sig, ctx)) problem = "verify rejected it"
                        }
                        if (problem == null && mu != null) {
                            val sig = dsa.signMu(sk, mu, r)
                            problem = diff("signature (mu)", sig, want)
                            if (problem == null && pk != null && !dsa.verifyMu(pk, mu, sig)) problem = "verifyMu rejected it"
                        }
                        if (problem == null) {
                            val key = dsa.privateKey(sk)
                            val pkey = pk?.let { dsa.publicKey(it) }
                            val sig = if (msg != null) dsa.signInternal(key, messagePrime(msg, ctx), r) else dsa.signMu(key, mu!!, r)
                            problem = diff("signature (parsed key)", sig, want)
                            if (problem == null && msg != null && rnd == null) problem = diff("sign(deterministic, parsed key)", dsa.sign(key, msg, ctx), want)
                            if (problem == null && pkey != null && msg != null && !dsa.verify(pkey, msg, sig, ctx)) problem = "verify (parsed key) rejected it"
                            if (problem == null && pkey != null && msg == null && !dsa.verifyMu(pkey, mu!!, sig)) problem = "verifyMu (parsed key) rejected it"
                        }
                        problem
                    }
                }
            }
        }

        for ((name, dsa) in sets) {
            val file = "mldsa_${name.takeLast(2)}_verify_test"
            val v = report.set("Wycheproof", file)
            for (g in Corpus.json("${Corpus.WYCHEPROOF}/$file.json").obj().objs("testGroups")) {
                val pk = g.bytes("publicKey")
                for (t in g.objs("tests")) {
                    v.check(t.id()) {
                        val ctx = t.strOrNull("ctx")?.let { unhex(it) } ?: ByteArray(0)
                        val got = dsa.verify(pk, t.bytes("msg"), t.bytes("sig"), ctx)
                        // A key of the wrong length does not parse; the byte call returns false for it.
                        val parsed = pk.size == dsa.publicKeySize && dsa.verify(dsa.publicKey(pk), t.bytes("msg"), t.bytes("sig"), ctx)
                        val want = t.str("result") == "valid"
                        if (got != want) {
                            "verify returned $got"
                        } else if (parsed != want) {
                            "verify (parsed key) returned $parsed"
                        } else {
                            null
                        }
                    }
                }
            }
        }
        report.finish()
    }

    @Test
    fun cctvAccumulated() {
        val report = VectorReport("ML-DSA")
        val dsa44 = sets.getValue("ML-DSA-44")
        val dsa87 = sets.getValue("ML-DSA-87")
        val s = report.set("CCTV", "accumulated ML-DSA-44 keygen + sign + verify")
        s.check("100 iterations") { diff("hash", accumulated(dsa44, 100), "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4") }
        s.check("10 000 iterations") { diff("hash", accumulated(dsa44, 10_000), "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143") }
        s.check("10 000 iterations, parsed keys") { diff("hash", accumulated(dsa44, 10_000, parsedKeys = true), "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143") }
        s.na("60 000 000 iterations (days of CPU; CCTV's development run)", 1)
        val s87 = report.set("CCTV", "accumulated ML-DSA-87 keygen + sign + verify")
        s87.check("100 iterations") { diff("hash", accumulated(dsa87, 100), "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b") }
        s87.check("10 000 iterations") { diff("hash", accumulated(dsa87, 10_000), "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60") }
        s87.check("10 000 iterations, parsed keys") { diff("hash", accumulated(dsa87, 10_000, parsedKeys = true), "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60") }
        s87.na("60 000 000 iterations (days of CPU; CCTV's development run)", 1)
        report.set("CCTV", "accumulated ML-DSA-65").na("parameter set not implemented", 3)

        val f = report.set("CCTV", "accumulated field operations (every r in Z_q)")
        f.check("mod+-, Power2Round, Decompose/HighBits/LowBits, UseHint") { diff("hash", fieldOperations(), "f930663417278156ab05d940294a77210a809c924d8ab63ec72f4526247602c7") }
        report.finish()
    }

    /** Seeds from one SHAKE128, public keys and deterministic empty-message signatures into another. */
    private fun accumulated(
        dsa: Dsa,
        n: Int,
        parsedKeys: Boolean = false,
    ): ByteArray {
        val seeds = Shake.shake128()
        val acc = Shake.shake128()
        val empty = ByteArray(0)
        repeat(n) { i ->
            val kp = dsa.keyPairFromSeed(seeds.squeeze(32))
            acc.update(kp.publicKey)
            if (parsedKeys) {
                val sk = dsa.privateKey(kp.privateKey)
                val sig = dsa.sign(sk, empty, empty)
                sk.wipe()
                acc.update(sig)
                check(dsa.verify(dsa.publicKey(kp.publicKey), empty, sig, empty)) { "iteration $i: own signature rejected" }
                return@repeat
            }
            val sig = dsa.sign(kp.privateKey, empty, empty)
            acc.update(sig)
            check(dsa.verify(kp.publicKey, empty, sig, empty)) { "iteration $i: own signature rejected" }
        }
        return acc.squeeze(32)
    }

    /**
     * For every r in [0, q): r mod+- q, its absolute value, Power2Round's r1 and r0 mod q, then
     * HighBits = UseHint(0, r), UseHint(1, r), LowBits and its absolute value for
     * gamma2 = (q - 1) / 88 (ML-DSA-44) and for gamma2 = (q - 1) / 32 (ML-DSA-65/87), as ASCII
     * lines.
     */
    private fun fieldOperations(): ByteArray {
        val q = MlDsaPoly.Q
        val n = MlDsaPoly.N
        val acc = Shake.shake128()
        val buf = ByteArray(1 shl 16)
        var len = 0

        fun line(v: Int) {
            if (len > buf.size - 16) {
                acc.update(buf, 0, len)
                len = 0
            }
            val s = v.toString()
            for (c in s) buf[len++] = c.code.toByte()
            buf[len++] = '\n'.code.toByte()
        }
        val a = IntArray(n)
        val a1 = IntArray(n)
        val a0 = IntArray(n)
        val hi0 = IntArray(n)
        val hi1 = IntArray(n)
        val ones = IntArray(n) { 1 }
        val zeros = IntArray(n)
        val d1 = IntArray(n)
        val d0 = IntArray(n)
        val hi0b = IntArray(n)
        val hi1b = IntArray(n)
        val d1b = IntArray(n)
        val d0b = IntArray(n)
        var base = 0
        while (base < q) {
            val count = minOf(n, q - base)
            for (i in 0 until n) a[i] = if (i < count) base + i else 0
            MlDsaPoly.power2round(a1, a0, a)
            MlDsaPoly.useHint88(hi0, a, zeros)
            MlDsaPoly.useHint88(hi1, a, ones)
            MlDsaPoly.decompose88(d1, d0, a)
            MlDsaPoly.useHint32(hi0b, a, zeros)
            MlDsaPoly.useHint32(hi1b, a, ones)
            MlDsaPoly.decompose32(d1b, d0b, a)
            for (i in 0 until count) {
                val r = a[i]
                val centred = if (r > (q - 1) / 2) r - q else r
                line(centred)
                line(abs(centred))
                line(a1[i])
                line(((a0[i] % q) + q) % q)
                line(hi0[i])
                line(hi1[i])
                line(d0[i])
                line(abs(d0[i]))
                line(hi0b[i])
                line(hi1b[i])
                line(d0b[i])
                line(abs(d0b[i]))
            }
            base += n
        }
        acc.update(buf, 0, len)
        return acc.squeeze(32)
    }
}
