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

import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeContext
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.hybrid.MlKem1024P384
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.xwing.XWing
import kotlin.test.Test

/**
 * X-Wing (draft-connolly-cfrg-xwing-kem's vectors, unchanged from -05 to -11), HPKE base mode
 * (every RFC 9180 vector the library's suites cover, every encryption and export; the X-Wing,
 * ML-KEM-1024 and MLKEM1024-P384 rows of draft-ietf-hpke-pq; Wycheproof's hpke_x25519 encap,
 * decrypt and sequence files), MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems' vectors, the
 * negative ones included) and Wycheproof's HKDF-SHA256/384/512.
 */
class HpkeFullVectorsTest {
    @Test
    fun xwing() {
        val report = VectorReport("X-Wing")
        val s = report.set("draft-connolly-cfrg-xwing-kem", "spec/test-vectors.json")
        for ((i, v) in Corpus
            .json("src/draft-connolly-cfrg-xwing-kem/spec/test-vectors.json")
            .arr()
            .map { it.obj() }
            .withIndex()) {
            s.check("#$i") {
                val sk = v.bytes("sk")
                val pk = XWing.publicKey(sk)
                val e = XWing.encapsulate(pk, v.bytes("eseed"))
                diff("sk = seed", sk, v.str("seed"))
                    ?: diff("pk", pk, v.str("pk"))
                    ?: (if (XWing.isValidPublicKey(pk)) null else "isValidPublicKey rejected it")
                    ?: diff("ct", e.ciphertext, v.str("ct"))
                    ?: diff("ss (encaps)", e.sharedSecret, v.str("ss"))
                    ?: diff("ss (decaps)", XWing.decapsulate(sk, v.bytes("ct")), v.str("ss"))
                    ?: parsedXWing(v)
            }
        }
        report.finish()
    }

    @Test
    fun mlKem1024P384() {
        val report = VectorReport("MLKEM1024-P384")
        val dir = "src/draft-irtf-cfrg-concrete-hybrid-kems"
        val s = report.set("draft-irtf-cfrg-concrete-hybrid-kems", "test-vectors.json mlkem1024_p384")
        for ((i, v) in Corpus
            .json("$dir/test-vectors.json")
            .obj()
            .list("mlkem1024_p384")
            .map { it.obj() }
            .withIndex()) {
            s.check("#$i") {
                val sk = v.bytes("decapsulation_key")
                val pk = MlKem1024P384.publicKey(sk)
                val e = MlKem1024P384.encapsulate(pk, v.bytes("randomness"))
                diff("sk = seed", sk, v.str("seed"))
                    ?: diff("pk", pk, v.str("encapsulation_key"))
                    ?: diff("ct", e.ciphertext, v.str("ciphertext"))
                    ?: diff("ss (encaps)", e.sharedSecret, v.str("shared_secret"))
                    ?: diff("ss (decaps)", MlKem1024P384.decapsulate(sk, v.bytes("ciphertext")), v.str("shared_secret"))
            }
        }
        val negative = report.set("draft-irtf-cfrg-concrete-hybrid-kems", "negative-test-vectors.json mlkem1024_p384")
        for (v in Corpus
            .json("$dir/negative-test-vectors.json")
            .obj()
            .list("mlkem1024_p384")
            .map { it.obj() }) {
            negative.check(v.str("description")) {
                try {
                    if (v.str("operation") == "encaps") {
                        MlKem1024P384.encapsulate(v.bytes("encapsulation_key"), v.bytes("randomness"))
                    } else {
                        MlKem1024P384.decapsulate(v.bytes("decapsulation_key"), v.bytes("ciphertext"))
                    }
                    "accepted"
                } catch (_: IllegalArgumentException) {
                    null
                }
            }
        }
        report.finish()
    }

    /** One draft X-Wing vector through the parsed keys: null when they give the vector's bytes. */
    private fun parsedXWing(v: Map<String, Any?>): String? {
        val sk = XWing.PrivateKey.fromBytes(v.bytes("sk"))
        val pk = XWing.PublicKey.fromBytes(v.bytes("pk"))
        val e = XWing.encapsulate(pk, v.bytes("eseed"))
        val own = XWing.encapsulate(sk.publicKey, v.bytes("eseed"))
        return diff("pk (parsed private key)", sk.publicKey.toByteArray(), v.str("pk"))
            ?: diff("ct (parsed key)", e.ciphertext, v.str("ct"))
            ?: diff("ss (encaps, parsed key)", e.sharedSecret, v.str("ss"))
            ?: diff("ct (private key's public key)", own.ciphertext, v.str("ct"))
            ?: diff("ss (decaps, parsed key)", XWing.decapsulate(sk, v.bytes("ct")), v.str("ss"))
    }

    private fun kem(id: Int): HpkeKem? = HpkeKem.entries.firstOrNull { it.id == id }

    private fun kdf(id: Int): HpkeKdf? = HpkeKdf.entries.firstOrNull { it.id == id }

    private fun aead(id: Int): HpkeAead? = HpkeAead.entries.firstOrNull { it.id == id }

    private fun suite(
        v: Map<String, Any?>,
        prefix: String = "",
    ): String = "kem=0x%04x kdf=0x%04x aead=0x%04x".format(v.int("${prefix}kem_id"), v.int("${prefix}kdf_id"), v.int("${prefix}aead_id"))

    /**
     * One RFC 9180-format vector: DeriveKeyPair, SetupBaseS with the fixed ephemeral, SetupBaseR,
     * then every encryption in order on both contexts and every export on both.
     */
    private fun runVector(
        s: VectorSet,
        id: String,
        hpke: Hpke,
        v: Map<String, Any?>,
    ) {
        val info = v.bytes("info")
        val pkR = v.bytes("pkRm")
        var sender: HpkeContext? = null
        var receiver: HpkeContext? = null
        // The post-quantum KEMs: a second pair of contexts from the parsed keys, which must match the first.
        var parsedSender: HpkeContext? = null
        var parsedReceiver: HpkeContext? = null
        s.check("$id setup") {
            val (skR, pkR2) = hpke.deriveKeyPair(v.bytes("ikmR"))
            diff("skRm", skR, v.str("skRm"))?.let { return@check it }
            diff("pkRm", pkR2, v.str("pkRm"))?.let { return@check it }
            if (hpke.kem == HpkeKem.DHKEM_X25519_HKDF_SHA256) {
                val (skE, pkE) = hpke.deriveKeyPair(v.bytes("ikmE"))
                diff("skEm", skE, v.str("skEm"))?.let { return@check it }
                diff("pkEm", pkE, v.str("pkEm"))?.let { return@check it }
            } else {
                val sharedSecret =
                    when (hpke.kem) {
                        HpkeKem.ML_KEM_1024 -> MlKem1024.decapsulate(MlKem1024.decapsulationKeyFromSeed(skR), v.bytes("enc"))
                        HpkeKem.MLKEM1024_P384 -> MlKem1024P384.decapsulate(skR, v.bytes("enc"))
                        else -> XWing.decapsulate(skR, v.bytes("enc"))
                    }
                diff("shared_secret", sharedSecret, v.str("shared_secret"))?.let { return@check it }
            }
            val (enc, ctx) = hpke.setupSender(pkR, info, v.bytes("ikmE"))
            diff("enc", enc, v.str("enc"))?.let { return@check it }
            sender = ctx
            receiver = hpke.setupReceiver(v.bytes("enc"), skR, info)
            if (hpke.kem == HpkeKem.XWING) {
                val (enc2, ctx2) = hpke.setupSender(XWing.PublicKey.fromBytes(pkR), info, v.bytes("ikmE"))
                diff("enc (parsed key)", enc2, v.str("enc"))?.let { return@check it }
                parsedSender = ctx2
                parsedReceiver = hpke.setupReceiver(v.bytes("enc"), XWing.PrivateKey.fromBytes(skR), info)
            }
            if (hpke.kem == HpkeKem.MLKEM1024_P384) {
                val (enc2, ctx2) = hpke.setupSender(MlKem1024P384.PublicKey.fromBytes(pkR), info, v.bytes("ikmE"))
                diff("enc (parsed key)", enc2, v.str("enc"))?.let { return@check it }
                parsedSender = ctx2
                parsedReceiver = hpke.setupReceiver(v.bytes("enc"), MlKem1024P384.PrivateKey.fromBytes(skR), info)
            }
            if (hpke.kem == HpkeKem.ML_KEM_1024) {
                val (enc2, ctx2) = hpke.setupSender(MlKem1024.EncapsulationKey.fromBytes(pkR), info, v.bytes("ikmE"))
                diff("enc (parsed key)", enc2, v.str("enc"))?.let { return@check it }
                parsedSender = ctx2
                parsedReceiver = hpke.setupReceiver(v.bytes("enc"), MlKem1024.decapsulationKeyFromSeed(skR), info)
            }
            null
        }
        val encryptions = v["encryptions"]?.arr()?.map { it.obj() } ?: emptyList()
        val exports = v["exports"]?.arr()?.map { it.obj() } ?: emptyList()
        val snd = sender
        val rcv = receiver
        if (snd == null || rcv == null) {
            s.na("cases after a failed setup", encryptions.size + exports.size)
            return
        }
        val psnd = parsedSender
        val prcv = parsedReceiver
        for ((i, e) in encryptions.withIndex()) {
            s.check("$id encryption $i") {
                diff("ct", snd.seal(e.bytes("aad"), e.bytes("pt")), e.str("ct"))
                    ?: diff("opened pt", rcv.openOrNull(e.bytes("aad"), e.bytes("ct")), e.str("pt"))
                    ?: psnd?.let { diff("ct (parsed key)", it.seal(e.bytes("aad"), e.bytes("pt")), e.str("ct")) }
                    ?: prcv?.let { diff("opened pt (parsed key)", it.openOrNull(e.bytes("aad"), e.bytes("ct")), e.str("pt")) }
            }
        }
        for ((i, x) in exports.withIndex()) {
            s.check("$id export $i (L=${x.int("L")})") {
                diff("exported_value (sender)", snd.export(x.bytes("exporter_context"), x.int("L")), x.str("exported_value"))
                    ?: diff("exported_value (receiver)", rcv.export(x.bytes("exporter_context"), x.int("L")), x.str("exported_value"))
                    ?: prcv?.let { diff("exported_value (parsed key)", it.export(x.bytes("exporter_context"), x.int("L")), x.str("exported_value")) }
            }
        }
    }

    @Test
    fun rfc9180() {
        val report = VectorReport("HPKE")
        val s = report.set("RFC 9180", "test-vectors.json base mode, DHKEM(X25519)")
        val modes = mapOf(1 to "psk", 2 to "auth", 3 to "auth_psk")
        for ((i, v) in Corpus
            .json("src/draft-irtf-cfrg-hpke/test-vectors.json")
            .arr()
            .map { it.obj() }
            .withIndex()) {
            val kem = kem(v.int("kem_id"))
            val kdf = kdf(v.int("kdf_id"))
            val aead = aead(v.int("aead_id"))
            val cases = 1 + (v["encryptions"]?.arr()?.size ?: 0) + (v["exports"]?.arr()?.size ?: 0)
            when {
                v.int("mode") != 0 -> s.na("${modes[v.int("mode")]} mode not implemented (vectors' setup, encryption and export cases)", cases)
                kem != HpkeKem.DHKEM_X25519_HKDF_SHA256 -> s.na("KEM 0x%04x not implemented (cases)".format(v.int("kem_id")), cases)
                kdf == null || aead == null -> s.na("KDF/AEAD not implemented (cases)", cases)
                else -> runVector(s, "#$i ${suite(v)}", Hpke(kem, kdf, aead), v)
            }
        }
        report.finish()
    }

    @Test
    fun hpkePq() {
        val report = VectorReport("HPKE")
        val s = report.set("draft-ietf-hpke-pq", "test-vectors.json")
        for ((i, v) in Corpus
            .json("src/hpke-pq/test-vectors.json")
            .arr()
            .map { it.obj() }
            .withIndex()) {
            val kem = kem(v.int("kem_id"))
            val kdf = kdf(v.int("kdf_id"))
            val aead = aead(v.int("aead_id"))
            val cases = 1 + (v["encryptions"]?.arr()?.size ?: 0) + (v["exports"]?.arr()?.size ?: 0)
            when {
                v.int("mode") != 0 -> s.na("non-base mode (cases)", cases)
                kem == null -> s.na("KEM 0x%04x not implemented (cases)".format(v.int("kem_id")), cases)
                kdf == null -> s.na("one-stage KDF 0x%04x (SHAKE/TurboSHAKE) not implemented (cases)".format(v.int("kdf_id")), cases)
                aead == null -> s.na("AEAD not implemented (cases)", cases)
                else -> runVector(s, "#$i ${suite(v)}", Hpke(kem, kdf, aead), v)
            }
        }
        report.finish()
    }

    @Test
    fun wycheproofHpke() {
        val report = VectorReport("HPKE")

        fun groups(file: String) = Corpus.json("${Corpus.WYCHEPROOF}/$file").obj().objs("testGroups")

        fun Map<String, Any?>.id() = "tcId=${int("tcId")} ${str("result")}${strOrNull("comment")?.let { " ($it)" } ?: ""} ${this["flags"] ?: "[]"}"

        fun hpke(g: Map<String, Any?>): Hpke? {
            val kem = kem(g.int("kemId")) ?: return null
            val kdf = kdf(g.int("kdfId")) ?: return null
            val aead = aead(g.int("aeadId")) ?: return null
            return Hpke(kem, kdf, aead)
        }

        val dec = report.set("Wycheproof", "hpke_x25519_decrypt_test")
        for (g in groups("hpke_x25519_decrypt_test.json")) {
            val hpke = hpke(g)
            if (hpke == null) {
                dec.na("suite not implemented", g.list("tests").size)
                continue
            }
            for (t in g.objs("tests")) {
                dec.check(t.id()) {
                    val opened =
                        try {
                            hpke.setupReceiver(t.bytes("enc"), t.bytes("skRm"), t.bytes("info")).openOrNull(t.bytes("aad"), t.bytes("ct"))
                        } catch (e: IllegalArgumentException) {
                            null
                        }
                    when (t.str("result")) {
                        "valid" -> {
                            diff("pt", opened, t.str("pt")) ?: t.strOrNull("ikmE")?.let { ikmE ->
                                val (enc, ctx) = hpke.setupSender(t.bytes("pkRm"), t.bytes("info"), unhex(ikmE))
                                diff("enc (sender)", enc, t.str("enc")) ?: diff("ct (sender)", ctx.seal(t.bytes("aad"), t.bytes("pt")), t.str("ct"))
                            }
                        }

                        "invalid" -> {
                            if (opened == null) null else "opened an invalid ciphertext"
                        }

                        else -> {
                            if (opened == null) null else diff("pt (acceptable)", opened, t.str("pt"))
                        }
                    }
                }
            }
        }

        val encap = report.set("Wycheproof", "hpke_x25519_encap_test")
        for (g in groups("hpke_x25519_encap_test.json")) {
            val hpke = hpke(g)
            if (hpke == null) {
                encap.na("suite not implemented", g.list("tests").size)
                continue
            }
            for (t in g.objs("tests")) {
                encap.check(t.id()) {
                    val pkR = t.bytes("pkRm")
                    val info = t.bytes("info")
                    val derand =
                        try {
                            hpke.setupSender(pkR, info, t.bytes("ikmE"))
                        } catch (e: IllegalArgumentException) {
                            null
                        }
                    val randomised = !rejects { hpke.setupSender(pkR, info) }
                    when (t.str("result")) {
                        "valid" -> {
                            if (derand == null) return@check "SetupBaseS rejected a valid key"
                            if (!randomised) return@check "randomised SetupBaseS rejected a valid key"
                            diff("enc", derand.first, t.str("enc"))
                                ?: diff("ct", derand.second.seal(t.bytes("aad"), t.bytes("pt")), t.str("ct"))
                                ?: t.strOrNull("skRm")?.let { sk -> diff("opened", hpke.open(derand.first, unhex(sk), info, t.bytes("aad"), t.bytes("ct")), t.str("pt")) }
                        }

                        "invalid" -> {
                            when {
                                derand != null -> "derandomised SetupBaseS accepted an invalid key"
                                randomised -> "randomised SetupBaseS accepted an invalid key"
                                else -> null
                            }
                        }

                        else -> {
                            if (derand == null) {
                                null
                            } else {
                                diff("enc (acceptable)", derand.first, t.str("enc")) ?: diff("ct (acceptable)", derand.second.seal(t.bytes("aad"), t.bytes("pt")), t.str("ct"))
                            }
                        }
                    }
                }
            }
        }

        val seq = report.set("Wycheproof", "hpke_x25519_sequence_test (each Open)")
        for (g in groups("hpke_x25519_sequence_test.json")) {
            val hpke = hpke(g)
            if (hpke == null) {
                seq.na("suite not implemented", g.list("tests").size)
                continue
            }
            for (t in g.objs("tests")) {
                val decryptions = t.objs("decryptions")
                val receiver =
                    try {
                        hpke.setupReceiver(t.bytes("enc"), t.bytes("skRm"), t.bytes("info"))
                    } catch (e: IllegalArgumentException) {
                        seq.check(t.id()) { "SetupBaseR failed: ${e.message}" }
                        continue
                    }
                var opened = 0L
                for ((i, d) in decryptions.withIndex()) {
                    seq.check("${t.id()} #$i seq=${d.long("sequenceNumber")} ${d.str("result")}") {
                        if (d.long("sequenceNumber") != opened) return@check "context at sequence $opened, vector expects ${d.long("sequenceNumber")}"
                        val pt = receiver.openOrNull(d.bytes("aad"), d.bytes("ct"))
                        if (pt != null) opened++
                        if (d.str("result") == "valid") {
                            diff("pt", pt, d.str("pt"))
                        } else if (pt == null) {
                            null
                        } else {
                            "opened an invalid ciphertext"
                        }
                    }
                }
                // The sender side: sealing the valid messages in order reproduces their ciphertexts.
                val ikmE = t.strOrNull("ikmE") ?: continue
                seq.check("${t.id()} sender") {
                    val (enc, ctx) = hpke.setupSender(t.bytes("pkRm"), t.bytes("info"), unhex(ikmE))
                    diff("enc", enc, t.str("enc")) ?: decryptions.filter { it.str("result") == "valid" }.withIndex().firstNotNullOfOrNull { (j, d) ->
                        if (d.long("sequenceNumber") != j.toLong()) "valid messages not consecutive" else diff("ct #$j", ctx.seal(d.bytes("aad"), d.bytes("pt")), d.str("ct"))
                    }
                }
            }
        }
        report.finish()
    }

    @Test
    fun wycheproofHkdf() {
        val report = VectorReport("HKDF")
        for ((file, alg) in listOf("hkdf_sha256_test" to "HmacSHA256", "hkdf_sha384_test" to "HmacSHA384", "hkdf_sha512_test" to "HmacSHA512")) {
            val s = report.set("Wycheproof", file)
            val hkdf = Hkdf(alg)
            for (g in Corpus.json("${Corpus.WYCHEPROOF}/$file.json").obj().objs("testGroups")) {
                for (t in g.objs("tests")) {
                    s.check("tcId=${t.int("tcId")} ${t.str("result")} ${t["flags"] ?: "[]"}") {
                        val run = { hkdf.expand(hkdf.extract(t.bytes("ikm"), t.bytes("salt")), t.bytes("info"), t.int("size")) }
                        if (t.str("result") == "valid") {
                            diff("okm", run(), t.str("okm"))
                        } else if (rejects(run)) {
                            null
                        } else {
                            "accepted size ${t.int("size")}"
                        }
                    }
                }
            }
        }
        report.finish()
    }
}
