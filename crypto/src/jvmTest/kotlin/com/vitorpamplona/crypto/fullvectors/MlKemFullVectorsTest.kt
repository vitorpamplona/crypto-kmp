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

import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.MlKemEncapsulation
import com.vitorpamplona.crypto.mlkem.MlKemKeyPair
import com.vitorpamplona.crypto.mlkem.MlKemPoly
import com.vitorpamplona.crypto.sha3.Shake
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.sha3.sha3512
import com.vitorpamplona.crypto.sha3.shake256
import kotlin.test.Test

/**
 * Every ML-KEM-768 and ML-KEM-1024 vector of NIST ACVP (FIPS203 and FIPS203-tr1), Wycheproof and CCTV
 * (intermediate values, modulus, strcmp, unluckysample and the accumulated pq-crystals runs).
 * ML-KEM-512 cases are counted as not applicable.
 */
class MlKemFullVectorsTest {
    private val zeros32 = ByteArray(32)

    /** One parameter set's public calls, so that every vector set runs through both objects. */
    private class Kem(
        val size: Int,
        val k: Int,
        val ciphertextSize: Int,
        val keyPairFromSeed: (ByteArray) -> MlKemKeyPair,
        val encapsulate: (ByteArray, ByteArray) -> MlKemEncapsulation,
        val decapsulate: (ByteArray, ByteArray) -> ByteArray,
        val isValidEncapsulationKey: (ByteArray) -> Boolean,
        val isValidDecapsulationKey: (ByteArray) -> Boolean,
        val parseEncapsulationKey: (ByteArray) -> ParsedEk,
        val parseDecapsulationKey: (ByteArray) -> ParsedDk,
        val decapsulationKeyFromSeed: (ByteArray) -> ParsedDk,
    ) {
        val name = "ML-KEM-$size"
    }

    private class ParsedEk(
        val toByteArray: () -> ByteArray,
        val encapsulate: (ByteArray) -> MlKemEncapsulation,
    )

    private class ParsedDk(
        val encapsulationKey: ParsedEk,
        val toByteArray: () -> ByteArray,
        val decapsulate: (ByteArray) -> ByteArray,
        val wipe: () -> Unit,
    )

    private fun parsed(ek: MlKem768.EncapsulationKey) = ParsedEk(ek::toByteArray) { MlKem768.encapsulate(ek, it) }

    private fun parsed(dk: MlKem768.DecapsulationKey) = ParsedDk(parsed(dk.encapsulationKey), dk::toByteArray, { MlKem768.decapsulate(dk, it) }, dk::wipe)

    private fun parsed(ek: MlKem1024.EncapsulationKey) = ParsedEk(ek::toByteArray) { MlKem1024.encapsulate(ek, it) }

    private fun parsed(dk: MlKem1024.DecapsulationKey) = ParsedDk(parsed(dk.encapsulationKey), dk::toByteArray, { MlKem1024.decapsulate(dk, it) }, dk::wipe)

    private val kems =
        listOf(
            Kem(
                768,
                3,
                MlKem768.CIPHERTEXT_SIZE,
                MlKem768::keyPairFromSeed,
                MlKem768::encapsulate,
                MlKem768::decapsulate,
                MlKem768::isValidEncapsulationKey,
                MlKem768::isValidDecapsulationKey,
                { parsed(MlKem768.EncapsulationKey.fromBytes(it)) },
                { parsed(MlKem768.DecapsulationKey.fromBytes(it)) },
                { parsed(MlKem768.decapsulationKeyFromSeed(it)) },
            ),
            Kem(
                1024,
                4,
                MlKem1024.CIPHERTEXT_SIZE,
                MlKem1024::keyPairFromSeed,
                MlKem1024::encapsulate,
                MlKem1024::decapsulate,
                MlKem1024::isValidEncapsulationKey,
                MlKem1024::isValidDecapsulationKey,
                { parsed(MlKem1024.EncapsulationKey.fromBytes(it)) },
                { parsed(MlKem1024.DecapsulationKey.fromBytes(it)) },
                { parsed(MlKem1024.decapsulationKeyFromSeed(it)) },
            ),
        )

    @Test
    fun acvpKeyGen() {
        val report = VectorReport("ML-KEM")
        val doc = Corpus.json("${Corpus.ACVP}/ML-KEM-keyGen-FIPS203/internalProjection.json").obj()
        for (g in doc.objs("testGroups")) {
            val ps = g.str("parameterSet")
            val s = report.set("ACVP", "keyGen FIPS203 tg${g.int("tgId")} $ps")
            val kem = kems.find { it.name == ps }
            if (kem == null) {
                s.na("$ps not implemented", g.list("tests").size)
                continue
            }
            for (t in g.objs("tests")) {
                s.check("tcId=${t.int("tcId")}") {
                    val kp = kem.keyPairFromSeed(t.bytes("d") + t.bytes("z"))
                    val key = kem.decapsulationKeyFromSeed(t.bytes("d") + t.bytes("z"))
                    diff("ek", kp.encapsulationKey, t.str("ek")) ?: diff("dk", kp.decapsulationKey, t.str("dk"))
                        ?: diff("ek (parsed key)", key.encapsulationKey.toByteArray(), t.str("ek"))
                        ?: diff("dk (parsed key)", key.toByteArray(), t.str("dk"))
                }
            }
        }
        report.finish()
    }

    @Test
    fun acvpEncapDecap() {
        val report = VectorReport("ML-KEM")
        for (rev in listOf("ML-KEM-encapDecap-FIPS203", "ML-KEM-encapDecap-FIPS203-tr1")) {
            val doc = Corpus.json("${Corpus.ACVP}/$rev/internalProjection.json").obj()
            for (g in doc.objs("testGroups")) {
                val ps = g.str("parameterSet")
                val fn = g.str("function")
                val format = g.strOrNull("keyFormat")
                val s = report.set("ACVP", "${rev.removePrefix("ML-KEM-")} tg${g.int("tgId")} $ps $fn${format?.let { " ($it)" } ?: ""}")
                val kem = kems.find { it.name == ps }
                if (kem == null) {
                    s.na("$ps not implemented", g.list("tests").size)
                    continue
                }
                for (t in g.objs("tests")) {
                    val id = "tcId=${t.int("tcId")}${t.strOrNull("reason")?.let { " ($it)" } ?: ""}"
                    when (fn) {
                        "encapsulation" -> {
                            s.check(id) {
                                val e = kem.encapsulate(t.bytes("ek"), t.bytes("m"))
                                diff("c", e.ciphertext, t.str("c"))
                                    ?: diff("k", e.sharedSecret, t.str("k"))
                                    ?: diff("decapsulate(dk, c)", kem.decapsulate(t.bytes("dk"), e.ciphertext), t.str("k"))
                                    ?: parsed(kem, t.bytes("ek"), t.bytes("m"), t.bytes("dk"), t.str("c"), t.str("k"))
                            }
                        }

                        "decapsulation" -> {
                            s.check(id) {
                                val dk =
                                    if (format == "seed") {
                                        val kp = kem.keyPairFromSeed(t.bytes("d") + t.bytes("z"))
                                        diff("dk from (d, z)", kp.decapsulationKey, t.str("dk"))?.let { return@check it }
                                        kp.decapsulationKey
                                    } else {
                                        t.bytes("dk")
                                    }
                                diff("k", kem.decapsulate(dk, t.bytes("c")), t.str("k"))
                                    ?: diff("k (parsed key)", kem.parseDecapsulationKey(dk).decapsulate(t.bytes("c")), t.str("k"))
                            }
                        }

                        "encapsulationKeyCheck" -> {
                            s.check(id) {
                                val ek = t.bytes("ek")
                                val want = t.bool("testPassed")
                                when {
                                    kem.isValidEncapsulationKey(ek) != want -> "isValidEncapsulationKey ${!want}, want $want"
                                    !want && !rejects { kem.encapsulate(ek, zeros32) } -> "encapsulate accepted an invalid key"
                                    rejects { kem.parseEncapsulationKey(ek) } == want -> "EncapsulationKey.fromBytes ${if (want) "rejected" else "accepted"} it"
                                    else -> null
                                }
                            }
                        }

                        "decapsulationKeyCheck" -> {
                            s.check(id) {
                                val dk = t.bytes("dk")
                                val want = t.bool("testPassed")
                                when {
                                    kem.isValidDecapsulationKey(dk) != want -> "isValidDecapsulationKey ${!want}, want $want"
                                    !want && !rejects { kem.decapsulate(dk, ByteArray(kem.ciphertextSize)) } -> "decapsulate accepted an invalid key"
                                    rejects { kem.parseDecapsulationKey(dk) } == want -> "DecapsulationKey.fromBytes ${if (want) "rejected" else "accepted"} it"
                                    else -> null
                                }
                            }
                        }

                        else -> {
                            s.na("function $fn", 1)
                        }
                    }
                }
            }
        }
        report.finish()
    }

    @Test
    fun wycheproof() {
        val report = VectorReport("ML-KEM")
        for (kem in kems) wycheproof(report, kem)
        report.finish()
    }

    private fun wycheproof(
        report: VectorReport,
        kem: Kem,
    ) {
        fun groups(file: String) = Corpus.json("${Corpus.WYCHEPROOF}/$file").obj().objs("testGroups")

        fun Map<String, Any?>.id() = "tcId=${int("tcId")} ${str("result")}${strOrNull("comment")?.let { " ($it)" } ?: ""} ${this["flags"] ?: "[]"}"

        val keygen = report.set("Wycheproof", "mlkem_${kem.size}_keygen_seed_test")
        for (g in groups("mlkem_${kem.size}_keygen_seed_test.json")) {
            for (t in g.objs("tests")) {
                keygen.check(t.id()) {
                    val kp = kem.keyPairFromSeed(t.bytes("seed"))
                    diff("ek", kp.encapsulationKey, t.str("ek")) ?: diff("dk", kp.decapsulationKey, t.str("dk"))
                }
            }
        }

        val decaps = report.set("Wycheproof", "mlkem_${kem.size}_test")
        for (g in groups("mlkem_${kem.size}_test.json")) {
            for (t in g.objs("tests")) {
                decaps.check(t.id()) {
                    if (t.str("result") == "valid") {
                        val kp = kem.keyPairFromSeed(t.bytes("seed"))
                        t.strOrNull("ek")?.takeIf { it.isNotEmpty() }?.let { ek -> diff("ek", kp.encapsulationKey, ek)?.let { return@check it } }
                        diff("K", kem.decapsulate(kp.decapsulationKey, t.bytes("c")), t.str("K"))
                            ?: diff("K (parsed key)", kem.decapsulationKeyFromSeed(t.bytes("seed")).decapsulate(t.bytes("c")), t.str("K"))
                    } else if (rejects { kem.decapsulate(kem.keyPairFromSeed(t.bytes("seed")).decapsulationKey, t.bytes("c")) } &&
                        rejects { kem.decapsulationKeyFromSeed(t.bytes("seed")).decapsulate(t.bytes("c")) }
                    ) {
                        null
                    } else {
                        "accepted"
                    }
                }
            }
        }

        val encaps = report.set("Wycheproof", "mlkem_${kem.size}_encaps_test")
        for (g in groups("mlkem_${kem.size}_encaps_test.json")) {
            for (t in g.objs("tests")) {
                encaps.check(t.id()) {
                    val ek = t.bytes("ek")
                    if (t.str("result") == "valid") {
                        val e = kem.encapsulate(ek, t.bytes("m"))
                        val p = kem.parseEncapsulationKey(ek).encapsulate(t.bytes("m"))
                        diff("c", e.ciphertext, t.str("c")) ?: diff("K", e.sharedSecret, t.str("K"))
                            ?: diff("c (parsed key)", p.ciphertext, t.str("c")) ?: diff("K (parsed key)", p.sharedSecret, t.str("K"))
                    } else {
                        when {
                            kem.isValidEncapsulationKey(ek) -> "isValidEncapsulationKey accepted it"
                            !rejects { kem.encapsulate(ek, t.bytes("m")) } -> "encapsulate accepted it"
                            !rejects { kem.parseEncapsulationKey(ek).encapsulate(t.bytes("m")) } -> "EncapsulationKey.fromBytes accepted it"
                            else -> null
                        }
                    }
                }
            }
        }

        val semi = report.set("Wycheproof", "mlkem_${kem.size}_semi_expanded_decaps_test")
        for (g in groups("mlkem_${kem.size}_semi_expanded_decaps_test.json")) {
            for (t in g.objs("tests")) {
                semi.check(t.id()) {
                    if (t.str("result") == "valid") {
                        diff("K", kem.decapsulate(t.bytes("dk"), t.bytes("c")), t.str("K"))
                            ?: diff("K (parsed key)", kem.parseDecapsulationKey(t.bytes("dk")).decapsulate(t.bytes("c")), t.str("K"))
                    } else if (rejects { kem.decapsulate(t.bytes("dk"), t.bytes("c")) } &&
                        rejects { kem.parseDecapsulationKey(t.bytes("dk")).decapsulate(t.bytes("c")) }
                    ) {
                        null
                    } else {
                        "accepted"
                    }
                }
            }
        }
    }

    /** Encaps to a parsed [ek] with [m] and Decaps of [c] with a parsed [dk]: null when both give the vector's bytes. */
    private fun parsed(
        kem: Kem,
        ek: ByteArray,
        m: ByteArray,
        dk: ByteArray,
        c: String,
        k: String,
    ): String? {
        val e = kem.parseEncapsulationKey(ek).encapsulate(m)
        return diff("c (parsed key)", e.ciphertext, c)
            ?: diff("k (parsed key)", e.sharedSecret, k)
            ?: diff("decapsulate (parsed key)", kem.parseDecapsulationKey(dk).decapsulate(unhex(c)), k)
    }

    /** `name = value` lines; a name that appears twice (r, dkPKE) keeps every value in order. */
    private fun values(path: String): Map<String, List<String>> {
        val m = linkedMapOf<String, MutableList<String>>()
        for (line in Corpus.lines(path)) {
            val eq = line.lastIndexOf(" = ")
            if (eq > 0) m.getOrPut(line.substring(0, eq).trim()) { mutableListOf() } += line.substring(eq + 3).trim()
        }
        return m
    }

    private fun encode(polys: List<IntArray>): ByteArray {
        val out = ByteArray(polys.size * MlKemPoly.POLY_BYTES)
        for ((i, p) in polys.withIndex()) MlKemPoly.toBytes(out, i * MlKemPoly.POLY_BYTES, p)
        return out
    }

    @Test
    fun cctv() {
        val report = VectorReport("ML-KEM")
        for (kem in kems) cctv(report, kem)
        report.set("CCTV", "intermediate ML-KEM-512").na("parameter set not implemented", 1)
        report.set("CCTV", "modulus ML-KEM-512").na(
            "parameter set not implemented",
            Corpus.lines("${Corpus.CCTV}/ML-KEM/modulus/ML-KEM-512.txt.gz").count { it.isNotBlank() },
        )
        report.set("CCTV", "strcmp, unluckysample ML-KEM-512").na("parameter set not implemented", 2)

        // Accumulated pq-crystals vectors (CCTV ML-KEM README): their hashes (10 000 tests
        // f7db260e..., 1 000 000 tests 70090cc5... for ML-KEM-768) are of the FIPS 203 ipd key
        // generation.
        report.set("CCTV", "accumulated ML-KEM-768, -512, -1024").na("FIPS 203 ipd hashes (G(d) without k)", 6)

        // The same idea for final FIPS 203: Go's crypto/mlkem TestAccumulated (go1.25.1,
        // src/crypto/mlkem/mlkem_test.go, BSD-3-Clause), whose expected hashes are copied here.
        // It has none for ML-KEM-1024.
        val kem = kems.first { it.size == 768 }
        val goAcc = report.set("Go crypto/mlkem", "TestAccumulated ML-KEM-768 (final FIPS 203)")
        goAcc.check("100 tests") { diff("hash", goAccumulated(kem, 100), "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415") }
        goAcc.check("10 000 tests") { diff("hash", goAccumulated(kem, 10_000), "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc") }
        goAcc.check("10 000 tests, parsed keys") { diff("hash", goAccumulated(kem, 10_000, parsedKeys = true), "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc") }
        if (Corpus.long) {
            goAcc.check("1 000 000 tests") { diff("hash", goAccumulated(kem, 1_000_000), "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0") }
        } else {
            goAcc.na("1 000 000-test run: pass -PpqVectorsLong=true", 1)
        }
        report.finish()
    }

    private fun cctv(
        report: VectorReport,
        kem: Kem,
    ) {
        val k = kem.k
        val n = MlKemPoly.N

        // CCTV's intermediate, unluckysample and accumulated ML-KEM vectors target FIPS 203 ipd,
        // whose K-PKE.KeyGen takes (rho, sigma) = G(d) where the final standard takes G(d || k):
        // every key from d differs. The steps after G are the same, so they run from the
        // vector's own rho, sigma, ek and dk; key generation from d is not applicable.
        val inter = report.set("CCTV", "intermediate ${kem.name}")
        val v = values("${Corpus.CCTV}/ML-KEM/intermediate/${kem.name}.txt")

        fun one(name: String) = v.getValue(name).first()
        val d = unhex(one("d"))
        val z = unhex(one("z"))
        val rho = unhex(one("ρ"))
        val sigma = unhex(one("σ"))
        inter.check("vector is FIPS 203 ipd: (rho, sigma) = SHA3-512(d)") { diff("rho || sigma", sha3512(d), one("ρ") + one("σ")) }
        inter.na("(rho, sigma) = G(d || k), KeyGen ek and dk from d: FIPS 203 ipd vector (G(d) without k)", 3)
        inter.check("A = SampleNTT(rho || j || i)") {
            diff("A", encode(List(k * k) { IntArray(n).also { p -> MlKemPoly.sampleNtt(p, rho, it % k, it / k) } }), one("A"))
        }
        inter.check("A^T") {
            diff("A^T", encode(List(k * k) { IntArray(n).also { p -> MlKemPoly.sampleNtt(p, rho, it / k, it % k) } }), one("A^T"))
        }
        val s = List(k) { i -> IntArray(n).also { MlKemPoly.getNoiseEta2(it, sigma, i) } }
        val e = List(k) { i -> IntArray(n).also { MlKemPoly.getNoiseEta2(it, sigma, k + i) } }
        inter.check("s = CBD(PRF(sigma, 0..${k - 1}))") { diff("s", encode(s), one("s")) }
        inter.check("e = CBD(PRF(sigma, $k..${2 * k - 1}))") { diff("e", encode(e), one("e")) }
        inter.check("NTT(s)") { diff("NTT(s)", encode(s.map { p -> p.copyOf().also { MlKemPoly.ntt(it) } }), one("dkPKE = NTT(s)")) }
        inter.check("NTT(e)") { diff("NTT(e)", encode(e.map { p -> p.copyOf().also { MlKemPoly.ntt(it) } }), one("NTT(e)")) }
        val ek = unhex(one("ek"))
        val dk = unhex(one("dk"))
        inter.check("ek, dk are valid keys") {
            if (kem.isValidEncapsulationKey(ek) && kem.isValidDecapsulationKey(dk)) null else "rejected"
        }
        inter.check("H(ek)") { diff("H(ek)", sha3256(ek), one("H(ek)")) }
        val m = unhex(one("m"))
        val gk = sha3512(m + sha3256(ek))
        val r32 = gk.copyOfRange(32, 64)
        inter.check("(K, r) = G(m || H(ek))") { diff("K", gk.copyOf(32), one("K")) ?: diff("r", r32, v.getValue("r")[0]) }
        val rv = List(k) { i -> IntArray(n).also { MlKemPoly.getNoiseEta2(it, r32, i) } }
        val e1 = List(k) { i -> IntArray(n).also { MlKemPoly.getNoiseEta2(it, r32, k + i) } }
        val e2 = IntArray(n).also { MlKemPoly.getNoiseEta2(it, r32, 2 * k) }
        inter.check("r = CBD(PRF(r, 0..${k - 1}))") { diff("r", encode(rv), v.getValue("r")[1]) }
        inter.check("e1") { diff("e1", encode(e1), one("e1")) }
        inter.check("e2") { diff("e2", encode(listOf(e2)), one("e2")) }
        inter.check("NTT(r)") { diff("NTT(r)", encode(rv.map { p -> p.copyOf().also { MlKemPoly.ntt(it) } }), one("NTT(r)")) }
        val enc = kem.encapsulate(ek, m)
        inter.check("Encaps: c") { diff("c", enc.ciphertext, one("c")) }
        inter.check("Encaps: K") { diff("K", enc.sharedSecret, one("K")) }
        inter.check("Decaps: K") { diff("K", kem.decapsulate(dk, unhex(one("c"))), one("K")) }
        inter.check("Encaps, Decaps with parsed keys") { parsed(kem, ek, m, dk, one("c"), one("K")) }
        inter.check("Decaps: KBar = J(z || c)") { diff("KBar", shake256(z + unhex(one("c")), 32), one("KBar")) }

        val modulus = report.set("CCTV", "modulus ${kem.name}")
        for ((i, line) in Corpus.lines("${Corpus.CCTV}/ML-KEM/modulus/${kem.name}.txt.gz").filter { it.isNotBlank() }.withIndex()) {
            modulus.check("line ${i + 1}") {
                val badEk = unhex(line.trim())
                when {
                    kem.isValidEncapsulationKey(badEk) -> "isValidEncapsulationKey accepted it"
                    !rejects { kem.encapsulate(badEk, zeros32) } -> "encapsulate accepted it"
                    !rejects { kem.parseEncapsulationKey(badEk) } -> "EncapsulationKey.fromBytes accepted it"
                    else -> null
                }
            }
        }

        val strcmp = report.set("CCTV", "strcmp ${kem.name}")
        for ((i, rec) in records("${Corpus.CCTV}/ML-KEM/strcmp/${kem.name}.txt").withIndex()) {
            strcmp.check("#$i") {
                diff("K", kem.decapsulate(unhex(rec.getValue("dk")), unhex(rec.getValue("c"))), rec.getValue("K"))
                    ?: diff("K (parsed key)", kem.parseDecapsulationKey(unhex(rec.getValue("dk"))).decapsulate(unhex(rec.getValue("c"))), rec.getValue("K"))
            }
        }

        // The unlucky rho is in ek, so Encaps (which samples A from ek's rho) still meets it.
        val unlucky = report.set("CCTV", "unluckysample ${kem.name}")
        for ((i, rec) in records("${Corpus.CCTV}/ML-KEM/unluckysample/${kem.name}.txt").withIndex()) {
            unlucky.check("#$i Encaps/Decaps from the vector's ek, dk") {
                val e2x = kem.encapsulate(unhex(rec.getValue("ek")), unhex(rec.getValue("m")))
                diff("c", e2x.ciphertext, rec.getValue("c"))
                    ?: diff("K", e2x.sharedSecret, rec.getValue("K"))
                    ?: diff("Decaps K", kem.decapsulate(unhex(rec.getValue("dk")), unhex(rec.getValue("c"))), rec.getValue("K"))
                    ?: parsed(kem, unhex(rec.getValue("ek")), unhex(rec.getValue("m")), unhex(rec.getValue("dk")), rec.getValue("c"), rec.getValue("K"))
            }
            unlucky.na("#$i KeyGen ek, dk from d: FIPS 203 ipd vector (G(d) without k)", 1)
        }
    }

    /** Blank-line separated `name = value` blocks. */
    private fun records(path: String): List<Map<String, String>> {
        val out = mutableListOf<Map<String, String>>()
        var cur = linkedMapOf<String, String>()
        for (line in Corpus.lines(path) + "") {
            val eq = line.indexOf(" = ")
            if (eq > 0) {
                cur[line.substring(0, eq).trim()] = line.substring(eq + 3).trim()
            } else if (line.isBlank() && cur.isNotEmpty()) {
                out += cur
                cur = linkedMapOf()
            }
        }
        return out
    }

    /**
     * Go's accumulated test: a seed (d || z), m and an invalid ct drawn from one SHAKE128 stream,
     * and ek, ct, K and the implicit-rejection K written to another, which yields 32 bytes.
     */
    private fun goAccumulated(
        kem: Kem,
        count: Int,
        parsedKeys: Boolean = false,
    ): ByteArray {
        val rng = Shake.shake128()
        val acc = Shake.shake128()
        val seed = ByteArray(64)
        val m = ByteArray(32)
        val badCt = ByteArray(kem.ciphertextSize)
        repeat(count) { i ->
            rng.squeeze(seed)
            if (parsedKeys) {
                // One key from the seed for both calls, as a long-lived key would be used.
                val key = kem.decapsulationKeyFromSeed(seed)
                acc.update(key.encapsulationKey.toByteArray())
                rng.squeeze(m)
                val e = key.encapsulationKey.encapsulate(m)
                acc.update(e.ciphertext).update(e.sharedSecret)
                check(key.decapsulate(e.ciphertext).contentEquals(e.sharedSecret)) { "test $i: Decaps(dk, ct) != Encaps K" }
                rng.squeeze(badCt)
                acc.update(key.decapsulate(badCt))
                key.wipe()
                return@repeat
            }
            val kp = kem.keyPairFromSeed(seed)
            acc.update(kp.encapsulationKey)
            rng.squeeze(m)
            val e = kem.encapsulate(kp.encapsulationKey, m)
            acc.update(e.ciphertext).update(e.sharedSecret)
            val k2 = kem.decapsulate(kp.decapsulationKey, e.ciphertext)
            check(k2.contentEquals(e.sharedSecret)) { "test $i: Decaps(dk, ct) != Encaps K" }
            rng.squeeze(badCt)
            acc.update(kem.decapsulate(kp.decapsulationKey, badCt))
        }
        return acc.squeeze(32)
    }
}
