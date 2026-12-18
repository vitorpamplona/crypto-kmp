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

import com.vitorpamplona.crypto.sha3.Keccak
import com.vitorpamplona.crypto.sha3.Keccak64
import com.vitorpamplona.crypto.sha3.SHA3_256_RATE
import com.vitorpamplona.crypto.sha3.SHA3_512_RATE
import com.vitorpamplona.crypto.sha3.SHA3_SUFFIX
import com.vitorpamplona.crypto.sha3.SHAKE128_RATE
import com.vitorpamplona.crypto.sha3.SHAKE256_RATE
import com.vitorpamplona.crypto.sha3.SHAKE_SUFFIX
import com.vitorpamplona.crypto.sha3.sha3256
import com.vitorpamplona.crypto.sha3.sha3512
import com.vitorpamplona.crypto.sha3.shake128
import com.vitorpamplona.crypto.sha3.shake256
import kotlin.test.Test

/**
 * Every SHA3-256, SHA3-512, SHAKE128 and SHAKE256 vector of NIST CAVP (byte-oriented), NIST ACVP
 * (AFT, MCT, VOT and LDT), the Keccak team's XKCP KATs and CCTV's SequenceHash.
 *
 * Byte-aligned inputs go through the public API. Bit-length inputs, which it cannot take, go
 * through the internal sponge with the message's last bits merged into the domain suffix, as
 * FIPS 202 §6 defines it: ACVP writes a partial last byte left-aligned (its bits are the top
 * `len % 8` of the byte), XKCP right-aligned; an ACVP output of `outLen % 8 != 0` bits keeps the
 * low bits of its last byte. SHA3-224 and SHA3-384, which the library does not implement, are
 * counted as not applicable.
 */
class Sha3FullVectorsTest {
    private enum class Fn(
        val label: String,
        val rate: Int,
        val suffix: Int,
        val digestSize: Int,
    ) {
        SHA3_256("SHA3-256", SHA3_256_RATE, SHA3_SUFFIX, 32),
        SHA3_512("SHA3-512", SHA3_512_RATE, SHA3_SUFFIX, 64),
        SHAKE128("SHAKE128", SHAKE128_RATE, SHAKE_SUFFIX, 0),
        SHAKE256("SHAKE256", SHAKE256_RATE, SHAKE_SUFFIX, 0),
        ;

        /** The public one-shot API. */
        fun hash(
            msg: ByteArray,
            outLen: Int = digestSize,
        ): ByteArray =
            when (this) {
                SHA3_256 -> sha3256(msg)
                SHA3_512 -> sha3512(msg)
                SHAKE128 -> shake128(msg, outLen)
                SHAKE256 -> shake256(msg, outLen)
            }

        /**
         * [lenBits] bits of [msg]; a partial last byte holds its bits at the top when
         * [leftAligned], else at the bottom.
         */
        fun hashBits(
            msg: ByteArray,
            lenBits: Long,
            outLen: Int,
            leftAligned: Boolean,
        ): ByteArray {
            val full = (lenBits / 8).toInt()
            val k = (lenBits % 8).toInt()
            if (k == 0) return hash(msg.copyOf(full), outLen)
            val last = msg[full].toInt() and 0xFF
            val bits = if (leftAligned) last ushr (8 - k) else last and ((1 shl k) - 1)
            val merged = bits or (suffix shl k)
            // Keccak takes a suffix below 0x80: its pad10*1 end bit lands on the same byte when
            // the suffix fills bit 7 of the block's last byte. Only a bit-length message gets
            // such a suffix; that case goes through a sponge written here on Keccak64.keccakF.
            if (merged in 0x80..0xFF && full % rate == rate - 1) {
                return referenceSponge(msg.copyOf(full) + merged.toByte(), outLen)
            }
            val sponge = Keccak(rate, if (merged > 0xFF) merged ushr 8 else merged)
            sponge.absorb(msg, 0, full)
            if (merged > 0xFF) sponge.absorb(merged and 0xFF)
            return sponge.squeeze(outLen)
        }

        /**
         * FIPS 202 sponge over [Keccak64.keccakF]: [delimited] is the message with its domain
         * bits and the first pad bit already appended; this adds the zeros and the last 1.
         */
        private fun referenceSponge(
            delimited: ByteArray,
            outLen: Int,
        ): ByteArray {
            val endUsed = delimited.size % rate == 0 && (delimited.last().toInt() and 0x80) != 0
            val blocks = (delimited.size + rate - 1) / rate + if (endUsed) 1 else 0
            val padded = delimited.copyOf(blocks * rate)
            padded[padded.size - 1] = (padded[padded.size - 1].toInt() xor 0x80).toByte()
            val state = LongArray(25)
            for (b in 0 until blocks) {
                for (lane in 0 until rate / 8) state[lane] = state[lane] xor Keccak64.readLongLe(padded, b * rate + lane * 8)
                Keccak64.keccakF(state)
            }
            val out = ByteArray(outLen)
            var i = 0
            while (true) {
                for (j in 0 until rate) {
                    if (i == outLen) return out
                    out[i++] = (state[j ushr 3] ushr ((j and 7) shl 3)).toByte()
                }
                Keccak64.keccakF(state)
            }
        }
    }

    /**
     * The first [bits] bits of [out]. A partial last byte keeps its low bits, which ACVP's
     * SHAKE 1.0 files write as they are and its FIPS202 files shift to the top ([leftAligned]).
     */
    private fun truncateBits(
        out: ByteArray,
        bits: Int,
        leftAligned: Boolean,
    ): ByteArray {
        val r = out.copyOf((bits + 7) / 8)
        val k = bits % 8
        if (k != 0) {
            val low = r[r.size - 1].toInt() and ((1 shl k) - 1)
            r[r.size - 1] = (if (leftAligned) low shl (8 - k) else low).toByte()
        }
        return r
    }

    // ------------------------------------------------------------------ CAVP

    /** Records of a CAVP .rsp file: blank-line separated `key = value` blocks, with the `[...]` headers in force. */
    private fun rsp(path: String): List<Pair<Map<String, String>, Map<String, String>>> {
        val out = mutableListOf<Pair<Map<String, String>, Map<String, String>>>()
        val headers = linkedMapOf<String, String>()
        var rec = linkedMapOf<String, String>()

        fun flush() {
            if (rec.isNotEmpty()) out += HashMap(headers) to rec
            rec = linkedMapOf()
        }
        for (raw in Corpus.lines(path)) {
            val line = raw.trim()
            when {
                line.startsWith("#") -> {}

                line.isEmpty() -> {
                    flush()
                }

                line.startsWith("[") -> {
                    flush()
                    val body = line.removePrefix("[").removeSuffix("]")
                    val eq = body.indexOf('=')
                    if (eq > 0) headers[body.substring(0, eq).trim()] = body.substring(eq + 1).trim() else headers[body] = ""
                }

                else -> {
                    val eq = line.indexOf('=')
                    rec[line.substring(0, eq).trim()] = line.substring(eq + 1).trim()
                }
            }
        }
        flush()
        return out
    }

    private fun cavpMsg(r: Map<String, String>): ByteArray {
        val len = r.getValue("Len").toInt()
        return unhex(r.getValue("Msg")).copyOf(len / 8)
    }

    @Test
    fun cavp() {
        val report = VectorReport("SHA-3")
        for (fn in listOf(Fn.SHA3_256, Fn.SHA3_512)) {
            val bits = fn.digestSize * 8
            for (kind in listOf("ShortMsg", "LongMsg")) {
                val s = report.set("CAVP", "${fn.label} $kind")
                for ((_, r) in rsp("${Corpus.CAVP_SHA3}/SHA3_$bits$kind.rsp")) {
                    s.check("Len=${r["Len"]}") { diff("MD", fn.hash(cavpMsg(r)), r.getValue("MD")) }
                }
            }
            val s = report.set("CAVP", "${fn.label} Monte")
            val recs = rsp("${Corpus.CAVP_SHA3}/SHA3_${bits}Monte.rsp")
            var md = unhex(recs.first { "Seed" in it.second }.second.getValue("Seed"))
            for ((_, r) in recs.filter { "COUNT" in it.second }) {
                repeat(1000) { md = fn.hash(md) }
                s.check("COUNT=${r["COUNT"]}") { diff("MD", md, r.getValue("MD")) }
            }
        }
        for (bits in listOf(224, 384)) {
            val s = report.set("CAVP", "SHA3-$bits (all files)")
            for (kind in listOf("ShortMsg", "LongMsg", "Monte")) {
                s.na("SHA3-$bits not implemented", rsp("${Corpus.CAVP_SHA3}/SHA3_$bits$kind.rsp").count { "MD" in it.second })
            }
        }
        for (fn in listOf(Fn.SHAKE128, Fn.SHAKE256)) {
            val n = if (fn == Fn.SHAKE128) 128 else 256
            for (kind in listOf("ShortMsg", "LongMsg")) {
                val s = report.set("CAVP", "${fn.label} $kind")
                for ((h, r) in rsp("${Corpus.CAVP_SHAKE}/SHAKE$n$kind.rsp")) {
                    val outBits = h.getValue("Outputlen").toInt()
                    s.check("Len=${r["Len"]}") { diff("Output", fn.hash(cavpMsg(r), outBits / 8), r.getValue("Output")) }
                }
            }
            val vo = report.set("CAVP", "${fn.label} VariableOut")
            for ((_, r) in rsp("${Corpus.CAVP_SHAKE}/SHAKE${n}VariableOut.rsp").filter { "COUNT" in it.second }) {
                val outBits = r.getValue("Outputlen").toInt()
                vo.check("COUNT=${r["COUNT"]}") {
                    if (outBits % 8 != 0) return@check "bit-length output in the byte-oriented file"
                    diff("Output", fn.hash(unhex(r.getValue("Msg")), outBits / 8), r.getValue("Output"))
                }
            }
            val mc = report.set("CAVP", "${fn.label} Monte")
            val recs = rsp("${Corpus.CAVP_SHAKE}/SHAKE${n}Monte.rsp")
            val h = recs.first().first
            val minB = h.getValue("Minimum Output Length (bits)").toInt() / 8
            val maxB = h.getValue("Maximum Output Length (bits)").toInt() / 8
            val seed = unhex(recs.first { "Msg" in it.second }.second.getValue("Msg"))
            val results = recs.filter { "COUNT" in it.second }.map { it.second }
            shakeMonte(fn, seed, minB, maxB, results.size).forEachIndexed { j, out ->
                val r = results[j]
                mc.check("COUNT=${r["COUNT"]}") {
                    if (r.getValue("Outputlen").toInt() != out.size * 8) {
                        "Outputlen ${out.size * 8}, want ${r["Outputlen"]}"
                    } else {
                        diff("Output", out, r.getValue("Output"))
                    }
                }
            }
        }
        report.finish()
    }

    /**
     * The SHAKE Monte Carlo test of SHA3VS §6.3.3 and ACVP: each step hashes the leftmost 128
     * bits of the previous output (zero-padded) to the current length, and the next length is
     * minOutBytes + (the output's rightmost 16 bits mod range). Returns the 1000th output of
     * each of [rounds] rounds.
     */
    private fun shakeMonte(
        fn: Fn,
        seed: ByteArray,
        minBytes: Int,
        maxBytes: Int,
        rounds: Int,
    ): List<ByteArray> {
        val range = maxBytes - minBytes + 1
        var outLen = maxBytes
        var md = seed
        val results = mutableListOf<ByteArray>()
        repeat(rounds) {
            repeat(1000) {
                val m = ByteArray(16)
                md.copyInto(m, 0, 0, minOf(16, md.size))
                md = fn.hash(m, outLen)
                val right = ((md[md.size - 2].toInt() and 0xFF) shl 8) or (md[md.size - 1].toInt() and 0xFF)
                outLen = minBytes + right % range
            }
            results += md
        }
        return results
    }

    // ------------------------------------------------------------------ ACVP

    @Test
    fun acvp() {
        val report = VectorReport("SHA-3")
        for ((fn, dir) in listOf(Fn.SHA3_256 to "SHA3-256-2.0", Fn.SHA3_512 to "SHA3-512-2.0")) {
            val doc = Corpus.json("${Corpus.ACVP}/$dir/internalProjection.json").obj()
            for (g in doc.objs("testGroups")) {
                val type = g.str("testType")
                val s = report.set("ACVP", "$dir tg${g.int("tgId")} $type")
                for (t in g.objs("tests")) {
                    val id = "tcId=${t.int("tcId")}"
                    when (type) {
                        "AFT" -> {
                            s.check(id) {
                                val len = t.long("len")
                                val got =
                                    if (len % 8 == 0L) fn.hash(t.bytes("msg")) else fn.hashBits(t.bytes("msg"), len, fn.digestSize, leftAligned = true)
                                diff("md (len=$len)", got, t.str("md"))
                            }
                        }

                        "MCT" -> {
                            var md = t.bytes("msg")
                            for ((j, r) in t.objs("resultsArray").withIndex()) {
                                repeat(1000) { md = fn.hash(md) }
                                s.check("$id round $j") { diff("md", md, r.str("md")) }
                            }
                        }

                        "LDT" -> {
                            s.check(id) { ldt(fn, t["largeMsg"].obj(), t.str("md")) }
                        }

                        else -> {
                            s.na("test type $type", 1)
                        }
                    }
                }
            }
        }
        for ((fn, dir) in listOf(
            Fn.SHAKE128 to "SHAKE-128-1.0",
            Fn.SHAKE256 to "SHAKE-256-1.0",
            Fn.SHAKE128 to "SHAKE-128-FIPS202",
            Fn.SHAKE256 to "SHAKE-256-FIPS202",
        )) {
            val doc = Corpus.json("${Corpus.ACVP}/$dir/internalProjection.json").obj()
            for (g in doc.objs("testGroups")) {
                val type = g.str("testType")
                val s = report.set("ACVP", "$dir tg${g.int("tgId")} $type")
                for (t in g.objs("tests")) {
                    val id = "tcId=${t.int("tcId")}"
                    when (type) {
                        "AFT", "VOT" -> {
                            s.check(id) {
                                val len = t.long("len")
                                val outBits = t.int("outLen")
                                val outBytes = (outBits + 7) / 8
                                val full =
                                    if (len % 8 == 0L) fn.hash(t.bytes("msg"), outBytes) else fn.hashBits(t.bytes("msg"), len, outBytes, leftAligned = true)
                                diff("md (len=$len, outLen=$outBits)", truncateBits(full, outBits, leftAligned = dir.endsWith("FIPS202")), t.str("md"))
                            }
                        }

                        "MCT" -> {
                            val results = t.objs("resultsArray")
                            val outs = shakeMonte(fn, t.bytes("msg"), g.int("minOutLen") / 8, g.int("maxOutLen") / 8, results.size)
                            for ((j, r) in results.withIndex()) {
                                s.check("$id round $j") {
                                    if (r.int("outLen") != outs[j].size * 8) "outLen ${outs[j].size * 8}, want ${r.int("outLen")}" else diff("md", outs[j], r.str("md"))
                                }
                            }
                        }

                        else -> {
                            s.na("test type $type", 1)
                        }
                    }
                }
            }
        }
        report.finish()
    }

    /** ACVP's large-data test: [largeMsg]'s content repeated to its full length (in bits), streamed. */
    private fun ldt(
        fn: Fn,
        largeMsg: Map<String, Any?>,
        md: String,
    ): String? {
        if (largeMsg.str("expansionTechnique") != "repeating") return "unknown expansion ${largeMsg["expansionTechnique"]}"
        val content = largeMsg.bytes("content")
        require(largeMsg.long("contentLength") == content.size * 8L)
        val total = largeMsg.long("fullLength") / 8
        val chunk = ByteArray(1 shl 20)
        for (i in chunk.indices) chunk[i] = content[i % content.size]
        val sponge = Keccak(fn.rate, fn.suffix)
        var done = 0L
        while (done < total) {
            // A chunk is a whole number of contents, so every chunk starts at offset 0 of one.
            val n = minOf(chunk.size.toLong(), total - done).toInt()
            sponge.absorb(chunk, 0, n)
            done += n
        }
        return diff("md (${total shr 30} GiB)", sponge.squeeze(fn.digestSize), md)
    }

    // ------------------------------------------------------------------ XKCP

    @Test
    fun xkcp() {
        val report = VectorReport("SHA-3")
        val kat = Regex("""Len = (\d+)\s+Msg = ([0-9A-Fa-f]+)\s+(MD|Squeezed) = ([0-9A-Fa-f]+)""")
        for ((fn, file) in listOf(
            Fn.SHA3_256 to "ShortMsgKAT_SHA3-256.txt",
            Fn.SHA3_512 to "ShortMsgKAT_SHA3-512.txt",
            Fn.SHAKE128 to "ShortMsgKAT_SHAKE128.txt",
            Fn.SHAKE256 to "ShortMsgKAT_SHAKE256.txt",
        )) {
            val bytes = report.set("XKCP", "$file byte-aligned")
            val bits = report.set("XKCP", "$file bit-length (internal sponge)")
            for (m in kat.findAll(Corpus.text("${Corpus.XKCP}/$file"))) {
                val len = m.groupValues[1].toLong()
                val msg = unhex(m.groupValues[2])
                val want = m.groupValues[4]
                val outLen = want.length / 2
                if (len % 8 == 0L) {
                    bytes.check("Len=$len") { diff("output", fn.hash(msg.copyOf((len / 8).toInt()), outLen), want) }
                } else {
                    bits.check("Len=$len") { diff("output", fn.hashBits(msg, len, outLen, leftAligned = false), want) }
                }
            }
        }
        // Keccak-f[1600] itself, on the two inputs of KeccakF-1600-IntermediateValues.txt.
        val perm = report.set("XKCP", "KeccakF-1600-IntermediateValues (internal keccakF)")
        val text = Corpus.lines("${Corpus.XKCP}/KeccakF-1600-IntermediateValues.txt")
        val inputs = text.indices.filter { text[it].startsWith("Input of permutation") }.map { text[it + 1] }
        val outputs = text.indices.filter { text[it].startsWith("State after permutation") }.map { text[it + 1] }
        for ((i, pair) in inputs.zip(outputs).withIndex()) {
            perm.check("example $i") {
                val state = lanes(unhex(pair.first.replace(" ", "")))
                Keccak64.keccakF(state)
                diff("state", bytes(state), pair.second.replace(" ", ""))
            }
        }
        report.finish()
    }

    private fun lanes(b: ByteArray): LongArray = LongArray(25) { Keccak64.readLongLe(b, 8 * it) }

    private fun bytes(state: LongArray): ByteArray = ByteArray(200) { (state[it / 8] ushr (8 * (it % 8))).toByte() }

    // ------------------------------------------------------------------ CCTV SequenceHash

    /** c2sp.org/sequencehash v1.0.0 SequenceHash (F = 2, empty key) over SHA3-256 or SHA3-512. */
    @Test
    fun cctvSequenceHash() {
        val report = VectorReport("SHA-3")
        for ((fn, file) in listOf(Fn.SHA3_256 to "vectors_sha3_256.json", Fn.SHA3_512 to "vectors_sha3_512.json")) {
            val s = report.set("CCTV", "sequencehash $file")
            for ((i, v) in Corpus
                .json("${Corpus.CCTV}/sequencehash/hash/$file")
                .arr()
                .map { it.obj() }
                .withIndex()) {
                s.check("#$i") {
                    if (v.int("function_id") != 2 || v.str("key").isNotEmpty()) return@check "not a SequenceHash vector"
                    val b = fn.rate
                    val customizer = v.bytes("customizer")
                    val inputs = v.list("inputs").map { unhex(it as String) }
                    val headerI = pad("SEQHSH_I".encodeToByteArray() + msbf(2) + msbf(0), b)
                    val headerO = pad("SEQHSH_O".encodeToByteArray() + msbf(2) + msbf(customizer.size.toLong()) + msbf(0), b)
                    val inner = fn.hash(derive(ByteArray(0), fn, 0x55) + headerI + inputs.fold(ByteArray(0)) { acc, m -> acc + m + lsbf(m.size.toLong()) })
                    val outer =
                        fn.hash(
                            derive(ByteArray(0), fn, 0xaa) + headerO + derive(customizer, fn, 0x00) +
                                msbf(inputs.size.toLong()) + msbf(fn.digestSize.toLong()) + inner,
                        )
                    diff("inner_header", headerI, v.str("inner_header"))
                        ?: diff("outer_header", headerO, v.str("outer_header"))
                        ?: diff("inner_hash", inner, v.str("inner_hash"))
                        ?: diff("final_output", outer, v.str("final_output"))
                }
            }
        }
        report.finish()
    }

    private fun pad(
        x: ByteArray,
        b: Int,
    ): ByteArray = if (x.isEmpty()) ByteArray(b) else x.copyOf((x.size + b - 1) / b * b)

    private fun derive(
        i: ByteArray,
        fn: Fn,
        tweak: Int,
    ): ByteArray {
        val r = if (i.size <= fn.rate) pad(i, fn.rate) else pad(fn.hash(i), fn.rate)
        r[0] = (r[0].toInt() xor tweak).toByte()
        return r
    }

    private fun msbf(v: Long): ByteArray = ByteArray(16) { if (it < 8) 0 else (v ushr (8 * (15 - it))).toByte() }

    private fun lsbf(v: Long): ByteArray = ByteArray(16) { if (it >= 8) 0 else (v ushr (8 * it)).toByte() }
}
