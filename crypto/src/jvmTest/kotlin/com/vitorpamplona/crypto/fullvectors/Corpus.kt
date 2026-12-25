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

import java.io.File
import java.util.zip.GZIPInputStream
import kotlin.test.fail

/**
 * The official test-vector corpus that `scripts/pq/fetch.py` downloads and checks against
 * `scripts/pq/vectors.sha256`. Its root comes from the `pqVectorsDir` system property, which
 * `:crypto:fullVectorsTest` sets from `-PpqVectorsDir=` or the `PQ_VECTORS_DIR` environment
 * variable. A missing corpus fails the run: these suites never skip.
 */
internal object Corpus {
    val root: File by lazy {
        val path =
            System.getProperty("pqVectorsDir")?.takeIf { it.isNotBlank() }
                ?: System.getenv("PQ_VECTORS_DIR")?.takeIf { it.isNotBlank() }
                ?: fail("No vector corpus: run scripts/pq/fetch.py <dir>, then pass -PpqVectorsDir=<dir> (or PQ_VECTORS_DIR)")
        val dir = File(path)
        if (!File(dir, "src").isDirectory || !File(dir, "nist-cavp").isDirectory) {
            fail("Vector corpus $dir is missing or incomplete: run scripts/pq/fetch.py $dir")
        }
        dir
    }

    fun file(path: String): File {
        val f = File(root, path)
        if (!f.isFile) fail("Vector file missing from the corpus: $path")
        return f
    }

    fun text(path: String): String = file(path).readText()

    fun lines(path: String): List<String> =
        if (path.endsWith(".gz")) {
            GZIPInputStream(file(path).inputStream()).bufferedReader().readLines()
        } else {
            file(path).readLines()
        }

    fun json(path: String): Any? = Json.parse(text(path))

    const val ACVP = "src/ACVP-Server/gen-val/json-files"
    const val WYCHEPROOF = "src/wycheproof/testvectors_v1"
    const val CCTV = "src/CCTV"
    const val CAVP_SHA3 = "nist-cavp/sha-3bytetestvectors"
    const val CAVP_SHAKE = "nist-cavp/shakebytetestvectors"
    const val XKCP = "src/XKCP/tests/TestVectors"

    /** Opt-in for the runs CCTV calls "for development" (a million ML-KEM tests and more). */
    val long: Boolean get() = System.getProperty("pqVectorsLong") == "true"
}

/**
 * One row of the report: a source, a set within it, and what happened to its cases. Every case
 * is either checked (passed or failed) or counted as not applicable with a reason.
 */
internal class VectorSet(
    val algorithm: String,
    val source: String,
    val set: String,
) {
    var passed = 0
    var failed = 0
    val notApplicable = linkedMapOf<String, Int>()
    val failures = mutableListOf<String>()

    /** Checks one case; [detail] says what differed. An exception counts as a failure. */
    inline fun check(
        id: Any?,
        block: () -> String?,
    ) {
        val problem =
            try {
                block()
            } catch (e: Throwable) {
                if (e is VirtualMachineError) throw e
                "threw ${e::class.simpleName}: ${e.message}"
            }
        if (problem == null) {
            passed++
        } else {
            failed++
            failures += "$id: $problem"
        }
    }

    fun na(
        why: String,
        count: Int = 1,
    ) {
        if (count > 0) notApplicable[why] = (notApplicable[why] ?: 0) + count
    }

    val run: Int get() = passed + failed
}

/** Collects the sets of one test method, prints them, appends them to the report, and fails on any failure. */
internal class VectorReport(
    private val algorithm: String,
) {
    private val sets = mutableListOf<VectorSet>()

    fun set(
        source: String,
        set: String,
    ): VectorSet = VectorSet(algorithm, source, set).also { sets += it }

    fun finish() {
        val text =
            buildString {
                for (s in sets) {
                    append("${s.algorithm} | ${s.source} | ${s.set} | run ${s.run} | passed ${s.passed} | failed ${s.failed}")
                    if (s.notApplicable.isNotEmpty()) {
                        append(" | n/a ")
                        append(s.notApplicable.entries.joinToString("; ") { "${it.value} ${it.key}" })
                    }
                    append('\n')
                    for (f in s.failures.take(MAX_LISTED)) append("    FAIL ").append(f.take(600)).append('\n')
                    if (s.failures.size > MAX_LISTED) append("    ... ${s.failures.size - MAX_LISTED} more\n")
                }
            }
        print(text)
        System.getProperty("pqVectorsReport")?.let { path ->
            synchronized(VectorReport::class.java) {
                File(path).apply { parentFile?.mkdirs() }.appendText(text)
            }
        }
        val failed = sets.filter { it.failed > 0 }
        if (failed.isNotEmpty()) {
            fail(failed.joinToString("\n") { s -> "${s.source} ${s.set}: ${s.failed} failed, first: ${s.failures.first().take(600)}" })
        }
        val empty = sets.filter { it.run == 0 && it.notApplicable.isEmpty() }
        if (empty.isNotEmpty()) fail("Sets with no cases (corpus layout changed?): " + empty.joinToString { "${it.source} ${it.set}" })
    }

    private companion object {
        const val MAX_LISTED = 40
    }
}

/** Fast hex, either case. */
internal fun unhex(s: String): ByteArray {
    require(s.length % 2 == 0) { "odd-length hex" }
    val out = ByteArray(s.length / 2)
    for (i in out.indices) out[i] = ((nibble(s[2 * i]) shl 4) or nibble(s[2 * i + 1])).toByte()
    return out
}

private fun nibble(c: Char): Int =
    when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> throw IllegalArgumentException("not hex: $c")
    }

private val HEX = "0123456789abcdef".toCharArray()

internal fun ByteArray.hex(): String {
    val out = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        out[2 * i] = HEX[v ushr 4]
        out[2 * i + 1] = HEX[v and 15]
    }
    return String(out)
}

/** null when equal, else a short description of the difference. */
internal fun diff(
    what: String,
    got: ByteArray?,
    want: String,
): String? {
    val w = want.lowercase()
    val g = got?.hex()
    if (g == w) return null
    if (g == null) return "$what: got nothing, want ${w.take(64)}"
    val at = g.zip(w).indexOfFirst { (a, b) -> a != b }.let { if (it < 0) minOf(g.length, w.length) else it }
    return "$what differs at byte ${at / 2} (got ${g.length / 2} bytes ${g.drop(at / 2 * 2).take(32)}.., want ${w.length / 2} bytes ${w.drop(at / 2 * 2).take(32)}..)"
}

/** Runs [block] and reports whether it threw [IllegalArgumentException] (or [IllegalStateException]). */
internal inline fun rejects(block: () -> Any?): Boolean =
    try {
        val _ = block()
        false
    } catch (e: IllegalArgumentException) {
        true
    } catch (e: IllegalStateException) {
        true
    }

// Typed access to the parsed JSON.
@Suppress("UNCHECKED_CAST")
internal fun Any?.obj(): Map<String, Any?> = this as Map<String, Any?>

@Suppress("UNCHECKED_CAST")
internal fun Any?.arr(): List<Any?> = this as List<Any?>

internal fun Map<String, Any?>.str(key: String): String = this[key] as String

internal fun Map<String, Any?>.strOrNull(key: String): String? = this[key] as String?

internal fun Map<String, Any?>.int(key: String): Int = (this[key] as Number).toInt()

internal fun Map<String, Any?>.long(key: String): Long = (this[key] as Number).toLong()

internal fun Map<String, Any?>.bool(key: String): Boolean = this[key] as Boolean

internal fun Map<String, Any?>.list(key: String): List<Any?> = this[key].arr()

internal fun Map<String, Any?>.objs(key: String): List<Map<String, Any?>> = this[key].arr().map { it.obj() }

internal fun Map<String, Any?>.bytes(key: String): ByteArray = unhex(str(key))

/** A minimal JSON reader for the vector files: objects, arrays, strings, numbers, booleans, null. */
internal object Json {
    fun parse(text: String): Any? {
        val p = Parser(text)
        val v = p.value()
        p.ws()
        require(p.i == text.length) { "trailing data at ${p.i}" }
        return v
    }

    private class Parser(
        val s: String,
    ) {
        var i = 0

        fun ws() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++
        }

        fun value(): Any? {
            ws()
            return when (val c = s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> string()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> if (c == '-' || c in '0'..'9') number() else throw IllegalArgumentException("bad JSON at $i: $c")
            }
        }

        fun lit(
            word: String,
            v: Any?,
        ): Any? {
            require(s.startsWith(word, i)) { "bad JSON at $i" }
            i += word.length
            return v
        }

        fun obj(): Map<String, Any?> {
            val m = LinkedHashMap<String, Any?>()
            i++
            ws()
            if (s[i] == '}') {
                i++
                return m
            }
            while (true) {
                ws()
                val k = string()
                ws()
                require(s[i] == ':') { "expected : at $i" }
                i++
                m[k] = value()
                ws()
                when (s[i++]) {
                    ',' -> continue
                    '}' -> return m
                    else -> throw IllegalArgumentException("bad object at ${i - 1}")
                }
            }
        }

        fun arr(): List<Any?> {
            val l = ArrayList<Any?>()
            i++
            ws()
            if (s[i] == ']') {
                i++
                return l
            }
            while (true) {
                l += value()
                ws()
                when (s[i++]) {
                    ',' -> continue
                    ']' -> return l
                    else -> throw IllegalArgumentException("bad array at ${i - 1}")
                }
            }
        }

        fun string(): String {
            require(s[i] == '"') { "expected string at $i" }
            i++
            val start = i
            while (s[i] != '"' && s[i] != '\\') i++
            if (s[i] == '"') return s.substring(start, i++)
            val b = StringBuilder().append(s, start, i)
            while (true) {
                val c = s[i++]
                when (c) {
                    '"' -> {
                        return b.toString()
                    }

                    '\\' -> {
                        when (val e = s[i++]) {
                            'n' -> {
                                b.append('\n')
                            }

                            't' -> {
                                b.append('\t')
                            }

                            'r' -> {
                                b.append('\r')
                            }

                            'b' -> {
                                b.append('\b')
                            }

                            'f' -> {
                                b.append('\u000c')
                            }

                            'u' -> {
                                b.append(s.substring(i, i + 4).toInt(16).toChar())
                                i += 4
                            }

                            else -> {
                                b.append(e)
                            }
                        }
                    }

                    else -> {
                        b.append(c)
                    }
                }
            }
        }

        fun number(): Number {
            val start = i
            if (s[i] == '-') i++
            while (i < s.length && (s[i].isDigit() || s[i] in ".eE+-")) i++
            val t = s.substring(start, i)
            return if (t.any { it in ".eE" }) t.toDouble() else t.toLong()
        }
    }
}
