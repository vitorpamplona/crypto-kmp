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
package com.vitorpamplona.crypto.benchmark

import kotlinx.benchmark.Benchmark
import kotlinx.benchmark.Scope
import kotlinx.benchmark.Setup
import kotlinx.benchmark.State
import kotlin.js.Promise

/**
 * hpke-js (@hpke/core and @hpke/hybridkem-x-wing), the RFC 9180 implementation for JavaScript.
 * Its API is async, over Web Crypto: here Node's, which is OpenSSL for X25519, HKDF and AES-GCM,
 * while its X-Wing runs the pure-JavaScript `mlkem` package and noble's X25519. The benchmarks
 * return a Promise, which benchmark.js waits for. The keys are crypto-kmp's, imported once.
 */
@State(Scope.Benchmark)
class HpkeJs {
    val xWingSuite: dynamic = suite(construct(HpkeXWing.XWing))
    val x25519Suite: dynamic = suite(construct(HpkeCore.DhkemX25519HkdfSha256))
    private val ikm = uint8(Inputs.hpkeIkm)
    private val info = uint8(Inputs.hpkeInfo)
    private val aad = uint8(Inputs.aad)
    private val message = uint8(Inputs.hpkeMessage)

    /** For each suite, a Promise of { pk, sk, enc, ct }: the keys and a message crypto-kmp sealed. */
    lateinit var xWing: Promise<dynamic>
    lateinit var x25519: Promise<dynamic>

    @Setup
    fun setup() {
        val kmp = CryptoKmp().apply { setup() }
        xWing = keys(xWingSuite, kmp.hpkeXWingKeys, kmp.hpkeXWingSealed.enc, kmp.hpkeXWingSealed.ciphertext)
        x25519 = keys(x25519Suite, kmp.hpkeX25519Keys, kmp.hpkeX25519Sealed.enc, kmp.hpkeX25519Sealed.ciphertext)
    }

    // hpke-js derives X-Wing keys as the X-Wing draft does, SHAKE256(ikm, 32), not with
    // draft-ietf-hpke-pq's LabeledDerive: the same work, other bytes.
    @Benchmark
    fun hpkeXWingDeriveKeyPair(): Promise<Any?> = xWingSuite.kem.deriveKeyPair(ikm).unsafeCast<Promise<Any?>>()

    @Benchmark
    fun hpkeXWingSeal(): Promise<Any?> = seal(xWingSuite, xWing)

    @Benchmark
    fun hpkeXWingOpen(): Promise<Any?> = open(xWingSuite, xWing)

    @Benchmark
    fun hpkeX25519Seal(): Promise<Any?> = seal(x25519Suite, x25519)

    @Benchmark
    fun hpkeX25519Open(): Promise<Any?> = open(x25519Suite, x25519)

    /** Single-shot seal: resolves to { ct, enc }. */
    fun seal(
        suite: dynamic,
        keys: Promise<dynamic>,
    ): Promise<Any?> =
        keys
            .asDynamic()
            .then { k: dynamic ->
                val params: dynamic = js("({})")
                params.recipientPublicKey = k.pk
                params.info = info
                suite.seal(params, message, aad)
            }.unsafeCast<Promise<Any?>>()

    /** Single-shot open of crypto-kmp's message: resolves to the plaintext's ArrayBuffer. */
    fun open(
        suite: dynamic,
        keys: Promise<dynamic>,
    ): Promise<Any?> = keys.asDynamic().then { k: dynamic -> openWith(suite, k.sk, k.enc, k.ct) }.unsafeCast<Promise<Any?>>()

    fun openWith(
        suite: dynamic,
        sk: dynamic,
        enc: dynamic,
        ct: dynamic,
    ): Promise<Any?> {
        val params: dynamic = js("({})")
        params.recipientKey = sk
        params.enc = enc
        params.info = info
        return suite.open(params, ct, aad).unsafeCast<Promise<Any?>>()
    }

    private fun keys(
        suite: dynamic,
        pair: Pair<ByteArray, ByteArray>,
        enc: ByteArray,
        ct: ByteArray,
    ): Promise<dynamic> {
        val sk: Promise<dynamic> = suite.kem.deserializePrivateKey(uint8(pair.first.copyOf())).unsafeCast<Promise<dynamic>>()
        val pk: Promise<dynamic> = suite.kem.deserializePublicKey(uint8(pair.second.copyOf())).unsafeCast<Promise<dynamic>>()
        return Promise.all(arrayOf(sk, pk)).then { both ->
            val k: dynamic = js("({})")
            k.sk = both[0]
            k.pk = both[1]
            k.enc = uint8(enc)
            k.ct = uint8(ct)
            k
        }
    }

    private fun suite(kem: dynamic): dynamic {
        val params: dynamic = js("({})")
        params.kem = kem
        params.kdf = construct(HpkeCore.HkdfSha256)
        params.aead = construct(HpkeCore.Aes128Gcm)
        return construct(HpkeCore.CipherSuite, params)
    }

    private fun construct(
        ctor: dynamic,
        arg: dynamic = undefined,
    ): dynamic = js("new ctor(arg)")
}
