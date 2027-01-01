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

/** noble (@noble/hashes, ciphers, curves), the audited pure-JavaScript reference. */
@State(Scope.Benchmark)
class Noble {
    private val nonces = NonceCounter()
    private val message1k = uint8(Inputs.message1k)
    private val message16k = uint8(Inputs.message16k)
    private val aad = uint8(Inputs.aad)
    private val aesKey = uint8(Inputs.aesKey)
    private val chachaKey = uint8(Inputs.chachaKey)
    private val hmacKey = uint8(Inputs.hmacKey)
    private val password = uint8(Inputs.password)
    private val argon2Salt = uint8(Inputs.argon2Salt)
    private val xNonce = uint8(ByteArray(24) { it.toByte() })
    private val x25519Private = uint8(Inputs.x25519Private)
    private val x25519Public = uint8(Inputs.x25519Public)
    private val ed25519Seed = uint8(Inputs.ed25519Seed)
    private val p256Private = uint8(Inputs.p256Private)
    private val p256Public = uint8(Inputs.p256Public)
    private val p384Private = uint8(Inputs.p384Private)
    private val p384Public = uint8(Inputs.p384Public)
    private var ed25519Public: dynamic = null
    private var ed25519Signature: dynamic = null

    // Post-quantum: @noble/post-quantum, keys from the same seeds as crypto-kmp's.
    private val mlKemSeed = uint8(Inputs.mlKemSeed)
    private val mlDsaSeed = uint8(Inputs.mlDsaSeed)
    val xWingSeed = uint8(Inputs.xWingSeed)
    var mlKem: dynamic = null
    private var mlKemCiphertext: dynamic = null
    var mlKem1024: dynamic = null
    private var mlKem1024Ciphertext: dynamic = null
    var mlDsa: dynamic = null
    var mlDsa87: dynamic = null
    private var mlDsaSignature: dynamic = null
    private var mlDsa87Signature: dynamic = null
    var xWingPublic: dynamic = null
    private var xWingCiphertext: dynamic = null

    @Setup
    fun setup() {
        ed25519Public = NobleEd25519.ed25519.getPublicKey(ed25519Seed)
        ed25519Signature = NobleEd25519.ed25519.sign(message1k, ed25519Seed)
        mlKem = NobleMlKem.ml_kem768.keygen(mlKemSeed)
        mlKemCiphertext = NobleMlKem.ml_kem768.encapsulate(mlKem.publicKey).cipherText
        mlKem1024 = NobleMlKem.ml_kem1024.keygen(mlKemSeed)
        mlKem1024Ciphertext = NobleMlKem.ml_kem1024.encapsulate(mlKem1024.publicKey).cipherText
        mlDsa = NobleMlDsa.ml_dsa44.keygen(mlDsaSeed)
        mlDsa87 = NobleMlDsa.ml_dsa87.keygen(mlDsaSeed)
        mlDsaSignature = NobleMlDsa.ml_dsa44.sign(message1k, mlDsa.secretKey)
        mlDsa87Signature = NobleMlDsa.ml_dsa87.sign(message1k, mlDsa87.secretKey)
        xWingPublic = NobleHybrid.ml_kem768_x25519.keygen(xWingSeed).publicKey
        xWingCiphertext = NobleHybrid.ml_kem768_x25519.encapsulate(xWingPublic).cipherText
    }

    @Benchmark
    fun sha256(): Any = NobleSha2.sha256(message1k)

    @Benchmark
    fun sha512(): Any = NobleSha2.sha512(message1k)

    @Benchmark
    fun hmacSha256(): Any = NobleHmac.hmac(NobleSha2.asDynamic().sha256, hmacKey, message1k)

    @Benchmark
    fun hkdfSha256(): Any = NobleHkdf.hkdf(NobleSha2.asDynamic().sha256, hmacKey, aad, aad, 32)

    @Benchmark
    fun argon2id(): Any {
        val options = js("({})")
        options.t = Inputs.ARGON2_ITERATIONS
        options.m = Inputs.ARGON2_MEMORY_KIB
        options.p = 1
        options.dkLen = 32
        return NobleArgon2.argon2id(password, argon2Salt, options)
    }

    @Benchmark
    fun aesGcm1k(): Any = NobleAes.gcm(aesKey, uint8(nonces.next()), aad).encrypt(message1k)

    @Benchmark
    fun aesGcm16k(): Any = NobleAes.gcm(aesKey, uint8(nonces.next()), aad).encrypt(message16k)

    @Benchmark
    fun chaChaPoly1k(): Any = NobleChacha.chacha20poly1305(chachaKey, uint8(nonces.next()), aad).encrypt(message1k)

    @Benchmark
    fun chaChaPoly16k(): Any = NobleChacha.chacha20poly1305(chachaKey, uint8(nonces.next()), aad).encrypt(message16k)

    @Benchmark
    fun xChaChaPoly1k(): Any = NobleChacha.xchacha20poly1305(chachaKey, xNonce, aad).encrypt(message1k)

    @Benchmark
    fun x25519PublicKey(): Any = NobleEd25519.x25519.getPublicKey(x25519Private)

    @Benchmark
    fun x25519SharedSecret(): Any = NobleEd25519.x25519.getSharedSecret(x25519Private, x25519Public)

    @Benchmark
    fun p256PublicKey(): Any = NobleNist.p256.getPublicKey(p256Private, false)

    // The shared point, encoded; its x-coordinate (bytes 1-32) is the TLS shared secret.
    @Benchmark
    fun p256SharedSecret(): Any = NobleNist.p256.getSharedSecret(p256Private, p256Public).subarray(1, 33)

    @Benchmark
    fun p384PublicKey(): Any = NobleNist.p384.getPublicKey(p384Private, false)

    // The shared point, encoded; its x-coordinate (bytes 1-48) is the TLS shared secret.
    @Benchmark
    fun p384SharedSecret(): Any = NobleNist.p384.getSharedSecret(p384Private, p384Public).subarray(1, 49)

    @Benchmark
    fun ed25519Sign(): Any = NobleEd25519.ed25519.sign(message1k, ed25519Seed)

    @Benchmark
    fun ed25519Verify(): Boolean = NobleEd25519.ed25519.verify(ed25519Signature, message1k, ed25519Public) as Boolean

    @Benchmark
    fun sha3256(): Any = NobleSha3.sha3_256(message1k)

    @Benchmark
    fun sha3512(): Any = NobleSha3.sha3_512(message1k)

    @Benchmark
    fun shake128(): Any = NobleSha3.shake128(message1k, js("({ dkLen: 32 })"))

    @Benchmark
    fun shake256(): Any = NobleSha3.shake256(message1k, js("({ dkLen: 64 })"))

    @Benchmark
    fun mlKem768KeyGen(): Any = NobleMlKem.ml_kem768.keygen(mlKemSeed).publicKey

    @Benchmark
    fun mlKem768Encaps(): Any = NobleMlKem.ml_kem768.encapsulate(mlKem.publicKey).cipherText

    @Benchmark
    fun mlKem768Decaps(): Any = NobleMlKem.ml_kem768.decapsulate(mlKemCiphertext, mlKem.secretKey)

    @Benchmark
    fun mlKem1024KeyGen(): Any = NobleMlKem.ml_kem1024.keygen(mlKemSeed).publicKey

    @Benchmark
    fun mlKem1024Encaps(): Any = NobleMlKem.ml_kem1024.encapsulate(mlKem1024.publicKey).cipherText

    @Benchmark
    fun mlKem1024Decaps(): Any = NobleMlKem.ml_kem1024.decapsulate(mlKem1024Ciphertext, mlKem1024.secretKey)

    @Benchmark
    fun mlDsa44KeyGen(): Any = NobleMlDsa.ml_dsa44.keygen(mlDsaSeed).publicKey

    // Hedged, noble's default.
    @Benchmark
    fun mlDsa44Sign(): Any = NobleMlDsa.ml_dsa44.sign(message1k, mlDsa.secretKey)

    @Benchmark
    fun mlDsa44Verify(): Boolean = NobleMlDsa.ml_dsa44.verify(mlDsaSignature, message1k, mlDsa.publicKey) as Boolean

    @Benchmark
    fun mlDsa87KeyGen(): Any = NobleMlDsa.ml_dsa87.keygen(mlDsaSeed).publicKey

    @Benchmark
    fun mlDsa87Sign(): Any = NobleMlDsa.ml_dsa87.sign(message1k, mlDsa87.secretKey)

    @Benchmark
    fun mlDsa87Verify(): Boolean = NobleMlDsa.ml_dsa87.verify(mlDsa87Signature, message1k, mlDsa87.publicKey) as Boolean

    @Benchmark
    fun xWingKeyGen(): Any = NobleHybrid.ml_kem768_x25519.keygen(xWingSeed).publicKey

    @Benchmark
    fun xWingEncaps(): Any = NobleHybrid.ml_kem768_x25519.encapsulate(xWingPublic).cipherText

    @Benchmark
    fun xWingDecaps(): Any = NobleHybrid.ml_kem768_x25519.decapsulate(xWingCiphertext, xWingSeed)
}
