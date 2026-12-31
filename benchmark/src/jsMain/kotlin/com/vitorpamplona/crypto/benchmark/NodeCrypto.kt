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

/**
 * node:crypto, which is OpenSSL in C with the CPU's AES and SHA instructions: the ceiling for
 * JavaScript on a server, and absent from browsers, whose Web Crypto is async-only.
 */
@State(Scope.Benchmark)
class NodeCrypto {
    private val nonces = NonceCounter()
    private var x25519: dynamic = null
    private var p256: dynamic = null
    private var p384: dynamic = null
    private var ed25519Private: dynamic = null
    private var ed25519Public: dynamic = null
    private var ed25519Signature: dynamic = null

    // ML-KEM and ML-DSA arrived in Node 24.7 (OpenSSL 3.5); on an older Node these stay null.
    val hasPostQuantum: Boolean = jsTypeOf(nodeCrypto.encapsulate) == "function"
    var mlKemPrivate: dynamic = null
    var mlKemPublic: dynamic = null
    private var mlKemCiphertext: dynamic = null
    var mlKem1024Private: dynamic = null
    var mlKem1024Public: dynamic = null
    private var mlKem1024Ciphertext: dynamic = null
    var mlDsaPrivate: dynamic = null
    var mlDsa87Private: dynamic = null
    var mlDsaPublic: dynamic = null
    var mlDsa87Public: dynamic = null
    private var mlDsaSignature: dynamic = null
    private var mlDsa87Signature: dynamic = null

    @Setup
    fun setup() {
        // diffieHellman's argument: our private key and the peer's public one.
        x25519 = js("({})")
        x25519.privateKey = rawKey("X25519", Inputs.x25519Private)
        x25519.publicKey = nodeCrypto.createPublicKey(jwk("X25519", Inputs.x25519Public, null))
        p256 = nodeCrypto.createECDH("prime256v1")
        p256.setPrivateKey(Inputs.p256Private)
        p384 = nodeCrypto.createECDH("secp384r1")
        p384.setPrivateKey(Inputs.p384Private)
        ed25519Private = rawKey("Ed25519", Inputs.ed25519Seed)
        ed25519Public = nodeCrypto.createPublicKey(ed25519Private)
        ed25519Signature = nodeCrypto.sign(null, Inputs.message1k, ed25519Private)
        if (hasPostQuantum) {
            // The same keys as crypto-kmp's: its seeds in PKCS#8, which OpenSSL expands.
            mlKemPrivate = pkcs8(PqDer.ML_KEM_768_PKCS8_SEED + Inputs.mlKemSeed)
            mlKemPublic = nodeCrypto.createPublicKey(mlKemPrivate)
            mlKemCiphertext = nodeCrypto.encapsulate(mlKemPublic).ciphertext
            mlKem1024Private = pkcs8(PqDer.ML_KEM_1024_PKCS8_SEED + Inputs.mlKemSeed)
            mlKem1024Public = nodeCrypto.createPublicKey(mlKem1024Private)
            mlKem1024Ciphertext = nodeCrypto.encapsulate(mlKem1024Public).ciphertext
            mlDsaPrivate = pkcs8(PqDer.ML_DSA_44_PKCS8_SEED + Inputs.mlDsaSeed)
            mlDsa87Private = pkcs8(PqDer.ML_DSA_87_PKCS8_SEED + Inputs.mlDsaSeed)
            mlDsaPublic = nodeCrypto.createPublicKey(mlDsaPrivate)
            mlDsa87Public = nodeCrypto.createPublicKey(mlDsa87Private)
            mlDsaSignature = nodeCrypto.sign(null, Inputs.message1k, mlDsaPrivate)
            mlDsa87Signature = nodeCrypto.sign(null, Inputs.message1k, mlDsa87Private)
        }
    }

    @Benchmark
    fun sha256(): Any = nodeCrypto.createHash("sha256").update(Inputs.message1k).digest()

    @Benchmark
    fun sha512(): Any = nodeCrypto.createHash("sha512").update(Inputs.message1k).digest()

    @Benchmark
    fun hmacSha256(): Any = nodeCrypto.createHmac("sha256", Inputs.hmacKey).update(Inputs.message1k).digest()

    @Benchmark
    fun hkdfSha256(): Any = nodeCrypto.hkdfSync("sha256", Inputs.hmacKey, Inputs.aad, Inputs.aad, 32)

    // With the post-quantum algorithms, in Node 24.7.
    @Benchmark
    fun argon2id(): Any {
        val options = js("({})")
        options.message = Inputs.password
        options.nonce = Inputs.argon2Salt
        options.memory = Inputs.ARGON2_MEMORY_KIB
        options.passes = Inputs.ARGON2_ITERATIONS
        options.parallelism = 1
        options.tagLength = 32
        return nodeCrypto.argon2Sync("argon2id", options)
    }

    @Benchmark
    fun aesGcm1k(): Any = aead("aes-256-gcm", Inputs.aesKey, Inputs.message1k)

    @Benchmark
    fun aesGcm16k(): Any = aead("aes-256-gcm", Inputs.aesKey, Inputs.message16k)

    @Benchmark
    fun chaChaPoly1k(): Any = aead("chacha20-poly1305", Inputs.chachaKey, Inputs.message1k)

    @Benchmark
    fun chaChaPoly16k(): Any = aead("chacha20-poly1305", Inputs.chachaKey, Inputs.message16k)

    @Benchmark
    fun x25519SharedSecret(): Any = nodeCrypto.diffieHellman(x25519)

    @Benchmark
    fun p256PublicKey(): Any {
        val ecdh = nodeCrypto.createECDH("prime256v1")
        ecdh.setPrivateKey(Inputs.p256Private)
        return ecdh.getPublicKey()
    }

    @Benchmark
    fun p256SharedSecret(): Any = p256.computeSecret(Inputs.p256Public)

    @Benchmark
    fun p384PublicKey(): Any {
        val ecdh = nodeCrypto.createECDH("secp384r1")
        ecdh.setPrivateKey(Inputs.p384Private)
        return ecdh.getPublicKey()
    }

    @Benchmark
    fun p384SharedSecret(): Any = p384.computeSecret(Inputs.p384Public)

    @Benchmark
    fun ed25519Sign(): Any = nodeCrypto.sign(null, Inputs.message1k, ed25519Private)

    @Benchmark
    fun ed25519Verify(): Boolean = nodeCrypto.verify(null, Inputs.message1k, ed25519Public, ed25519Signature) as Boolean

    @Benchmark
    fun sha3256(): Any = nodeCrypto.createHash("sha3-256").update(Inputs.message1k).digest()

    @Benchmark
    fun sha3512(): Any = nodeCrypto.createHash("sha3-512").update(Inputs.message1k).digest()

    @Benchmark
    fun shake128(): Any = nodeCrypto.createHash("shake128", js("({ outputLength: 32 })")).update(Inputs.message1k).digest()

    @Benchmark
    fun shake256(): Any = nodeCrypto.createHash("shake256", js("({ outputLength: 64 })")).update(Inputs.message1k).digest()

    // node:crypto takes no seed here: a fresh pair from OpenSSL's DRBG.
    @Benchmark
    fun mlKem768KeyGen(): Any = nodeCrypto.generateKeyPairSync("ml-kem-768").publicKey

    /** Key generation from crypto-kmp's seed, for the same-bytes test: the raw encapsulation key. */
    fun mlKem768KeyGenFromSeed(): Any = rawPublic(nodeCrypto.createPublicKey(pkcs8(PqDer.ML_KEM_768_PKCS8_SEED + Inputs.mlKemSeed)), PqDer.ML_KEM_768_X509.size)

    @Benchmark
    fun mlKem768Encaps(): Any = nodeCrypto.encapsulate(mlKemPublic).ciphertext

    @Benchmark
    fun mlKem768Decaps(): Any = nodeCrypto.decapsulate(mlKemPrivate, mlKemCiphertext)

    @Benchmark
    fun mlKem1024KeyGen(): Any = nodeCrypto.generateKeyPairSync("ml-kem-1024").publicKey

    /** Key generation from crypto-kmp's seed, for the same-bytes test: the raw encapsulation key. */
    fun mlKem1024KeyGenFromSeed(): Any = rawPublic(nodeCrypto.createPublicKey(pkcs8(PqDer.ML_KEM_1024_PKCS8_SEED + Inputs.mlKemSeed)), PqDer.ML_KEM_1024_X509.size)

    @Benchmark
    fun mlKem1024Encaps(): Any = nodeCrypto.encapsulate(mlKem1024Public).ciphertext

    @Benchmark
    fun mlKem1024Decaps(): Any = nodeCrypto.decapsulate(mlKem1024Private, mlKem1024Ciphertext)

    @Benchmark
    fun mlDsa44KeyGen(): Any = nodeCrypto.generateKeyPairSync("ml-dsa-44").publicKey

    fun mlDsa44KeyGenFromSeed(): Any = rawPublic(nodeCrypto.createPublicKey(pkcs8(PqDer.ML_DSA_44_PKCS8_SEED + Inputs.mlDsaSeed)), PqDer.ML_DSA_44_X509.size)

    // Hedged, OpenSSL's default.
    @Benchmark
    fun mlDsa44Sign(): Any = nodeCrypto.sign(null, Inputs.message1k, mlDsaPrivate)

    @Benchmark
    fun mlDsa44Verify(): Boolean = nodeCrypto.verify(null, Inputs.message1k, mlDsaPublic, mlDsaSignature) as Boolean

    @Benchmark
    fun mlDsa87KeyGen(): Any = nodeCrypto.generateKeyPairSync("ml-dsa-87").publicKey

    fun mlDsa87KeyGenFromSeed(): Any = rawPublic(nodeCrypto.createPublicKey(pkcs8(PqDer.ML_DSA_87_PKCS8_SEED + Inputs.mlDsaSeed)), PqDer.ML_DSA_87_X509.size)

    @Benchmark
    fun mlDsa87Sign(): Any = nodeCrypto.sign(null, Inputs.message1k, mlDsa87Private)

    @Benchmark
    fun mlDsa87Verify(): Boolean = nodeCrypto.verify(null, Inputs.message1k, mlDsa87Public, mlDsa87Signature) as Boolean

    private fun pkcs8(der: ByteArray): dynamic {
        val options: dynamic = js("({ format: 'der', type: 'pkcs8' })")
        options.key = js("Buffer").from(uint8(der))
        return nodeCrypto.createPrivateKey(options)
    }

    private fun rawPublic(
        key: dynamic,
        prefix: Int,
    ): dynamic = key.export(js("({ format: 'der', type: 'spki' })")).subarray(prefix)

    private fun aead(
        algorithm: String,
        key: ByteArray,
        message: ByteArray,
    ): dynamic {
        val options: dynamic = js("({ authTagLength: 16 })")
        val cipher = nodeCrypto.createCipheriv(algorithm, key, nonces.next(), options)
        cipher.setAAD(Inputs.aad)
        val ciphertext = cipher.update(message)
        cipher.final()
        return arrayOf(ciphertext, cipher.getAuthTag())
    }

    /** A private KeyObject from its raw 32 bytes, through the JWK form node:crypto accepts. */
    private fun rawKey(
        curve: String,
        d: ByteArray,
    ): dynamic {
        val public =
            if (curve == "X25519") {
                com.vitorpamplona.crypto.curve25519.X25519
                    .publicFromPrivate(d)
            } else {
                com.vitorpamplona.crypto.curve25519.Ed25519
                    .keyPairFromSeed(d)
                    .publicKey
            }
        return nodeCrypto.createPrivateKey(jwk(curve, public, d))
    }

    private fun jwk(
        curve: String,
        x: ByteArray,
        d: ByteArray?,
    ): dynamic {
        val key: dynamic = js("({ kty: 'OKP' })")
        key.crv = curve
        key.x = base64Url(x)
        if (d != null) key.d = base64Url(d)
        val options: dynamic = js("({ format: 'jwk' })")
        options.key = key
        return options
    }

    private fun base64Url(bytes: ByteArray): String = js("Buffer").from(uint8(bytes)).toString("base64url") as String
}
