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

import com.vitorpamplona.crypto.aes.AESGCM
import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.chacha.XChaCha20Poly1305
import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.digest.DigestInstance
import com.vitorpamplona.crypto.ec.P256
import com.vitorpamplona.crypto.ec.P384
import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.hpke.HpkeSealed
import com.vitorpamplona.crypto.kdf.Argon2id
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.mac.MacInstance
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mldsa.MlDsaKeyPair
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.mlkem.MlKemKeyPair
import com.vitorpamplona.crypto.xwing.XWing
import kotlinx.benchmark.Benchmark
import kotlinx.benchmark.Scope
import kotlinx.benchmark.Setup
import kotlinx.benchmark.State
import com.vitorpamplona.crypto.sha2.sha256 as sha256Of
import com.vitorpamplona.crypto.sha3.sha3256 as sha3256Of
import com.vitorpamplona.crypto.sha3.sha3512 as sha3512Of
import com.vitorpamplona.crypto.sha3.shake128 as shake128Of
import com.vitorpamplona.crypto.sha3.shake256 as shake256Of

/**
 * This library, through its public API, on every platform the benchmarks run on. The other
 * libraries' classes use the same method names, so the reports line up by operation.
 */
@State(Scope.Benchmark)
class CryptoKmp {
    private val nonces = NonceCounter()
    private val xNonce = ByteArray(24) { it.toByte() }
    private lateinit var ed25519Private: ByteArray
    private lateinit var ed25519Public: ByteArray
    private lateinit var ed25519Signature: ByteArray

    // Post-quantum keys and messages, made once from the fixed seeds in Inputs.
    lateinit var mlKem: MlKemKeyPair
    lateinit var mlKemCiphertext: ByteArray
    lateinit var mlKem1024: MlKemKeyPair
    lateinit var mlKem1024Ciphertext: ByteArray
    lateinit var mlDsa: MlDsaKeyPair
    lateinit var mlDsa87: MlDsaKeyPair
    lateinit var mlDsaSignature: ByteArray
    lateinit var mlDsa87Signature: ByteArray
    lateinit var xWingPublic: ByteArray
    lateinit var xWingCiphertext: ByteArray
    val hpkeXWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
    val hpkeMlKem1024 = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
    val hpkeMlKem1024P384 = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
    val hpkeX25519 = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
    lateinit var hpkeXWingKeys: Pair<ByteArray, ByteArray>
    lateinit var hpkeMlKem1024Keys: Pair<ByteArray, ByteArray>
    lateinit var hpkeMlKem1024P384Keys: Pair<ByteArray, ByteArray>
    lateinit var hpkeX25519Keys: Pair<ByteArray, ByteArray>
    lateinit var hpkeXWingSealed: HpkeSealed
    lateinit var hpkeMlKem1024Sealed: HpkeSealed
    lateinit var hpkeMlKem1024P384Sealed: HpkeSealed
    lateinit var hpkeX25519Sealed: HpkeSealed

    // The same keys parsed once (crypto-kmp's prepared keys), for the *Prepared rows: the form
    // Bouncy Castle's, JCA's and RustCrypto's key objects already have.
    lateinit var mlKemEncapsulationKey: MlKem768.EncapsulationKey
    lateinit var mlKemDecapsulationKey: MlKem768.DecapsulationKey
    lateinit var mlKem1024EncapsulationKey: MlKem1024.EncapsulationKey
    lateinit var mlKem1024DecapsulationKey: MlKem1024.DecapsulationKey
    lateinit var mlDsaPrivateKey: MlDsa44.PrivateKey
    lateinit var mlDsa87PrivateKey: MlDsa87.PrivateKey
    lateinit var mlDsaPublicKey: MlDsa44.PublicKey
    lateinit var mlDsa87PublicKey: MlDsa87.PublicKey
    lateinit var xWingPublicKey: XWing.PublicKey
    lateinit var xWingPrivateKey: XWing.PrivateKey
    lateinit var hpkeXWingPublicKey: XWing.PublicKey
    lateinit var hpkeXWingPrivateKey: XWing.PrivateKey

    @Setup
    fun setup() {
        val pair = Ed25519.keyPairFromSeed(Inputs.ed25519Seed)
        ed25519Private = pair.privateKey
        ed25519Public = pair.publicKey
        ed25519Signature = Ed25519.sign(Inputs.message1k, ed25519Private)

        mlKem = MlKem768.keyPairFromSeed(Inputs.mlKemSeed)
        mlKemCiphertext = MlKem768.encapsulate(mlKem.encapsulationKey).ciphertext
        mlKem1024 = MlKem1024.keyPairFromSeed(Inputs.mlKemSeed)
        mlKem1024Ciphertext = MlKem1024.encapsulate(mlKem1024.encapsulationKey).ciphertext
        mlDsa = MlDsa44.keyPairFromSeed(Inputs.mlDsaSeed)
        mlDsa87 = MlDsa87.keyPairFromSeed(Inputs.mlDsaSeed)
        mlDsaSignature = MlDsa44.sign(mlDsa.privateKey, Inputs.message1k)
        mlDsa87Signature = MlDsa87.sign(mlDsa87.privateKey, Inputs.message1k)
        xWingPublic = XWing.publicKey(Inputs.xWingSeed)
        xWingCiphertext = XWing.encapsulate(xWingPublic).ciphertext
        hpkeXWingKeys = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm)
        hpkeMlKem1024Keys = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm)
        hpkeMlKem1024P384Keys = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm)
        hpkeX25519Keys = hpkeX25519.deriveKeyPair(Inputs.hpkeIkm)
        hpkeXWingSealed = hpkeXWing.seal(hpkeXWingKeys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
        hpkeMlKem1024Sealed = hpkeMlKem1024.seal(hpkeMlKem1024Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
        hpkeMlKem1024P384Sealed = hpkeMlKem1024P384.seal(hpkeMlKem1024P384Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
        hpkeX25519Sealed = hpkeX25519.seal(hpkeX25519Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)

        mlKemEncapsulationKey = MlKem768.EncapsulationKey.fromBytes(mlKem.encapsulationKey)
        mlKemDecapsulationKey = MlKem768.DecapsulationKey.fromBytes(mlKem.decapsulationKey)
        mlKem1024EncapsulationKey = MlKem1024.EncapsulationKey.fromBytes(mlKem1024.encapsulationKey)
        mlKem1024DecapsulationKey = MlKem1024.DecapsulationKey.fromBytes(mlKem1024.decapsulationKey)
        mlDsaPrivateKey = MlDsa44.PrivateKey.fromBytes(mlDsa.privateKey)
        mlDsa87PrivateKey = MlDsa87.PrivateKey.fromBytes(mlDsa87.privateKey)
        mlDsaPublicKey = MlDsa44.PublicKey.fromBytes(mlDsa.publicKey)
        mlDsa87PublicKey = MlDsa87.PublicKey.fromBytes(mlDsa87.publicKey)
        xWingPublicKey = XWing.PublicKey.fromBytes(xWingPublic)
        xWingPrivateKey = XWing.PrivateKey.fromBytes(Inputs.xWingSeed)
        hpkeXWingPublicKey = XWing.PublicKey.fromBytes(hpkeXWingKeys.second)
        hpkeXWingPrivateKey = XWing.PrivateKey.fromBytes(hpkeXWingKeys.first)
    }

    @Benchmark
    fun sha256(): ByteArray = sha256Of(Inputs.message1k)

    @Benchmark
    fun sha512(): ByteArray = DigestInstance("SHA-512").digest(Inputs.message1k)

    @Benchmark
    fun hmacSha256(): ByteArray {
        val mac = MacInstance("HmacSHA256", Inputs.hmacKey)
        mac.update(Inputs.message1k)
        return mac.doFinal()
    }

    @Benchmark
    fun hkdfSha256(): ByteArray {
        val hkdf = Hkdf()
        return hkdf.expand(hkdf.extract(Inputs.hmacKey, Inputs.aad), Inputs.aad, 32)
    }

    @Benchmark
    fun argon2id(): ByteArray = Argon2id.derive(Inputs.password, Inputs.argon2Salt, Inputs.ARGON2_MEMORY_KIB, Inputs.ARGON2_ITERATIONS, 1)

    @Benchmark
    fun aesGcm1k(): ByteArray = AESGCM(Inputs.aesKey, nonces.next()).encrypt(Inputs.message1k, Inputs.aad)

    @Benchmark
    fun aesGcm16k(): ByteArray = AESGCM(Inputs.aesKey, nonces.next()).encrypt(Inputs.message16k, Inputs.aad)

    @Benchmark
    fun chaChaPoly1k(): ByteArray = ChaCha20Poly1305.encrypt(Inputs.message1k, Inputs.aad, nonces.next(), Inputs.chachaKey)

    @Benchmark
    fun chaChaPoly16k(): ByteArray = ChaCha20Poly1305.encrypt(Inputs.message16k, Inputs.aad, nonces.next(), Inputs.chachaKey)

    @Benchmark
    fun xChaChaPoly1k(): ByteArray = XChaCha20Poly1305.encrypt(Inputs.message1k, Inputs.aad, xNonce, Inputs.chachaKey)

    @Benchmark
    fun x25519PublicKey(): ByteArray = X25519.publicFromPrivate(Inputs.x25519Private)

    @Benchmark
    fun x25519SharedSecret(): ByteArray = X25519.dh(Inputs.x25519Private, Inputs.x25519Public)

    @Benchmark
    fun p256PublicKey(): ByteArray = P256.publicFromPrivate(Inputs.p256Private)

    @Benchmark
    fun p256SharedSecret(): ByteArray = P256.dh(Inputs.p256Private, Inputs.p256Public)

    @Benchmark
    fun p384PublicKey(): ByteArray = P384.publicFromPrivate(Inputs.p384Private)

    @Benchmark
    fun p384SharedSecret(): ByteArray = P384.dh(Inputs.p384Private, Inputs.p384Public)

    @Benchmark
    fun ed25519Sign(): ByteArray = Ed25519.sign(Inputs.message1k, ed25519Private)

    @Benchmark
    fun ed25519Verify(): Boolean = Ed25519.verify(Inputs.message1k, ed25519Signature, ed25519Public)

    // Post-quantum. Keys are this library's byte encodings, which its API takes on every call.

    @Benchmark
    fun sha3256(): ByteArray = sha3256Of(Inputs.message1k)

    @Benchmark
    fun sha3512(): ByteArray = sha3512Of(Inputs.message1k)

    @Benchmark
    fun shake128(): ByteArray = shake128Of(Inputs.message1k, 32)

    @Benchmark
    fun shake256(): ByteArray = shake256Of(Inputs.message1k, 64)

    @Benchmark
    fun mlKem768KeyGen(): ByteArray = MlKem768.keyPairFromSeed(Inputs.mlKemSeed).encapsulationKey

    @Benchmark
    fun mlKem768Encaps(): ByteArray = MlKem768.encapsulate(mlKem.encapsulationKey).ciphertext

    @Benchmark
    fun mlKem768Decaps(): ByteArray = MlKem768.decapsulate(mlKem.decapsulationKey, mlKemCiphertext)

    @Benchmark
    fun mlKem768EncapsPrepared(): ByteArray = MlKem768.encapsulate(mlKemEncapsulationKey).ciphertext

    @Benchmark
    fun mlKem768DecapsPrepared(): ByteArray = MlKem768.decapsulate(mlKemDecapsulationKey, mlKemCiphertext)

    @Benchmark
    fun mlKem1024KeyGen(): ByteArray = MlKem1024.keyPairFromSeed(Inputs.mlKemSeed).encapsulationKey

    @Benchmark
    fun mlKem1024Encaps(): ByteArray = MlKem1024.encapsulate(mlKem1024.encapsulationKey).ciphertext

    @Benchmark
    fun mlKem1024Decaps(): ByteArray = MlKem1024.decapsulate(mlKem1024.decapsulationKey, mlKem1024Ciphertext)

    @Benchmark
    fun mlKem1024EncapsPrepared(): ByteArray = MlKem1024.encapsulate(mlKem1024EncapsulationKey).ciphertext

    @Benchmark
    fun mlKem1024DecapsPrepared(): ByteArray = MlKem1024.decapsulate(mlKem1024DecapsulationKey, mlKem1024Ciphertext)

    @Benchmark
    fun mlDsa44KeyGen(): ByteArray = MlDsa44.keyPairFromSeed(Inputs.mlDsaSeed).publicKey

    // Hedged, FIPS 204's default and every other library's: fresh randomness on each call.
    @Benchmark
    fun mlDsa44Sign(): ByteArray = MlDsa44.sign(mlDsa.privateKey, Inputs.message1k)

    @Benchmark
    fun mlDsa44Verify(): Boolean = MlDsa44.verify(mlDsa.publicKey, Inputs.message1k, mlDsaSignature)

    @Benchmark
    fun mlDsa44SignPrepared(): ByteArray = MlDsa44.sign(mlDsaPrivateKey, Inputs.message1k)

    @Benchmark
    fun mlDsa44VerifyPrepared(): Boolean = MlDsa44.verify(mlDsaPublicKey, Inputs.message1k, mlDsaSignature)

    @Benchmark
    fun mlDsa87KeyGen(): ByteArray = MlDsa87.keyPairFromSeed(Inputs.mlDsaSeed).publicKey

    @Benchmark
    fun mlDsa87Sign(): ByteArray = MlDsa87.sign(mlDsa87.privateKey, Inputs.message1k)

    @Benchmark
    fun mlDsa87Verify(): Boolean = MlDsa87.verify(mlDsa87.publicKey, Inputs.message1k, mlDsa87Signature)

    @Benchmark
    fun mlDsa87SignPrepared(): ByteArray = MlDsa87.sign(mlDsa87PrivateKey, Inputs.message1k)

    @Benchmark
    fun mlDsa87VerifyPrepared(): Boolean = MlDsa87.verify(mlDsa87PublicKey, Inputs.message1k, mlDsa87Signature)

    @Benchmark
    fun xWingKeyGen(): ByteArray = XWing.publicKey(Inputs.xWingSeed)

    @Benchmark
    fun xWingEncaps(): ByteArray = XWing.encapsulate(xWingPublic).ciphertext

    @Benchmark
    fun xWingDecaps(): ByteArray = XWing.decapsulate(Inputs.xWingSeed, xWingCiphertext)

    @Benchmark
    fun xWingEncapsPrepared(): ByteArray = XWing.encapsulate(xWingPublicKey).ciphertext

    @Benchmark
    fun xWingDecapsPrepared(): ByteArray = XWing.decapsulate(xWingPrivateKey, xWingCiphertext)

    @Benchmark
    fun hpkeXWingDeriveKeyPair(): ByteArray = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm).second

    @Benchmark
    fun hpkeXWingSeal(): ByteArray = hpkeXWing.seal(hpkeXWingKeys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    @Benchmark
    fun hpkeXWingOpen(): ByteArray = hpkeXWing.open(hpkeXWingSealed.enc, hpkeXWingKeys.first, Inputs.hpkeInfo, Inputs.aad, hpkeXWingSealed.ciphertext)

    @Benchmark
    fun hpkeMlKem1024DeriveKeyPair(): ByteArray = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm).second

    @Benchmark
    fun hpkeMlKem1024P384DeriveKeyPair(): ByteArray = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm).second

    @Benchmark
    fun hpkeMlKem1024Seal(): ByteArray = hpkeMlKem1024.seal(hpkeMlKem1024Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    @Benchmark
    fun hpkeMlKem1024P384Seal(): ByteArray = hpkeMlKem1024P384.seal(hpkeMlKem1024P384Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    @Benchmark
    fun hpkeMlKem1024Open(): ByteArray = hpkeMlKem1024.open(hpkeMlKem1024Sealed.enc, hpkeMlKem1024Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeMlKem1024Sealed.ciphertext)

    @Benchmark
    fun hpkeMlKem1024P384Open(): ByteArray = hpkeMlKem1024P384.open(hpkeMlKem1024P384Sealed.enc, hpkeMlKem1024P384Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeMlKem1024P384Sealed.ciphertext)

    @Benchmark
    fun hpkeXWingSealPrepared(): ByteArray = hpkeXWing.seal(hpkeXWingPublicKey, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    @Benchmark
    fun hpkeXWingOpenPrepared(): ByteArray = hpkeXWing.open(hpkeXWingSealed.enc, hpkeXWingPrivateKey, Inputs.hpkeInfo, Inputs.aad, hpkeXWingSealed.ciphertext)

    @Benchmark
    fun hpkeX25519Seal(): ByteArray = hpkeX25519.seal(hpkeX25519Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    @Benchmark
    fun hpkeX25519Open(): ByteArray = hpkeX25519.open(hpkeX25519Sealed.enc, hpkeX25519Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeX25519Sealed.ciphertext)
}
