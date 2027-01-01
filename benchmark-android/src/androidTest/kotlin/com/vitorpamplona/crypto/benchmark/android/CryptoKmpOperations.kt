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
package com.vitorpamplona.crypto.benchmark.android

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
import com.vitorpamplona.crypto.kdf.Argon2id
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.mac.MacInstance
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsa87
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.crypto.sha2.sha256 as sha256Of
import com.vitorpamplona.crypto.sha3.sha3256 as sha3256Of
import com.vitorpamplona.crypto.sha3.sha3512 as sha3512Of
import com.vitorpamplona.crypto.sha3.shake128 as shake128Of
import com.vitorpamplona.crypto.sha3.shake256 as shake256Of

/** This library's public API, which on Android is JCA where it wins and Kotlin elsewhere. */
class CryptoKmpOperations : Operations {
    private val nonces = NonceCounter()
    private val ed25519 = Ed25519.keyPairFromSeed(Inputs.ed25519Seed)
    private val ed25519Signature = Ed25519.sign(Inputs.message1k, ed25519.privateKey)

    val mlKem = MlKem768.keyPairFromSeed(Inputs.mlKemSeed)
    val mlKemCiphertext: ByteArray = MlKem768.encapsulate(mlKem.encapsulationKey).ciphertext
    val mlKem1024 = MlKem1024.keyPairFromSeed(Inputs.mlKemSeed)
    val mlKem1024Ciphertext: ByteArray = MlKem1024.encapsulate(mlKem1024.encapsulationKey).ciphertext
    val mlDsa = MlDsa44.keyPairFromSeed(Inputs.mlDsaSeed)
    val mlDsa87 = MlDsa87.keyPairFromSeed(Inputs.mlDsaSeed)
    private val mlDsaSignature = MlDsa44.sign(mlDsa.privateKey, Inputs.message1k)
    private val mlDsa87Signature = MlDsa87.sign(mlDsa87.privateKey, Inputs.message1k)
    val xWingPublic = XWing.publicKey(Inputs.xWingSeed)
    val xWingCiphertext: ByteArray = XWing.encapsulate(xWingPublic).ciphertext
    val hpkeXWing = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
    val hpkeMlKem1024 = Hpke(HpkeKem.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
    val hpkeMlKem1024P384 = Hpke(HpkeKem.MLKEM1024_P384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM)
    val hpkeX25519 = Hpke(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM)
    val hpkeXWingKeys = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeMlKem1024Keys = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeMlKem1024P384Keys = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeX25519Keys = hpkeX25519.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeXWingSealed = hpkeXWing.seal(hpkeXWingKeys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
    val hpkeMlKem1024Sealed = hpkeMlKem1024.seal(hpkeMlKem1024Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
    val hpkeMlKem1024P384Sealed = hpkeMlKem1024P384.seal(hpkeMlKem1024P384Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)
    val hpkeX25519Sealed = hpkeX25519.seal(hpkeX25519Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage)

    override fun sha256() = sha256Of(Inputs.message1k)

    override fun sha512() = DigestInstance("SHA-512").digest(Inputs.message1k)

    override fun hmacSha256(): ByteArray {
        val mac = MacInstance("HmacSHA256", Inputs.hmacKey)
        mac.update(Inputs.message1k)
        return mac.doFinal()
    }

    override fun hkdfSha256(): ByteArray {
        val hkdf = Hkdf()
        return hkdf.expand(hkdf.extract(Inputs.hmacKey, Inputs.aad), Inputs.aad, 32)
    }

    override fun argon2id() = Argon2id.derive(Inputs.password, Inputs.argon2Salt, Inputs.ARGON2_MEMORY_KIB, Inputs.ARGON2_ITERATIONS, 1)

    override fun aesGcm1k() = AESGCM(Inputs.aesKey, nonces.next()).encrypt(Inputs.message1k, Inputs.aad)

    override fun aesGcm16k() = AESGCM(Inputs.aesKey, nonces.next()).encrypt(Inputs.message16k, Inputs.aad)

    override fun chaChaPoly1k() = ChaCha20Poly1305.encrypt(Inputs.message1k, Inputs.aad, nonces.next(), Inputs.chachaKey)

    override fun chaChaPoly16k() = ChaCha20Poly1305.encrypt(Inputs.message16k, Inputs.aad, nonces.next(), Inputs.chachaKey)

    override fun xChaChaPoly1k() = XChaCha20Poly1305.encrypt(Inputs.message1k, Inputs.aad, Inputs.xNonce, Inputs.chachaKey)

    override fun x25519PublicKey() = X25519.publicFromPrivate(Inputs.x25519Private)

    override fun x25519SharedSecret() = X25519.dh(Inputs.x25519Private, Inputs.x25519Public)

    override fun p256PublicKey() = P256.publicFromPrivate(Inputs.p256Private)

    override fun p256SharedSecret() = P256.dh(Inputs.p256Private, Inputs.p256Public)

    override fun p384PublicKey() = P384.publicFromPrivate(Inputs.p384Private)

    override fun p384SharedSecret() = P384.dh(Inputs.p384Private, Inputs.p384Public)

    override fun ed25519Sign() = Ed25519.sign(Inputs.message1k, ed25519.privateKey)

    override fun ed25519Verify() = Ed25519.verify(Inputs.message1k, ed25519Signature, ed25519.publicKey)

    override fun sha3256() = sha3256Of(Inputs.message1k)

    override fun sha3512() = sha3512Of(Inputs.message1k)

    override fun shake128() = shake128Of(Inputs.message1k, 32)

    override fun shake256() = shake256Of(Inputs.message1k, 64)

    override fun mlKem768KeyGen() = MlKem768.keyPairFromSeed(Inputs.mlKemSeed).encapsulationKey

    override fun mlKem768Encaps() = MlKem768.encapsulate(mlKem.encapsulationKey).ciphertext

    override fun mlKem768Decaps() = MlKem768.decapsulate(mlKem.decapsulationKey, mlKemCiphertext)

    override fun mlKem1024KeyGen() = MlKem1024.keyPairFromSeed(Inputs.mlKemSeed).encapsulationKey

    override fun mlKem1024Encaps() = MlKem1024.encapsulate(mlKem1024.encapsulationKey).ciphertext

    override fun mlKem1024Decaps() = MlKem1024.decapsulate(mlKem1024.decapsulationKey, mlKem1024Ciphertext)

    override fun mlDsa44KeyGen() = MlDsa44.keyPairFromSeed(Inputs.mlDsaSeed).publicKey

    override fun mlDsa44Sign() = MlDsa44.sign(mlDsa.privateKey, Inputs.message1k)

    override fun mlDsa44Verify() = MlDsa44.verify(mlDsa.publicKey, Inputs.message1k, mlDsaSignature)

    override fun mlDsa87KeyGen() = MlDsa87.keyPairFromSeed(Inputs.mlDsaSeed).publicKey

    override fun mlDsa87Sign() = MlDsa87.sign(mlDsa87.privateKey, Inputs.message1k)

    override fun mlDsa87Verify() = MlDsa87.verify(mlDsa87.publicKey, Inputs.message1k, mlDsa87Signature)

    override fun xWingKeyGen() = XWing.publicKey(Inputs.xWingSeed)

    override fun xWingEncaps() = XWing.encapsulate(xWingPublic).ciphertext

    override fun xWingDecaps() = XWing.decapsulate(Inputs.xWingSeed, xWingCiphertext)

    override fun hpkeMlKem1024DeriveKeyPair() = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm).second

    override fun hpkeMlKem1024P384DeriveKeyPair() = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm).second

    override fun hpkeMlKem1024Seal() = hpkeMlKem1024.seal(hpkeMlKem1024Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    override fun hpkeMlKem1024P384Seal() = hpkeMlKem1024P384.seal(hpkeMlKem1024P384Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    override fun hpkeMlKem1024Open() = hpkeMlKem1024.open(hpkeMlKem1024Sealed.enc, hpkeMlKem1024Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeMlKem1024Sealed.ciphertext)

    override fun hpkeMlKem1024P384Open() = hpkeMlKem1024P384.open(hpkeMlKem1024P384Sealed.enc, hpkeMlKem1024P384Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeMlKem1024P384Sealed.ciphertext)

    override fun hpkeXWingDeriveKeyPair() = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm).second

    override fun hpkeXWingSeal() = hpkeXWing.seal(hpkeXWingKeys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    override fun hpkeXWingOpen() = hpkeXWing.open(hpkeXWingSealed.enc, hpkeXWingKeys.first, Inputs.hpkeInfo, Inputs.aad, hpkeXWingSealed.ciphertext)

    override fun hpkeX25519Seal() = hpkeX25519.seal(hpkeX25519Keys.second, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage).ciphertext

    override fun hpkeX25519Open() = hpkeX25519.open(hpkeX25519Sealed.enc, hpkeX25519Keys.first, Inputs.hpkeInfo, Inputs.aad, hpkeX25519Sealed.ciphertext)
}
