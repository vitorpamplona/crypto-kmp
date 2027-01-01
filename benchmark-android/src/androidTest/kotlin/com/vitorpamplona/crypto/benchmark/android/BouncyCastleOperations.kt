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

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.CipherParameters
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.security.SecureRandom

/** Bouncy Castle's lightweight API, the usual pure-Java fallback on Android. */
class BouncyCastleOperations : Operations {
    private val nonces = NonceCounter()
    private val ed25519Public = ByteArray(Ed25519.PUBLIC_KEY_SIZE).also { Ed25519.generatePublicKey(Inputs.ed25519Seed, 0, it, 0) }
    private val ed25519Signature = ed25519Sign()
    private val p256 = CustomNamedCurves.getByName("secp256r1").let { ECDomainParameters(it.curve, it.g, it.n, it.h) }
    private val p256Private = ECPrivateKeyParameters(BigInteger(1, Inputs.p256Private), p256)
    private val p256Public = ECPublicKeyParameters(p256.curve.decodePoint(Inputs.p256Public), p256)
    private val p384 = CustomNamedCurves.getByName("secp384r1").let { ECDomainParameters(it.curve, it.g, it.n, it.h) }
    private val p384Private = ECPrivateKeyParameters(BigInteger(1, Inputs.p384Private), p384)
    private val p384Public = ECPublicKeyParameters(p384.curve.decodePoint(Inputs.p384Public), p384)

    // Post-quantum keys, parsed once from the fixed seeds; one SecureRandom for the randomized operations.
    private val random = SecureRandom()
    val mlKemPrivate = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Inputs.mlKemSeed)
    private val mlKemCiphertext = MLKEMGenerator(random).generateEncapsulated(mlKemPrivate.publicKeyParameters).encapsulation
    val mlKem1024Private = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, Inputs.mlKemSeed)
    private val mlKem1024Ciphertext = MLKEMGenerator(random).generateEncapsulated(mlKem1024Private.publicKeyParameters).encapsulation
    val mlDsaPrivate = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, Inputs.mlDsaSeed)
    val mlDsa87Private = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, Inputs.mlDsaSeed)
    private val mlDsaSignature = sign(ParametersWithRandom(mlDsaPrivate, random))
    private val mlDsa87Signature = sign(ParametersWithRandom(mlDsa87Private, random))
    val xWingPrivate = XWingPrivateKeyParameters(Inputs.xWingSeed)
    private val xWingCiphertext = XWingKEMGenerator(random).generateEncapsulated(xWingPrivate.publicKeyParameters).encapsulation
    val hpkeXWing = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)
    val hpkeMlKem1024 = HPKE(HPKE.mode_base, HPKE.kem_ML_KEM_1024, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256)
    val hpkeMlKem1024P384 = HPKE(HPKE.mode_base, HPKE.kem_MLKEM1024_P384, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256)
    val hpkeX25519 = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)
    val hpkeXWingKeys: AsymmetricCipherKeyPair = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeMlKem1024Keys: AsymmetricCipherKeyPair = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeMlKem1024P384Keys: AsymmetricCipherKeyPair = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm)
    val hpkeX25519Keys: AsymmetricCipherKeyPair = hpkeX25519.deriveKeyPair(Inputs.hpkeIkm)
    private val hpkeXWingSealed = seal(hpkeXWing, hpkeXWingKeys)
    private val hpkeMlKem1024Sealed = seal(hpkeMlKem1024, hpkeMlKem1024Keys)
    private val hpkeMlKem1024P384Sealed = seal(hpkeMlKem1024P384, hpkeMlKem1024P384Keys)
    private val hpkeX25519Sealed = seal(hpkeX25519, hpkeX25519Keys)

    override fun sha256(): ByteArray {
        val digest = SHA256Digest()
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    override fun sha512(): ByteArray {
        val digest = SHA512Digest()
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(64).also { digest.doFinal(it, 0) }
    }

    override fun hmacSha256(): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(Inputs.hmacKey))
        mac.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(32).also { mac.doFinal(it, 0) }
    }

    override fun hkdfSha256(): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(Inputs.hmacKey, Inputs.aad, Inputs.aad))
        return ByteArray(32).also { hkdf.generateBytes(it, 0, 32) }
    }

    override fun argon2id(): ByteArray {
        val out = ByteArray(32)
        Argon2BytesGenerator().run {
            init(
                Argon2Parameters
                    .Builder(Argon2Parameters.ARGON2_id)
                    .withSalt(Inputs.argon2Salt)
                    .withMemoryAsKB(Inputs.ARGON2_MEMORY_KIB)
                    .withIterations(Inputs.ARGON2_ITERATIONS)
                    .withParallelism(1)
                    .build(),
            )
            generateBytes(Inputs.password, out)
        }
        return out
    }

    override fun aesGcm1k() = aesGcm(Inputs.message1k)

    override fun aesGcm16k() = aesGcm(Inputs.message16k)

    override fun chaChaPoly1k() = chacha(Inputs.message1k)

    override fun chaChaPoly16k() = chacha(Inputs.message16k)

    override fun xChaChaPoly1k(): ByteArray? = null

    override fun x25519PublicKey() = ByteArray(X25519.POINT_SIZE).also { X25519.generatePublicKey(Inputs.x25519Private, 0, it, 0) }

    override fun x25519SharedSecret() =
        ByteArray(X25519.POINT_SIZE).also {
            X25519.calculateAgreement(Inputs.x25519Private, 0, Inputs.x25519Public, 0, it, 0)
        }

    override fun p256PublicKey(): ByteArray =
        p256.g
            .multiply(p256Private.d)
            .normalize()
            .getEncoded(false)

    override fun p256SharedSecret(): ByteArray = BigIntegers.asUnsignedByteArray(32, ECDHBasicAgreement().apply { init(p256Private) }.calculateAgreement(p256Public))

    override fun p384PublicKey(): ByteArray =
        p384.g
            .multiply(p384Private.d)
            .normalize()
            .getEncoded(false)

    override fun p384SharedSecret(): ByteArray = BigIntegers.asUnsignedByteArray(48, ECDHBasicAgreement().apply { init(p384Private) }.calculateAgreement(p384Public))

    override fun ed25519Sign() =
        ByteArray(Ed25519.SIGNATURE_SIZE).also {
            Ed25519.sign(Inputs.ed25519Seed, 0, ed25519Public, 0, Inputs.message1k, 0, Inputs.message1k.size, it, 0)
        }

    override fun ed25519Verify() = Ed25519.verify(ed25519Signature, 0, ed25519Public, 0, Inputs.message1k, 0, Inputs.message1k.size)

    override fun sha3256() = sha3(256)

    override fun sha3512() = sha3(512)

    override fun shake128() = shake(128, 32)

    override fun shake256() = shake(256, 64)

    override fun mlKem768KeyGen(): ByteArray = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Inputs.mlKemSeed).publicKey

    override fun mlKem768Encaps(): ByteArray = MLKEMGenerator(random).generateEncapsulated(mlKemPrivate.publicKeyParameters).encapsulation

    override fun mlKem768Decaps(): ByteArray = MLKEMExtractor(mlKemPrivate).extractSecret(mlKemCiphertext)

    override fun mlKem1024KeyGen(): ByteArray = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, Inputs.mlKemSeed).publicKey

    override fun mlKem1024Encaps(): ByteArray = MLKEMGenerator(random).generateEncapsulated(mlKem1024Private.publicKeyParameters).encapsulation

    override fun mlKem1024Decaps(): ByteArray = MLKEMExtractor(mlKem1024Private).extractSecret(mlKem1024Ciphertext)

    override fun mlDsa44KeyGen(): ByteArray = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, Inputs.mlDsaSeed).publicKey

    override fun mlDsa44Sign() = sign(ParametersWithRandom(mlDsaPrivate, random))

    override fun mlDsa44Verify() = verify(mlDsaSignature)

    override fun mlDsa87KeyGen(): ByteArray = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, Inputs.mlDsaSeed).publicKey

    override fun mlDsa87Sign() = sign(ParametersWithRandom(mlDsa87Private, random))

    override fun mlDsa87Verify() = verify(mlDsa87Signature, mlDsa87Private)

    override fun xWingKeyGen(): ByteArray = XWingPrivateKeyParameters(Inputs.xWingSeed).publicKeyParameters.encoded

    override fun xWingEncaps(): ByteArray = XWingKEMGenerator(random).generateEncapsulated(xWingPrivate.publicKeyParameters).encapsulation

    override fun xWingDecaps(): ByteArray = XWingKEMExtractor(xWingPrivate).extractSecret(xWingCiphertext)

    override fun hpkeMlKem1024DeriveKeyPair(): ByteArray = hpkeMlKem1024.serializePublicKey(hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm).public)

    override fun hpkeMlKem1024P384DeriveKeyPair(): ByteArray = hpkeMlKem1024P384.serializePublicKey(hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm).public)

    override fun hpkeMlKem1024Seal() = seal(hpkeMlKem1024, hpkeMlKem1024Keys)[0]

    override fun hpkeMlKem1024P384Seal() = seal(hpkeMlKem1024P384, hpkeMlKem1024P384Keys)[0]

    override fun hpkeMlKem1024Open() = open(hpkeMlKem1024, hpkeMlKem1024Keys, hpkeMlKem1024Sealed)

    override fun hpkeMlKem1024P384Open() = open(hpkeMlKem1024P384, hpkeMlKem1024P384Keys, hpkeMlKem1024P384Sealed)

    override fun hpkeXWingDeriveKeyPair(): ByteArray = hpkeXWing.serializePublicKey(hpkeXWing.deriveKeyPair(Inputs.hpkeIkm).public)

    override fun hpkeXWingSeal() = seal(hpkeXWing, hpkeXWingKeys)[0]

    override fun hpkeXWingOpen() = open(hpkeXWing, hpkeXWingKeys, hpkeXWingSealed)

    override fun hpkeX25519Seal() = seal(hpkeX25519, hpkeX25519Keys)[0]

    override fun hpkeX25519Open() = open(hpkeX25519, hpkeX25519Keys, hpkeX25519Sealed)

    /** ML-DSA over the 1 KiB message: hedged with a SecureRandom, deterministic without. */
    fun sign(key: CipherParameters): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, key)
        signer.update(Inputs.message1k, 0, Inputs.message1k.size)
        return signer.generateSignature()
    }

    fun verify(
        signature: ByteArray,
        key: MLDSAPrivateKeyParameters = mlDsaPrivate,
    ): Boolean {
        val verifier = MLDSASigner()
        verifier.init(false, key.publicKeyParameters)
        verifier.update(Inputs.message1k, 0, Inputs.message1k.size)
        return verifier.verifySignature(signature)
    }

    /** Single-shot SealBase: [ciphertext, enc]. */
    fun seal(
        hpke: HPKE,
        keys: AsymmetricCipherKeyPair,
    ): Array<ByteArray> = hpke.seal(keys.public, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage, null, null, null)

    fun open(
        hpke: HPKE,
        keys: AsymmetricCipherKeyPair,
        sealed: Array<ByteArray>,
    ): ByteArray = hpke.open(sealed[1], keys, Inputs.hpkeInfo, Inputs.aad, sealed[0], null, null, null)

    private fun sha3(bits: Int): ByteArray {
        val digest = SHA3Digest(bits)
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(bits / 8).also { digest.doFinal(it, 0) }
    }

    private fun shake(
        bits: Int,
        length: Int,
    ): ByteArray {
        val digest = SHAKEDigest(bits)
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(length).also { digest.doFinal(it, 0, length) }
    }

    private fun aesGcm(message: ByteArray): ByteArray {
        val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(true, AEADParameters(KeyParameter(Inputs.aesKey), 128, nonces.next(), Inputs.aad))
        val out = ByteArray(cipher.getOutputSize(message.size))
        val n = cipher.processBytes(message, 0, message.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }

    private fun chacha(message: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(Inputs.chachaKey), 128, nonces.next(), Inputs.aad))
        val out = ByteArray(cipher.getOutputSize(message.size))
        val n = cipher.processBytes(message, 0, message.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }
}
