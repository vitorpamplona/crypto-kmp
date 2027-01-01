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
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.security.SecureRandom

/**
 * Bouncy Castle's lightweight API: pure Java, like this library's Kotlin, and the usual
 * choice on Android and on JVMs whose providers lack an algorithm. Its AES is table-based
 * (fast, not constant-time); this library's Kotlin AES is bitsliced.
 */
@State(Scope.Benchmark)
class BouncyCastle {
    private val nonces = NonceCounter()
    private val aesKey = KeyParameter(Inputs.aesKey)
    private val chachaKey = KeyParameter(Inputs.chachaKey)
    private val ed25519Public = ByteArray(Ed25519.PUBLIC_KEY_SIZE)
    private lateinit var ed25519Signature: ByteArray

    // Bouncy Castle's specialised secp256r1 and secp384r1 fields (CustomNamedCurves), its fastest.
    private val p256 = CustomNamedCurves.getByName("secp256r1").let { ECDomainParameters(it.curve, it.g, it.n, it.h) }
    private val p256Private = ECPrivateKeyParameters(BigInteger(1, Inputs.p256Private), p256)
    private val p256Public = ECPublicKeyParameters(p256.curve.decodePoint(Inputs.p256Public), p256)
    private val p384 = CustomNamedCurves.getByName("secp384r1").let { ECDomainParameters(it.curve, it.g, it.n, it.h) }
    private val p384Private = ECPrivateKeyParameters(BigInteger(1, Inputs.p384Private), p384)
    private val p384Public = ECPublicKeyParameters(p384.curve.decodePoint(Inputs.p384Public), p384)

    // Post-quantum keys, parsed once from the fixed seeds; the randomized operations draw from
    // one SecureRandom, as a caller would keep one.
    private val random = SecureRandom()
    val mlKemPrivate = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Inputs.mlKemSeed)
    val mlKemPublic: MLKEMPublicKeyParameters = mlKemPrivate.publicKeyParameters
    private lateinit var mlKemCiphertext: ByteArray
    val mlKem1024Private = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, Inputs.mlKemSeed)
    val mlKem1024Public: MLKEMPublicKeyParameters = mlKem1024Private.publicKeyParameters
    private lateinit var mlKem1024Ciphertext: ByteArray
    val mlDsaPrivate = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, Inputs.mlDsaSeed)
    val mlDsa87Private = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, Inputs.mlDsaSeed)
    val mlDsaPublic: MLDSAPublicKeyParameters = mlDsaPrivate.publicKeyParameters
    val mlDsa87Public: MLDSAPublicKeyParameters = mlDsa87Private.publicKeyParameters
    private lateinit var mlDsaSignature: ByteArray
    private lateinit var mlDsa87Signature: ByteArray
    val xWingPrivate = XWingPrivateKeyParameters(Inputs.xWingSeed)
    val xWingPublic: XWingPublicKeyParameters = xWingPrivate.publicKeyParameters
    private lateinit var xWingCiphertext: ByteArray
    val hpkeXWing = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)
    val hpkeMlKem1024 = HPKE(HPKE.mode_base, HPKE.kem_ML_KEM_1024, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256)
    val hpkeMlKem1024P384 = HPKE(HPKE.mode_base, HPKE.kem_MLKEM1024_P384, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256)
    val hpkeX25519 = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)
    lateinit var hpkeXWingKeys: AsymmetricCipherKeyPair
    lateinit var hpkeMlKem1024Keys: AsymmetricCipherKeyPair
    lateinit var hpkeMlKem1024P384Keys: AsymmetricCipherKeyPair
    lateinit var hpkeX25519Keys: AsymmetricCipherKeyPair
    private lateinit var hpkeXWingSealed: Array<ByteArray>
    private lateinit var hpkeMlKem1024Sealed: Array<ByteArray>
    private lateinit var hpkeMlKem1024P384Sealed: Array<ByteArray>
    private lateinit var hpkeX25519Sealed: Array<ByteArray>

    @Setup
    fun setup() {
        Ed25519.generatePublicKey(Inputs.ed25519Seed, 0, ed25519Public, 0)
        ed25519Signature = ed25519Sign()
        mlKemCiphertext = mlKem768Encaps()
        mlKem1024Ciphertext = mlKem1024Encaps()
        mlDsaSignature = mlDsa44Sign()
        mlDsa87Signature = mlDsa87Sign()
        xWingCiphertext = xWingEncaps()
        hpkeXWingKeys = hpkeXWing.deriveKeyPair(Inputs.hpkeIkm)
        hpkeMlKem1024Keys = hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm)
        hpkeMlKem1024P384Keys = hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm)
        hpkeX25519Keys = hpkeX25519.deriveKeyPair(Inputs.hpkeIkm)
        hpkeXWingSealed = sealFull(hpkeXWing, hpkeXWingKeys)
        hpkeMlKem1024Sealed = sealFull(hpkeMlKem1024, hpkeMlKem1024Keys)
        hpkeMlKem1024P384Sealed = sealFull(hpkeMlKem1024P384, hpkeMlKem1024P384Keys)
        hpkeX25519Sealed = sealFull(hpkeX25519, hpkeX25519Keys)
    }

    @Benchmark
    fun sha256(): ByteArray {
        val digest = SHA256Digest()
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    @Benchmark
    fun sha512(): ByteArray {
        val digest = SHA512Digest()
        digest.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(64).also { digest.doFinal(it, 0) }
    }

    @Benchmark
    fun hmacSha256(): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(Inputs.hmacKey))
        mac.update(Inputs.message1k, 0, Inputs.message1k.size)
        return ByteArray(32).also { mac.doFinal(it, 0) }
    }

    @Benchmark
    fun hkdfSha256(): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(Inputs.hmacKey, Inputs.aad, Inputs.aad))
        return ByteArray(32).also { hkdf.generateBytes(it, 0, 32) }
    }

    @Benchmark
    fun argon2id(): ByteArray {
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

    @Benchmark
    fun aesGcm1k(): ByteArray = aesGcm(Inputs.message1k)

    @Benchmark
    fun aesGcm16k(): ByteArray = aesGcm(Inputs.message16k)

    @Benchmark
    fun chaChaPoly1k(): ByteArray = chacha(Inputs.message1k)

    @Benchmark
    fun chaChaPoly16k(): ByteArray = chacha(Inputs.message16k)

    @Benchmark
    fun x25519PublicKey(): ByteArray = ByteArray(X25519.POINT_SIZE).also { X25519.generatePublicKey(Inputs.x25519Private, 0, it, 0) }

    @Benchmark
    fun x25519SharedSecret(): ByteArray =
        ByteArray(X25519.POINT_SIZE).also {
            X25519.calculateAgreement(Inputs.x25519Private, 0, Inputs.x25519Public, 0, it, 0)
        }

    @Benchmark
    fun p256PublicKey(): ByteArray =
        p256.g
            .multiply(p256Private.d)
            .normalize()
            .getEncoded(false)

    @Benchmark
    fun p256SharedSecret(): ByteArray = BigIntegers.asUnsignedByteArray(32, ECDHBasicAgreement().apply { init(p256Private) }.calculateAgreement(p256Public))

    @Benchmark
    fun p384PublicKey(): ByteArray =
        p384.g
            .multiply(p384Private.d)
            .normalize()
            .getEncoded(false)

    @Benchmark
    fun p384SharedSecret(): ByteArray = BigIntegers.asUnsignedByteArray(48, ECDHBasicAgreement().apply { init(p384Private) }.calculateAgreement(p384Public))

    @Benchmark
    fun ed25519Sign(): ByteArray =
        ByteArray(Ed25519.SIGNATURE_SIZE).also {
            Ed25519.sign(Inputs.ed25519Seed, 0, ed25519Public, 0, Inputs.message1k, 0, Inputs.message1k.size, it, 0)
        }

    @Benchmark
    fun ed25519Verify(): Boolean = Ed25519.verify(ed25519Signature, 0, ed25519Public, 0, Inputs.message1k, 0, Inputs.message1k.size)

    @Benchmark
    fun sha3256(): ByteArray = sha3(256)

    @Benchmark
    fun sha3512(): ByteArray = sha3(512)

    @Benchmark
    fun shake128(): ByteArray = shake(128, 32)

    @Benchmark
    fun shake256(): ByteArray = shake(256, 64)

    // From the seed: Bouncy Castle expands a 64-byte ML-KEM (or 32-byte ML-DSA) private key.
    @Benchmark
    fun mlKem768KeyGen(): ByteArray = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Inputs.mlKemSeed).publicKey

    @Benchmark
    fun mlKem768Encaps(): ByteArray = MLKEMGenerator(random).generateEncapsulated(mlKemPublic).encapsulation

    @Benchmark
    fun mlKem768Decaps(): ByteArray = MLKEMExtractor(mlKemPrivate).extractSecret(mlKemCiphertext)

    @Benchmark
    fun mlKem1024KeyGen(): ByteArray = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, Inputs.mlKemSeed).publicKey

    @Benchmark
    fun mlKem1024Encaps(): ByteArray = MLKEMGenerator(random).generateEncapsulated(mlKem1024Public).encapsulation

    @Benchmark
    fun mlKem1024Decaps(): ByteArray = MLKEMExtractor(mlKem1024Private).extractSecret(mlKem1024Ciphertext)

    @Benchmark
    fun mlDsa44KeyGen(): ByteArray = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, Inputs.mlDsaSeed).publicKey

    // Hedged: with a SecureRandom; without one Bouncy Castle signs deterministically.
    @Benchmark
    fun mlDsa44Sign(): ByteArray = mlDsaSignWith(ParametersWithRandom(mlDsaPrivate, random))

    fun mlDsaSignWith(key: CipherParameters): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, key)
        signer.update(Inputs.message1k, 0, Inputs.message1k.size)
        return signer.generateSignature()
    }

    @Benchmark
    fun mlDsa44Verify(): Boolean = mlDsa44VerifyOf(mlDsaSignature)

    fun mlDsa44VerifyOf(signature: ByteArray): Boolean {
        val verifier = MLDSASigner()
        verifier.init(false, mlDsaPublic)
        verifier.update(Inputs.message1k, 0, Inputs.message1k.size)
        return verifier.verifySignature(signature)
    }

    @Benchmark
    fun mlDsa87KeyGen(): ByteArray = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, Inputs.mlDsaSeed).publicKey

    @Benchmark
    fun mlDsa87Sign(): ByteArray = mlDsaSignWith(ParametersWithRandom(mlDsa87Private, random))

    @Benchmark
    fun mlDsa87Verify(): Boolean = mlDsa87VerifyOf(mlDsa87Signature)

    fun mlDsa87VerifyOf(signature: ByteArray): Boolean {
        val verifier = MLDSASigner()
        verifier.init(false, mlDsa87Public)
        verifier.update(Inputs.message1k, 0, Inputs.message1k.size)
        return verifier.verifySignature(signature)
    }

    @Benchmark
    fun xWingKeyGen(): ByteArray = XWingPrivateKeyParameters(Inputs.xWingSeed).publicKeyParameters.encoded

    @Benchmark
    fun xWingEncaps(): ByteArray = XWingKEMGenerator(random).generateEncapsulated(xWingPublic).encapsulation

    // The parsed private key holds its expanded ML-KEM and X25519 keys, made once in the constructor.
    @Benchmark
    fun xWingDecaps(): ByteArray = XWingKEMExtractor(xWingPrivate).extractSecret(xWingCiphertext)

    @Benchmark
    fun hpkeXWingDeriveKeyPair(): ByteArray = hpkeXWing.serializePublicKey(hpkeXWing.deriveKeyPair(Inputs.hpkeIkm).public)

    @Benchmark
    fun hpkeXWingSeal(): ByteArray = sealFull(hpkeXWing, hpkeXWingKeys)[0]

    @Benchmark
    fun hpkeXWingOpen(): ByteArray = openFull(hpkeXWing, hpkeXWingKeys, hpkeXWingSealed)

    @Benchmark
    fun hpkeMlKem1024DeriveKeyPair(): ByteArray = hpkeMlKem1024.serializePublicKey(hpkeMlKem1024.deriveKeyPair(Inputs.hpkeIkm).public)

    @Benchmark
    fun hpkeMlKem1024P384DeriveKeyPair(): ByteArray = hpkeMlKem1024P384.serializePublicKey(hpkeMlKem1024P384.deriveKeyPair(Inputs.hpkeIkm).public)

    @Benchmark
    fun hpkeMlKem1024Seal(): ByteArray = sealFull(hpkeMlKem1024, hpkeMlKem1024Keys)[0]

    @Benchmark
    fun hpkeMlKem1024P384Seal(): ByteArray = sealFull(hpkeMlKem1024P384, hpkeMlKem1024P384Keys)[0]

    @Benchmark
    fun hpkeMlKem1024Open(): ByteArray = openFull(hpkeMlKem1024, hpkeMlKem1024Keys, hpkeMlKem1024Sealed)

    @Benchmark
    fun hpkeMlKem1024P384Open(): ByteArray = openFull(hpkeMlKem1024P384, hpkeMlKem1024P384Keys, hpkeMlKem1024P384Sealed)

    @Benchmark
    fun hpkeX25519Seal(): ByteArray = sealFull(hpkeX25519, hpkeX25519Keys)[0]

    @Benchmark
    fun hpkeX25519Open(): ByteArray = openFull(hpkeX25519, hpkeX25519Keys, hpkeX25519Sealed)

    /** Single-shot SealBase: [ciphertext, enc]. */
    fun sealFull(
        hpke: HPKE,
        keys: AsymmetricCipherKeyPair,
    ): Array<ByteArray> = hpke.seal(keys.public, Inputs.hpkeInfo, Inputs.aad, Inputs.hpkeMessage, null, null, null)

    fun openFull(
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
        cipher.init(true, AEADParameters(aesKey, 128, nonces.next(), Inputs.aad))
        val out = ByteArray(cipher.getOutputSize(message.size))
        val n = cipher.processBytes(message, 0, message.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }

    private fun chacha(message: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(chachaKey, 128, nonces.next(), Inputs.aad))
        val out = ByteArray(cipher.getOutputSize(message.size))
        val n = cipher.processBytes(message, 0, message.size, out, 0)
        cipher.doFinal(out, n)
        return out
    }
}
