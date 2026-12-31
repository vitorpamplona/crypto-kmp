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

/**
 * The same inputs for every library: a 1 KiB and a 16 KiB message, 16 bytes of AAD, and
 * fixed keys, so each benchmark measures the operation and not the data it was given.
 */
object Inputs {
    val message1k = ByteArray(1024) { (it * 7).toByte() }
    val message16k = ByteArray(16 * 1024) { (it * 13).toByte() }
    val aad = ByteArray(16) { (0xA0 + it).toByte() }

    val aesKey = ByteArray(32) { (it + 1).toByte() }
    val chachaKey = ByteArray(32) { (it + 2).toByte() }
    val hmacKey = ByteArray(32) { (it + 3).toByte() }

    // RFC 7748 §6.1's Alice and Bob.
    val x25519Private = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    val x25519Public = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

    // RFC 5903 §8.1: the initiator's private key and the responder's public key.
    val p256Private = hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
    val p256Public =
        hex(
            "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63" +
                "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
        )

    // RFC 5903 §8.2: the initiator's private key and the responder's public key.
    val p384Private = hex("099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194")
    val p384Public =
        hex(
            "04e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571" +
                "dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c",
        )

    // RFC 8032 §7.1, test 1.
    val ed25519Seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")

    // Argon2id: OWASP's 19 MiB, two iterations and one lane.
    val password = "correct horse battery staple".encodeToByteArray()
    val argon2Salt = ByteArray(16) { (it + 8).toByte() }
    const val ARGON2_MEMORY_KIB = 19456
    const val ARGON2_ITERATIONS = 2

    // Post-quantum: fixed seeds, so key generation is the same work (and the same keys) in
    // every library that takes a seed. ML-KEM's is d || z.
    val mlKemSeed = ByteArray(64) { (it + 4).toByte() }
    val mlDsaSeed = ByteArray(32) { (it + 5).toByte() }
    val xWingSeed = ByteArray(32) { (it + 6).toByte() }
    val hpkeIkm = ByteArray(32) { (it + 7).toByte() }

    // HPKE's "small message": 64 bytes of plaintext under 16 bytes of info and of AAD.
    val hpkeMessage = ByteArray(64) { (it * 3).toByte() }
    val hpkeInfo = ByteArray(16) { (0xB0 + it).toByte() }
}

/**
 * The DER wrappers JCA and node:crypto read ML-KEM-768 and ML-DSA-44 keys in: the
 * SubjectPublicKeyInfo prefix before the raw public key, and the PKCS#8 prefix before the private
 * key's seed (the `seed` choice of the LAMPS private-key formats). OIDs 2.16.840.1.101.3.4.4.2
 * and 2.16.840.1.101.3.4.3.17.
 */
object PqDer {
    val ML_KEM_768_X509 = hex("308204b2300b0609608648016503040402038204a100")
    val ML_KEM_768_PKCS8_SEED = hex("3054020100300b060960864801650304040204428040")
    val ML_KEM_1024_X509 = hex("30820632300b06096086480165030404030382062100")
    val ML_KEM_1024_PKCS8_SEED = hex("3054020100300b060960864801650304040304428040")
    val ML_DSA_44_X509 = hex("30820532300b06096086480165030403110382052100")
    val ML_DSA_44_PKCS8_SEED = hex("3034020100300b060960864801650304031104228020")
    val ML_DSA_87_X509 = hex("30820a32300b060960864801650304031303820a2100")
    val ML_DSA_87_PKCS8_SEED = hex("3034020100300b060960864801650304031304228020")
}

/** A 12-byte nonce that changes on every call: GCM implementations refuse a repeated one. */
class NonceCounter {
    private val nonce = ByteArray(12)
    private var counter = 0L

    fun next(): ByteArray {
        counter++
        for (i in 0 until 8) nonce[4 + i] = (counter ushr (8 * i)).toByte()
        return nonce
    }
}

fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
