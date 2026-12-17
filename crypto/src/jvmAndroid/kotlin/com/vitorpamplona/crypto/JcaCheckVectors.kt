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
package com.vitorpamplona.crypto

import java.security.MessageDigest
import java.util.Base64

/**
 * The Kotlin code's answers for the fixed inputs of the JCA backends' checks, so that the check a
 * backend runs on first use runs no Kotlin ML-KEM or ML-DSA: it compares the provider's output
 * with these (on Android that check may run on the main thread). `JcaCheckVectorsTest`
 * recomputes every one with the Kotlin code. Test data, not secrets.
 */
internal object JcaCheckVectors {
    /** The ML-KEM-768 seed d || z the checks use. */
    fun mlKemSeed(): ByteArray = ByteArray(64) { (it * 7 + 3).toByte() }

    /** The m of the checks' encapsulation. */
    fun mlKemRandomness(): ByteArray = ByteArray(32) { (it * 5 + 1).toByte() }

    /** The 2,400-byte decapsulation key of [mlKemSeed]; its ek is bytes 1,152 to 2,336. */
    fun mlKemDecapsulationKey(): ByteArray = Base64.getDecoder().decode(MLKEM_DK)

    /** Encaps_internal(ek, [mlKemRandomness])'s ciphertext. */
    fun mlKemCiphertext(): ByteArray = Base64.getDecoder().decode(MLKEM_CT)

    /** SHA-256 of that encapsulation's shared secret. */
    val mlKemSharedSecretSha256: ByteArray get() = hexBytes("1884060ebe272c484a4c6a613812bee46addfee4102aa35bd9b4d0fec600881a")

    /** SHA-256 of the implicit-rejection key for [mlKemCiphertext] with byte 100 xor 4. */
    val mlKemRejectedSha256: ByteArray get() = hexBytes("4416ae5fbef758ced992a4d8411062a1b3981891d13fc1163279afc213941c14")

    /** The ML-DSA-44 seed the checks use. */
    fun mlDsaSeed(): ByteArray = ByteArray(32) { (it * 9 + 2).toByte() }

    /** The message the checks sign. */
    fun mlDsaMessage(): ByteArray = ByteArray(77) { (it * 13 + 5).toByte() }

    /** The rnd of the checks' hedged signature. */
    fun mlDsaRnd(): ByteArray = ByteArray(32) { (it * 3 + 11).toByte() }

    /** The 2,560-byte private key of [mlDsaSeed]. */
    fun mlDsaPrivateKey(): ByteArray = Base64.getDecoder().decode(MLDSA_SK)

    /** The 1,312-byte public key of [mlDsaSeed]. */
    fun mlDsaPublicKey(): ByteArray = Base64.getDecoder().decode(MLDSA_PK)

    /** The deterministic signature of [mlDsaMessage] (empty context). */
    fun mlDsaDeterministicSignature(): ByteArray = Base64.getDecoder().decode(MLDSA_DETERMINISTIC)

    /** SHA-256 of the hedged signature: Sign_internal(sk, 0 || 0 || [mlDsaMessage], [mlDsaRnd]). */
    val mlDsaHedgedSha256: ByteArray get() = hexBytes("d4fcb8bd8b8c8a4e1be17c2d51f78055a810b50e7eccea7fcbd898915653f202")

    /** SHA-256 of [bytes]. */
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private const val MLKEM_DK =
        "umaNy4fMZcBUmgJCanM+Tnw3TtFhqxKjhQV8vEc/VCZmQ7pr8jlpjdg/yVjBoGgOghKueyowX9NGA8hiZ4YF31JU44iRh7QL" +
            "Sfcw7GzA97FCv2CeRTFIo4YBM2U13pvBqQQYibERUTUbxEopnVdEE8qpcjhtlXIytIGoK8qe0tixrQhoM2JL2eGetNCx/0oT" +
            "3YOwn9dVttgwNgBTHaCTTJpNuOYAk0GkW/JPZtm5lvMu7Qs8SWvHZYvEXsV/LyKWstM44FZnwqM8YAclQTGrQ3SPDOi8RNhB" +
            "VjBR4lNGL9ZUf8iaWNM3cgW7YLzIUaaSI9hB3zwFFuNM5siL+VqfM+ywW6Zl/LofoehMIwNilFExNNORISieB/MduBx0eqmu" +
            "Q8hRIbx46dka08NJE0TOjtk8vOIIwxHJfnMwgdYH4tpVMRFA8Oi/B0IJapUUO/DL0AC5ueJiVoVJyekOdAFVncuROHGaT9Nt" +
            "q5mQFGXFcPd5elQ6JYmmFlgzpdlumBl2k2sVkiiLhOyjyMEqWdJi7Mt0XhxUnGlBPrxwafpXdVNZpnJ5JalomfCMtIWVchE/" +
            "i4ZVyzGV0uTODKqxghERYBKlNnd3cKlnV+WAwfgCEhhIiQVAefBCNSibQLYlt7kGUek9qbapYTyIzyiLGMMYb3CYNqSapdN/" +
            "dcWK3EYVUhW+Feq+qpzHNup6+gzGCGhPK4Zt9qoQ4eAxlHw/E3iY08quuYZUhBtP/BYbNTGCC5PDNXIrAtwkqDpQF4EqKnua" +
            "/BE6gYQJpBh0u6LJqXsOxFawPcpqnpVJHcAQryg+c1qysUalgnUG+xSechOsAnFEhJE/CiNOR0kpeNmlGupbn3M4wRmOOAhx" +
            "gJCdHMgSG8p/xEqxrlyX9+GkFeaBbveTHdlEXJt4yZd8VERCQpgF2PMd3siGHZuye3FfQYIybNErKpi0uOR6QKdvQYYcjscu" +
            "pZOd4aee1wl41Re1SLSOG1ZwG0Yr0Tg8vCCOgkywwjgRSpoTq6ZyuYF/qcej2ykzAocOWJqOULWnDal06OQcOzKfLdZ8nSfF" +
            "t/BMrPVlR6GUDshRJukYTuANHgs69dNs7pevx4h0PlNT9EZ5R5XFcbaSkzg3JVYoRmqsvygxiEy2cfALIBgPJ4REZti+suFg" +
            "p0QIpAijAInGVIm/wVcbAHHMFZOAAYXLFyCKJTSsYHUBnnyNWgFLkGtmp+UtuTrHYrNOjQB+0LheCNqRi3SX/EzKAASwbXDJ" +
            "2hu3HKg+SEC4ifQuWky9YvFnuIVL1xAQO/gBFZoE4OYGS1aDH0aYWbLFSicQ7tS51xs80XYka/ZufuoY1zYgh9VLfwt1oKVX" +
            "1VlOoCavcoULrlxWY4oBOGxzNBoHuIPDQ4FI3UZ9KdRu2AxbZQaxFyBcQro/ZkkJSmqAILxofViX3iKaeDUs4QAmCJmyN1uw" +
            "nJqO/mXBJFO1AsA8HmEt/ZZI+Ep9ZOkweMVCFCQg6smpXJPFtZWKxRuduUsASWyHj3NnGxGY/ysRjatsCbBJhgQyI6puAI2v" +
            "NAwqy2xgO2TF4/NUIeyX8HtkqmIFgvSobUib6OVUyui894RHBroOGqFUe3cubmeCKOAadEGAvebNqJWgb1azeiG3fCGKlvEl" +
            "ZKnPJBqElioMJWvOQBgsl1NpdWsZiEFfEhWEOpeDe0dr73KkILJaZKwqBRgvSjhcb5o3DtUcn2fC3Nh57cygeTwUkUUUVDgG" +
            "lUpZ9ARG7xFLXGUef8uYdrtiM9XPxOtYwxEt/QVHHuKH+uVT79IcHTwfxcByGOnDUHFn3bYV58FqZAYJ6sFHxXgncQzEtFt+" +
            "o8cL7tLINdMdA0jA8Ii9M1ZAB2U/+tuIS3sSASSaINbPyOFVfTGyATqrxEubX7x6upN7iPO1LaNc3KpSRCfH5scWAkV6UZh1" +
            "wtVoqUwwhbJRD0S2aPccdSo84/i4YaGNDoofNUmyyKcw3AF8F4lK7mut7IqEAlsGuFZD2xl/qGaYLUk6qKJQxWKQYFHIQwF0" +
            "vEcZcpNGetBUGVPKFirBNMIgo0RBpyJmJkGXzieGt9mmkywlInR5YoqLfZKY3NF0iehHhXYbe6qxrPiqwkmgAcxmhvA6cKCt" +
            "FbZhMZxCgDc4KIexLOFk9QQ9ZaUDa4pv5qiyMXEGOxkYxthszfxHqytIeRRkh9FVsdi13LxQLkgMFwqgNHcXKXwfaWvBvcoB" +
            "M6QVZdIGnNoEghOdMWkwxKQK4CVEEzoo4plLEXRiBtx/jlghZbLJHfgq/iKRWMZh/1EK4zctFvAH6UYKbbquwHoe9zPJxpLA" +
            "thmrSTB/IrCVczx2gGDOaQw8QTdrhEbNt6StV1Jioqg6FyEdyYzEi2lEveF/A4IxdbQAPAai8AJe4Sd/2oq4HUyhfIMif8N0" +
            "U+Nso+oIaYEJZLy8d2o6eKt31HqyuqxVo9qXJ1GeQpUDf+WtXsoNIuaEUrFSGFiVagJz/cGYAkhkcNKlK2a3Z/lV5QUL3JOo" +
            "hLWZFnRSRnZssuRXFceQ9AlemZACiPVzRENyfOQ57aR3RUt/PMoCV0uBTTXFaAwIvmwlPeerV4tDWlNG83E/6/otoTON6Ppi" +
            "eptMGEiAgZlTp/lSZUuEKtNdYDFlP2wpi0lIugAtbStwH5wZ6dkR7Sp3M2J9yVByj+JzVKcT1qeOwSO/TJurc5sLUSpIxVCv" +
            "KGAvtZxpBVZMvalv09ugg6Oz0rBYi0RTL0xCAoQRhEMIfPJIvsJUHvKujfmi1rUlbsuFr4GTUWpVbMzI6MaFuSiPCsuN0mLH" +
            "zjl6Z4maZgMMKoRJdTdt99xS+HeLziUytZt9zHul/wNVWioXfPawtTeYZGpJdfVKKkk3qOaTvXeWAOBwCvEpKsRjrLlUcwZs" +
            "O2YRcUefuXluSYUG/Vc0o/HOWiRRwRGgkvm9fRaMG0AcazB7DmPFnqBiKdcfLIY1HjQiXeCwguQpsfBN89KqYihUwqAHcjlN" +
            "5aVRLeYbYfhqyEyxWcMy1gBuB+J8NBdUx/AUlViBguioYBy1txpQJXNC3gBpQXWK1FVrVCujSupKb0VaR4oeaex3dIOOsrIY" +
            "PuVTWnoKxDp/DclwPZ7Uq6dsbhIkx8suuYkcAkacJVuHBDZss2ACZnQdBxIGCYsyEXGRYcyb9NtoHdLzsWoH/uPq8fj/Bg0U" +
            "GyIpMDc+RUxTWmFob3Z9hIuSmaCnrrW8"

    private const val MLKEM_CT =
        "JlYTdRNmSNofzrWU93s6s1r21zFJEVVV1Xb9Ktrtw3fNom8k4KaS/dDKqfnWOsd4+WwtODdyNhc5r7jixoeWgiKXgtnSuTnj" +
            "Ifa78/79r/56K0HmnKHhqWpaZQfSbOzZc/BqSi7NJ/zQaQstQy7zEGeVEj5/woGNNFLQzqwIurUHHVAvx6tE+2sjHXWO6mWU" +
            "m3+Ss3XiPXKGpETuqWnfNiHHyE/Lh1Sko8Tf70uoGIABD+iMCShWFfUJVNlYPEPAcTCRANTfm3vaVzETsix7u94AauaykTc7" +
            "PKcGvXZExS25pfmdl6CZ2uX3/N7pruxZYzLJn7b0IhP0h7um21rTiT1qQWuI3deUy8hJDpdPCy2he7wurpB3R7SurWEwdYSS" +
            "14QuGD3qgGagOnSrDMtX0MUumgBDEbZzTSjSpIrIeFwqACV+lNCsaQNYRf9fT7g8tsKHcrPMW/yPZJCbmz475rZnvhwFJ6lg" +
            "AmSKWYw6Y2MRgcHA2tRuOJF+Er1oKmiHVjmBQUdexAR0ihNY3Hj+BTkDeIqvpvLDdvUL+NdsfGDuIzSDq/tFn+e0TfJ/JE/w" +
            "TVYyxYCRL7QFfAQHPTqBkrErWNHLwUgrnm8t8h4VpEbWI8jNf8o49c+k3FqU1cqYSVTzavcefG2T3T8/JCRqtPzVwtBpXRtj" +
            "LuKhiYFe2d3WlZJQHVrBhtjDUzTurKymcUMLPSb4jp/fk5rCiQz4Pde7aOOO4Ysqf6nr93cSrQLtCELDc6CctvK37K7WVLDC" +
            "ZR/QkYLZDGqdiuYDcR74E+6afraioMO1wUpBlb5sYZGWQkTYA0g2RxE5teTKUrjaaNA3jHN+5PbAhGmzXcP1sLEDrGqRSwll" +
            "OWFFtth7/4wj3sG+aOqB4zIws5Fmrrk7pbMO97fMH/5gBohK/XSYg69sYU/sHxjN26ZhUtg24LjlLJwrgeBo3/r9pQHCoER2" +
            "JspsZYLr1LZxmt0hzfcv/S/N2dhUAJSUXSSeWAhn/PWKIBjmpNo/r7yzgYEbIY3XrrCZBrDAuCEeu2JPxG/dk6mRv2tYCxD8" +
            "xS5ascF5HfYRV8w3/A8P/voWbbqUEP2vPapHKMNbaUD9l6OUjxDMYqYBYJp3js0WWAs12eNjEDbXxzLh3VdEgoQ2UQsXQsCZ" +
            "Q3vA8BOgw7KLwrkefVhS+R7b3sY6vv208Ka+G1tjjrIZ63s+LzmfHhoURpKTqsk+FanZGJQHajj/PrDBYi5o3pDOyksOJjcy" +
            "IvTQCI4kGRkangblv6Wc8gEwfMxOJ0BiebtMrdxB2PyXsKy3Re/nLqFEWCl/O+N/p2E60PJt+jgS1xywyICeN84oO9Gao8mf" +
            "Jp/9oDk1sfWumRovImyrNCM1bY0J9T5heD/ixAwD7fFN7xSJOIJQgCF0R2/p6I8haIurcL3u+g0Lg+6mCfRHWHnrU6Fv+LOg" +
            "TJb9XSryoWw="

    private const val MLDSA_SK =
        "SIGQMgXDAthOaRUp9ZfeJsvPMIwhbPC4c32TW30pC9Q8cwfevmwYKhzZStJk5shMUi+IkxuH5QWjEYBu5efJUZuE7UrXtrQK" +
            "56CrG4LiqzRqdn5DVuHJM9GEKYDF4u9P8W3jN184ttG9IY2LYHCtJhfc2kJ2IaHJwCxWKBXMJTNIEogSNgQSFGJCshEckSTb" +
            "RgUgkgkAMW6TkmTiwIHiQgoiIiAah5CUlAijAiQQGEkAs4QJCYpLAC4KlYliOAYZADFEGAxcoEFbgk0hE1HipAkERlEKgEgD" +
            "QkQKBAjkIgzSwAlcIgFDtGibxAzLFiTTwADCAi1LAmogEU0KwE1BsE0AEw5MtiTihBBKpkDaqGQIGSIggYUIlYXIqGjTkmEh" +
            "EUQDQ4UAGWUSoYHQggnQJoabJCAUsyzDsEThQDHKxmCZNg6YAE4BQzCgxmHTIhDASAnihIyDoIRgxCiLQmbMOEAIsWAaKDEZ" +
            "wQ0axYSMKGQIKI6YloHcKA7jKHEQKXHhJkVaiADctGHQQGSRyCGggkDgloGDtklcAoyCyAlIuGUZQiBbCGrRBpKEIiTLAEVI" +
            "km2hkEwUSFIbMIHBhi2aIlEcqSEcyHABoxGAtkAaMArBABFSRADUNmIBgGwClWUkKQUQwEHJFi4JpUWZNAkTAGZjKISUmC1a" +
            "ojHaJijCJjAUCVDaojCIRnDJKCoBuIBUMGbKxDHEJokEgGUQkG3YpFCjMlGkEmlSpizZKCnMOAJbRBGTlIgUppHjGGZJEEkT" +
            "OCxiICHckmAhmA2IOIxkwIAkM04DSA4UBQjakAXaNlBUiIUSAWhbRglJMiEiBUECCBIgtnABQWzbGAUbMBBAhikCQIkZow0R" +
            "GYybFlGSlInZQERBiBFKGAYLCBELCWERuCjTIiFEGIADwkESMSkjgxHgyG2hQggUIW4cNQQbFhERFyVBFiwSFi2ZEirDMEkU" +
            "qBCSJgoKQEKIRkVcSG2MpGGZxoWLhAFauE2YAJKBoAmKxm0CuUGaCDITFAABAwhSAAoDiCkkqQWBgAUBhWRTBgRbQoIkkJFK" +
            "IGAINA2jRJBUBEnhtlAgRCgEkgUCtgShtEQRJQhKlGDZCEIJuEkCBUwgw1EQCJGRkkFEEHDDuIkaCHEYB2gRNUqYKGEBtjDJ" +
            "MDLCqCQRgXFLwGjSsGlaNmJQIEgBSSWiOGUiJgkStAXTVvLSK571tRev+smdvno/o5UsdjGt48+OdKAw7muj5MSPaNU4L2Zr" +
            "A36NPHXqgHjOsLIVP/UwDOs71rkHyuMpc1nDtETVt4DKQEST4OwgV47WqJxDvOQHhev2D2caWt68E+NaVSUlTsZxoRvVUoxe" +
            "aZ+mzN/Mjwb/bwVSBjVOQkawFPfN/1mwpzm+dPKcywn9285vLMNt7OSOsMTWPS7Ypt+y25sTFgUyzEu27A3hyEwh7LJSTt3C" +
            "bj/8S5bVMrQ9Kmot0Mu3LcNW54q5y/iUB5J4vSAzZ0oSl9GJVRrxFyH7WreEeT4BLrk2QE7NHI/bHSW25kGhtT9zh9PoWcz5" +
            "nVyWeY3jsgIVjC9fCveiQmZ6BfOJW6hnEytyD6+yePiz+GQauQKz/yCwusMpfui0yZ3+AFdByvkIz6VneCQNNfTs1BMrt6Ij" +
            "eUJEUJ6nbsi+9py4wpOD9C25Xw5OuTAJ1m/p9sRQ7byYfSAHvBYwhD8zED2btONPzo8M4USMJJB0uQemAqDRhUonlAaMJ8v7" +
            "NR3EIXdXOtQXeiIVqv5NXlVZ2olASxmCijAfJ6mt+8xhyLzwuJVuBOkibAljFFnACQ+CSp1MMoUbKjjnJFmL4rBQcgx4P3qK" +
            "/rDNNi1r/7GbodrxJx83KaC1JtVLFL6oRysjjZ5weHY4eFC6TDVOoRcd/Qy8uoowh03JiBRpZjvbdHgSmpm4iU3HHEP1AIVq" +
            "+r/S9P0LyIkYeFkcofzsF3sqmoNQZ2HGBqeEAhm3vWato5EEFm5aJJLEn6uX18gVjC6gVtfVUf0pz8yEZrMIP4gcJYJikig9" +
            "7GCd/g4g3GFbxeDsu6nq3XQpwyhlMkxTw5IMg4DR+stiEy8MFeN8tlY/39sMCJGTTu3vvjU9FSoNUCMyZhVz7UHVq3r/HaWz" +
            "SpgSWlq3NZzFyzL1/w79zrK9ADOvaMi5kR33m4tIRH16NWf1CyC8cbRPmPU04olsJu9IEDv+D9uwrjFsRiykJRZ3MMw5wP4H" +
            "IsXAqUjmagmpz+sapNyUENkAQ2tdtbbC0DlpADMgeHJmKh3crv8SVA/pX40k75Gkd7Gomy+Og9IFaVzov0kxMBikTvsSkYjl" +
            "P6pLzFB2rhqRQcyPEwmnwMFIJYfp8K/eL6ic4AyApFRfFoifqoWt8w9da/1USvnWpC70UUo92+HGT8JIiCtzqdk/ABXfl2r0" +
            "oOGmIIMmg6W0lmPF5auTJO9v9+oZhN4jSKd3Ek+v4hetR56V4yJWD1FjGfocIfOC4mZPXjOgea6NfRUzWLwKbGTlUd3DZDHS" +
            "95HTOT/waZn+zx1ThSTpCPRXElLmFoihcMf9Q8MsdfrPRyeGpu5Y8u+r8OnTU/0jKFTvyVMdlu02Lv/2ISdJ01vJSj4ZSwJ4" +
            "rRsC/pyV/zToN85Ekg36QtG/nuiDreyWkLrcPBAHMM6apLmghW1ReB1G94p4x/yWPcoWXrN40qcq5hx0JJqOAt+xrnsBR3lB" +
            "m5IK7icaJSwL5HqVXakiqVflRTanA3ynAV2RcTl04IUYwbPLZnGqHD5wWjI5GC4UVAOiSCRAMmK0ZaCBE/iqA9KQA5aUrBnN" +
            "cWk7t0vwlk/VwIhP45vxqF08nrytdwvtvcav0JDfz/3Bcwf+VeJfYv6CNNUF6a+UuqllOXCOVqK8M1o5HNYYtOYKprtwQfUc" +
            "WDH8AYH2Xd+CNfUZQgPfaPWayaAbXODuM8WmREGDpIElzkARr6ZUSF0qYhMSxPoMltV1IuCErZvjzXz2n4kqrDBHeat/FFjl" +
            "w8bzOBIaGFRP0eWwsCI4YYtPqAEAPT6EN2dXzMIOfxUbOdWOtFV1qkJ0SIB/CNnLRVooZ/6gumT+65hXwxjMPk3RemiTx2Pv" +
            "qZ3Q9U2iVqiMztmLblQMclFgcuMu3PoJRy7W6p2m+Hk5Ytwhd2/eF74EpkU8B1JQFvfnuX493dJJaqJlrV7moHU9cY/m5jWd" +
            "LFkQ/Sex5MqrJsIohzWGr+HMvqF5OrCVErjkGGfDwR6FQhivCt00HIvkQ56fL5sJVGi9qUykuP1m+HydxxGgxe2nsWpQ6lDI" +
            "mYL3Y/u+IkVl8tIyh3zRatHp36tD5n5sgU5oQZ0CtfUjtou1j36v2SkgXnH2KZ3VHbicVo4VKYh/Stae0EC3yuYPyz1gx+ry" +
            "EnIOYIV5KWUlApotW647vKY2dskH9XDh2Y2Q93J/Xg4Vw+x4ZQ4d2w=="

    private const val MLDSA_PK =
        "SIGQMgXDAthOaRUp9ZfeJsvPMIwhbPC4c32TW30pC9Sakgs3YUtgVV9Npmyur6qWTwvx87lCJ2YsEZD8gY+VFzgAtUOI6Qb7" +
            "QUslGJXq8WWisVMJEhl/nFjRalJfg41RZqDHfeJz0SiRkWzCLftkZ5c5ymJrX04pZoedVPX9sTZ7326ZYhmUZqfQe2HeSy/r" +
            "DRyb8r98/puNJ8QcYEH+8Mv40qHLBbCNKBgPUY52Ce1S6EtHt7xPDgSrMPyfQgArwlci3/KlWK9LqL3G6Mer5rOmbw8CXBjh" +
            "78lch7t7IejT4KVO4P8DcitkRQ+GEF9wGgst+8SM2nbMlxrmd5vqU77a1aymcD0nO3I2q3buhOFopqF5JUNFRN4F3GC2G15E" +
            "eno5KCxFFU+Wv5XXP3zBcTajZu2bG09cW54eQwrNKVaN0yTBqrcXyTOStOecdtmUBUHokHtDXW0+8QpwWrFJD+JC7eoLsUdK" +
            "P5oWnbsK6AqIRXTRkJBM+slqTZb1ZfifUFoVyhl+K7Wd+Gph3gtSsScTQ5Y0JfIRJmzaUdTA5ehHtt/+Ws2NPX8LxCcEN5a5" +
            "BIsrHkkh5srKqFnR5qbjwa3CIG73HMMK+K6ns+tNBj+2R5WQrL6srsDYHT8WJ0/vnSru6/hOE+ESxONYQHjw4LVztEznBmlo" +
            "bq5D9UJUYTxsgyouqV8YAju7h5k61h0gAWOpnaNPLO5qfZIlm37ESvJByblAmo3eAHl5W23auQA+B0OKLuCNa9koUtc365M3" +
            "LKu5dcGRA9aPzUQ82ZAMIGoAJO8/WFuRkVyNma37jVLPbE/ElLQaduxCYzX1Jd7/c5h45Gg1DLj4pZ7VS42uPCS9rcI+/Iyb" +
            "ebWrRX9japc7fdCP1pW6bMp7BN1uSoBLeVOgcp8Vn2SQEDxMWbVUp0xZwQg8zMEar9fvK/7aOvRQC9E3TYYWOUHjfErltcvH" +
            "i6NSiV1Ed0nXjYP7SrvZkDxYa5nPrvKwaUDQFENHNlyByl3tiWt/28MkFwg7uhwTrUoOZ10R9H5NlkGJv4H5rV6WvXpFV1fA" +
            "WOMUtMOWW48am/6y/Fd4sD0qRKPlCpRBggYltcOf5lZR49IrVS6aENHghEULRDcny35AwKcoIunJ5tZP90sW1k0xDTxegtxN" +
            "Cfa0DexN/7snoe+GN8beNXkSG1VO1Ftc94rxVO/YIZ82entIa3eOifKZOjZ8aRh+2FPZNGaBrpCA7/QHh1XY4XvIIh+yH8pk" +
            "R9clyV/5+8d9tJYy9mkGLPhrWcuH3B7kEjPmWCQyaKvtkibyE9z/PV5WfKsFIQV4z/Lr9w8m/lnL18+AbJWJZGm/5LM9vcu6" +
            "zPaKxc4FKtTlGykGw84HBayx1wFtX4tb4mZsFNXxoMUpQz6tbh2cd64vr1p+Kjqzrfe4ai5Ud3OyH2XZRaKRocZ6R9PSao4E" +
            "27I9jtjIvk0EIxEy6KZqU+xRtuCVeZfI0NfBssh3LF3nz0EenqHc/GwMO8AaoRozF8ZgJ4dn72kDs8M3xdHwmoifoCJ9WrHP" +
            "p3sTtsyqAn/CmDhKUZ8oUsHjJ6fewgUt44zdKT4XUaaUV1DjAGvU/pdUivfs9vZY3mfYQoKy7FFPW5zt1d0+Rav2lVNIxNFY" +
            "+wtc3cUvjOOKdBJb8hj8QvDsP4ABa9K6AblLWRZq6Yx5i714XX9OAan4DYaFI/WEuieDRej0PvqYWwupqNO1pc7Kec/V03qM" +
            "5I2noO70UBFYwuStKvjVMg=="

    private const val MLDSA_DETERMINISTIC =
        "XV0zq8NBkiepugMOaa/xH+FoHEfKfrrf6y2eneFt1jHsUTihcuIX05762mytT20LCP3qo4089ohrg85jbnmzp36CEud2Y3vj" +
            "xsaUqx4QLV1oNGnz1rtjd/Q7A5/mGy1xtze4/uGPKjkASTrUNTAbMIY6mw4DrmiLW4bIsMrG/a9viWEAgtj7TruNMjYwWV56" +
            "5oFducD5PKMbtFchmOLjUnhcbDFgp+yK85PPJcWAN9ah15hSHK1rhozFIv1czS1GSMrGVaLzUAn7AdFyd506JSHOSPjlEXup" +
            "8O4SjgUlITx+H1rTBGBdrpEOYD7fJqDZ21MzQ2JfcWgLgAWKV+xK/x1Na/cJD6g4xmEVMjMOUMDaZ/jWQFlqfoBYDNwHq+F3" +
            "YDmCfnGlAjLimXnVISCo/V66ABsTsXfki/c6XtuoUHJkJQcsIJMqW6zxNhlLZzauV+HayV5rqk49WMEuslfdmt50omCugkEB" +
            "YkyoDX7riGSiOd7ZlH9YiZHqkARrXA963qhAHQvOelvnq/61Mu4DQm9vQM6h7PU0hwOI2Wtm9NZQ3uKH/3y15boPEfJ8exnB" +
            "1mrNrdrZ9u2Ki9FXb6NTU49dYeVNarkeiQSNUqRdbE165zGJhYuetI0CGICnVyN+R0/8DiSzuoJiO3qoD4P9dWu03vh53p5u" +
            "fKutCmyLVKZ44rs+LYhsI4deDfv44Uc9g5evMi1H6tXu1oIYQz/PPR7tB8de64M2h4DPHMoKo/+W9L+EHgHPr5MlSL0i0Krb" +
            "Z3JQGsxdQ6n2PqrJRb4Sa1hfu6CYquyynZQN0MI7tgZ/UfQmTIHTCWs9Jwiy7gBCrqntdivIeCT1BcTqhXV+AoQz02mJ9n9U" +
            "CfryQy4dBsAAGfZXbGBMevdwHWXxdvxSlsNog/stsly8C1lkrl1qorP2YiT3TotKkh/HM2EtIAZjfMlKcJqNEMX96jTexIz8" +
            "BEUXp4L11zb9NKuwc7+I+37gN7elrz+eT/vF1RLibw3S4Ap9zwpNkmJrArJbuClnU/pFOMRC2j4t/mq6HatWJ/zhqASocIuS" +
            "ui6bkjXW8RYmxAITFbE7pq6jBt0rZLGlYmn1m5e9pFecQN5pw7zJChT/Q4d3U6V8WPHARerZhCpkV2WMzTeFhrrjqAJVpYJx" +
            "sGiOt4hPCJvLfMNPoBXc+Zuln+HbLKGy/GtN6LtnqTutdc/iKfZ+5Bqa7UKM/OlyTESunTGNhcsGlX736iEce7xDLWI3mdrv" +
            "aa8qUHLWp49QaWstHLuaa3DAFF0Jx6fSC+Z6hL4uMdB4EoQ//iuPwKP9LY8sFK1H4vQmv3xB2CojpV+PjFLbSKWky2UDgrGQ" +
            "X18uYRzV+rGYwB/J4g8bEcwExBG10iGKwAk7iBDY4qPhIWNCpd6trLbm+FFISzqKDwl6tbLblVHwcGSNXFPDv5meIC/hffUM" +
            "nCiEqE7XhKtozGIfNN0LU50ZuptGLIpwTz+SK1k2UsPHHMxQ4giHh62KcIxJJfqrPzAzTyZVZ0apLKPztHt+SCRkXO8HkIsr" +
            "xJz9xfJYrws1He4Y8EHSAeE0Fws4aVu4EVlI+c2pTvNqcTv80m0vu+2oMH++0F/yWhr0AgU9+M86CFYRib2nVNeNMaPxYd1l" +
            "YgTyHllRhYOD+jhOW8uwNKa+HJZ99uhQuF0mG7b+plxYMzZrHx+syLuG45cUnAwp5vrdcHarUFEWVIcHsb2Eh+H28yUWcme5" +
            "bXWUrnKOzXgU9hzNtifo4iE1QRbOy9K4b1HVFZNniMxlpDOB3Ln7nm5CXBYrqkh220FF4t4uIdIQGZ4dFdTsFvbUpsiptJ88" +
            "vIve9leJI2DGVDxOqDGrlMiBzLvKb0RN/0zAl6UHg3/j3NXtK+vK9kARe+gChlqaGYwendVOFfF84NaresyHPUH9OzAYztxR" +
            "9pczwCJciBwV6QlT0UuMM2fTeV6vVPpIUbQvY3D+OgxoFSWEU4/WTN8dNbyqeIoGUBXu9IDNWWDnSSPu7egBbTzP4kHx/ar7" +
            "CjGY81aifJANAmpSqbM9zZ2aeQxarE21Q6v/6pqSbuG17RmSvaQobAlpXwz1LNERtu7m/nhufcc7MC1CKdo+xk93WvVTVkAb" +
            "0W6XRFh6fYGfwb16IyjA0mBQbjhBnHMtstSwuOzqsERma2/Nay8Ak+65ZdDZFEiHqCFOk+KFwsUAD3i+raeBUaf+pglZW9Qq" +
            "Hij4ACqRqCqHkVqZGmrvJueqknIuPcgHfwqZ8tpZc2wO7/PA49XfcFP52/lG+4+3iPl/RjWSNchz2TNJ4UHXJFK4JK+D6cvy" +
            "ky1L6fRrLMJeW3e7UKX26FXCWyULZH8SH3z84oU5sKHQ60PR9i+bmEtEwB8FxPl4hfB5e6yxZM929jBgAsHmvXaK03SBmJvr" +
            "qVoY0bNpahij8xeh2+JLawkCqIDdh2R1PFihpVybNjf+0b80/h+ms/yYIxzOwiXkC7eRMcy7DR2wD4kNntCPjZPRuklD1/VB" +
            "8u5tMpEnA+Er0XAhpJtrTWDBs5f4R4R0JN/lH1Z9nDdCDaYpFPlTdy4y78hBiu467bk1zEfwVEJlmqPb8ck0UR50IcVRGPTw" +
            "C7XLsMCFYsTM1R25DSnib9L0FSxoVHteFkNc1G1j9V5wkoWSelDIo75kRk96S33nykh5FKi8PHs7VQK9dWuL+CyNfSYhCkPg" +
            "nhSb2+9f2FuEDqRbk38xuEDiCnIfIuGaq2l/mK5lpxDLAa6km0qPBonmj/qiSuLzNvA3K4PnObcicIhqUuw/BwdC4YVb5GAA" +
            "ZOyMx964Mw32QB4f14YysGewWQ955OACMzl2At1lPbjSpJDXe1ciPaTC/SGZCp2jaYYLglsbI4rR91sgg17qRMipLr5G4GNL" +
            "wslUUEhnNbUSjAxmCFOF1VE2J5QCPxsIKbK5iiPSqcr4AXOyLefWGvN5mx+dtKXG+uQebLsysXxbjrsJXxvxGE+Vjn50adRD" +
            "oAF9hdY5R3aL63HAYf9MwRw1Zeqksnail/Yf2tiec4kSK7//5V73Br3k90OI7mwQLK5tTx2Rp+/Gj36Qt4zxDuZFCa+iwL4N" +
            "0GMnZBRKR4+7dNo+4vd8MiyP1OJAE+v/o3IpGeZ33QYLDxQuNklfa4KJn9fd6QIJPUBYY3Z+kpiZs7a5ztnfGiIwQFlfcXun" +
            "usv5FiMmW19iZ5KavdrnAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4fKzc="
}
