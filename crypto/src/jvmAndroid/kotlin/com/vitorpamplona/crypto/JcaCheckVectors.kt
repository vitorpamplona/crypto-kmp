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
    /** The ML-KEM seed d || z the checks use. */
    fun mlKemSeed(): ByteArray = ByteArray(64) { (it * 7 + 3).toByte() }

    /** The m of the checks' encapsulation. */
    fun mlKemRandomness(): ByteArray = ByteArray(32) { (it * 5 + 1).toByte() }

    /** The ML-DSA seed the checks use. */
    fun mlDsaSeed(): ByteArray = ByteArray(32) { (it * 9 + 2).toByte() }

    /** The message the checks sign. */
    fun mlDsaMessage(): ByteArray = ByteArray(77) { (it * 13 + 5).toByte() }

    /** The rnd of the checks' hedged signature. */
    fun mlDsaRnd(): ByteArray = ByteArray(32) { (it * 3 + 11).toByte() }

    /** SHA-256 of [bytes]. */
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** The Kotlin ML-KEM's answers for one parameter set, each of them from [mlKemSeed] and [mlKemRandomness]. */
    interface MlKemAnswers {
        /** The decapsulation key, with its encapsulation key inside. */
        fun decapsulationKey(): ByteArray

        /** Encaps_internal(ek, [mlKemRandomness])'s ciphertext. */
        fun ciphertext(): ByteArray

        /** SHA-256 of that encapsulation's shared secret. */
        val sharedSecretSha256: ByteArray

        /** SHA-256 of the implicit-rejection key for [ciphertext] with byte 100 xor 4. */
        val rejectedSha256: ByteArray
    }

    /** The Kotlin ML-DSA's answers for one parameter set, each of them from [mlDsaSeed] and [mlDsaMessage]. */
    interface MlDsaAnswers {
        fun privateKey(): ByteArray

        fun publicKey(): ByteArray

        /** The deterministic signature of [mlDsaMessage] (empty context). */
        fun deterministicSignature(): ByteArray

        /** SHA-256 of the hedged signature: Sign_internal(sk, 0 || 0 || [mlDsaMessage], [mlDsaRnd]). */
        val hedgedSha256: ByteArray
    }

    object MlKem768Answers : MlKemAnswers {
        override fun decapsulationKey(): ByteArray = Base64.getDecoder().decode(DK)

        override fun ciphertext(): ByteArray = Base64.getDecoder().decode(CT)

        override val sharedSecretSha256: ByteArray get() = hexBytes("1884060ebe272c484a4c6a613812bee46addfee4102aa35bd9b4d0fec600881a")

        override val rejectedSha256: ByteArray get() = hexBytes("4416ae5fbef758ced992a4d8411062a1b3981891d13fc1163279afc213941c14")

        private const val DK =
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

        private const val CT =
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
    }

    object MlDsa44Answers : MlDsaAnswers {
        override fun privateKey(): ByteArray = Base64.getDecoder().decode(SK)

        override fun publicKey(): ByteArray = Base64.getDecoder().decode(PK)

        override fun deterministicSignature(): ByteArray = Base64.getDecoder().decode(DETERMINISTIC)

        override val hedgedSha256: ByteArray get() = hexBytes("d4fcb8bd8b8c8a4e1be17c2d51f78055a810b50e7eccea7fcbd898915653f202")

        private const val SK =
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

        private const val PK =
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

        private const val DETERMINISTIC =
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

    object MlKem1024Answers : MlKemAnswers {
        override fun decapsulationKey(): ByteArray = Base64.getDecoder().decode(DK)

        override fun ciphertext(): ByteArray = Base64.getDecoder().decode(CT)

        override val sharedSecretSha256: ByteArray get() = hexBytes("3cc3ef287431c02137c37725d66674102c86c4ee27d5393badd0acff9c08c564")

        override val rejectedSha256: ByteArray get() = hexBytes("8134413c783d742099322503aac2a39c685b731f1ce98e75f45bddb6555dc2a9")

        private const val DK =
            "N9Y9Kdsc4zYQomkCnJdZ06S37ZQgmAackmpp6TQw7zBWq8sQE+sbC7lYk1SiiLOjJBsKilJnlMJjtuPPwEVfg1kBg4ioj9ky" +
                "2IRbZxen2SejlCCH6DF3Gmt2n3JL91HHdCGE70aryyJ37heQ7QHP4bJz7ZJSdmVzVZlX3qKw32MG4ig/mZRqiAsbBFTOeyCN" +
                "KiGp1cLHL3J2UBlZfpdVJwTJt8e6P6i5+QCA3aOe4dydyfoOmNF38NuhGkWGaMbBNMy2dGQh7RqGJeXP9gxrFriRpiq9GDOD" +
                "JIpGjsRXAjt65CCC5rNTAxSIjNUvi1mdTzl75rWqJ4tbbbyVMlN8E5AyDJAhwoyq5Nss16OopXVe6zkcC7gc/EhIkfGGJylO" +
                "viOog4gQJAqYAKHPQkByorZ8PJNtuZiQMHQTwrGB7blQmwMwyLcMBngyh7MtUbRfOPyjOSYUEGSZ9SOHslFESskaSuIzKFQH" +
                "TTTLknycWvej8okN+1Qf5kpuxjzN7DJhzHsQumWjC0teZJmEgjYtivGMAVSiRkJdKLVdqXBUDyuiU9cqjHKrcnLMlRquXXV8" +
                "AinHUXoSk/ajrSuZ8Ja9uqFEMfNaS2XDq/k6Ejk3ZXCpcLnDDAFDIzy5Kjm4elcN4KYd8vqtONydCSgP2HvCNTV9dZRMo2c3" +
                "9COAFdiTNZuVdgWfe6tKSIEEiTaWgfGZMOUeOByjb3I82zSjmsu+cMUszmMpPwY8F2AKt7bMOUQQCptvfvFlphSTXsEXQpeY" +
                "yQeoPHAppmRJtphyTIp+PsauaoNSxUYxB7i60QZG/jGyBnuG0RZcFLQ+wtYMeTBytIm7/9VXq8h+zXV5HgcIMSEMf9pMTwQ/" +
                "5lMCJcgrOGuiSpczu5fHuEcA3yFAsvSVMKxjpbSkrRShvhKL2mOO7IWlyISXWRYmZGAnRFtLsdlOPiHGAIy9AvtvNXin6cRX" +
                "LLyJ2DIc8mwM00vNshW262gPQxhjrrMJDAPKIbwCJMmJizACmsIWSYCPZ/eOlopr0TqLYgaCfzpBikK644WbR8me6XDM1jtn" +
                "2VBuN/tZBvsll0NmTdweddi1cLJ7ojukEfBi9XS0l5cLw/odBnqrksEJRwFGQ+EOm7w9x1SsOQJEg5VGENpO3BsWJFOEzFAd" +
                "DblGNRTHW6CCHWy27Ft0djKsswCs2IOdvcJGvMBBgxeZNYti9GcAv4omFdifbtRhWsjKTdxnL5ae0gVX2mfAy5l1pYqb50ql" +
                "ZFCycexwZMSYdVIrRQYTzoCL5VBGMYpQd6Qd2FnH65UF2otWb6OJ02kIuStT1ICYhXOxQQq/yFAmC1UQIEin9AVBEZusoxqI" +
                "30eR/gUTRkc9pAcarJMmcEHDioBjWhSnxIgbVuSBxaxAXgS3MpFwECYuPTYajybFgwktbspXsJwlE1ueR3kAo9cvCDSxPCkr" +
                "58YaWleUxgeTufoEXnAQShBxcMMidmp84dcM95dxKyPB5WodtJtEf/lDVBCm4Yi9z/wHE7vMLMku4CuQKDSH61il8LELHPs2" +
                "3IQc0UCKVURtEwG6X6czJFNBZ7GAGtJlZ7gSZ8UL3WOQYYpzwwtKOKO26KejhJghJTCxihenfpCTwVWRwzkeSAZ51DwGSxoG" +
                "q6W2pTa9zSBlPJJXD4J4WpdrLdYTi4V1TryUXsyT5iBB5As/v9igaRO4WHKFxWhzgokHkkoU6CpCh8mQnsAdSxKj64q0dTo+" +
                "KOHMQSDCW3B96co8a+nLOjAL3MiSUqs2LryC7Bg3K6KM70q1O7MvoeURPtirzSZht2arynW+VzkpOhtfPDCADZBB5UQdCXoS" +
                "p7jDHiJmAhl/NYAtheJvWGR8YJZ8U9nF1wag3DqMzMqWhSyLxMd9GtYkYsm8DkZTwZmucgBHf8FegRkDFoB6TydsLloTUiNx" +
                "9imedlRQncBjd2lAgsCMFFQIgzx4ZzdjVITAg2JvlYzA5JtgIKBVrqSwkjSq/5iE++Ztqztne/kxX2x+uoOILKZBIqY0Q8cT" +
                "PpYl6LoVIoxn7wgJ9JgbXRrHRoYe+bK6mTOPiBl8CFaEmKzEdEQnoWANk9l/DZy/P2k8HkplnjcypEg/VICuxoYLYWEaWXwF" +
                "7Mqsn+OLzmERoFca2HBu3pQfC4Qb8RtA70c4+3OtbiIBdmMbhTAtegeDOKaHGTRsESCbcjMx41HPFOQDlKFCG6WKXZik4Gp0" +
                "XNkbWANzFwFFEMwF+peTPZmNUlReL4COHLhjP/Mr7uF4wcyPrOODnSnEeTYdTsfNAZenVzksQNCVUHa1Dtgx9lawOaBFsgV9" +
                "q5ZOweNqfIIotWOoy4wTy7MNuMJ2Aow9vPKE6sVkKMIezYd2o1wsQEiDnOpr+EZbw1RqTxBFwWGNTmE8nDojlUhJoUgcj/yW" +
                "LtyWnCbCB7GJr8NzeCGuSmigMlgaYfs5ppVI9iRHhIV/yxVZTpKv5PgyEsBjA1EdcOhUg/xYcmQ7YcQphim8/vWATgc+r5Iq" +
                "zJkItyzNVDB1pzRvsSJMuMS40/ZGECK69kQc6aWqstKWTtthqyoyCYQSG4VtMsSLb1Uw30xoI5RoSsnKI7JRG6aLpDy6jCJL" +
                "KdUZcAQ9wbTHoiNRTCXBhYZ9aqFPBvxyvTifWWoFFHR2JwRNonKT1ieaicKYFFEVz5MZYvBQSsQ9eeSAW7Gp+1RCKWm7Y4Cs" +
                "oBEmbEas/Ysql3CJ7eUwWiNrKBW6i0Y8kuGS+drCdcxPPgeUY0ReuCcl6cZ4aIcbHhymJlJQvZLE4iE9/aTBEllh6/yQZZzC" +
                "AWAl/Lq7RMJVwYuFwMIrakmYxwY66XoOtmyh+oQeRFqXxIdv/dqNMHqmn1cpBbMwY7uAg8cYrgI4AG2DXTG3OfXHLrQL+/GI" +
                "u2m+m8MhdDRUswGADOlezJWuQGqXN8KvTNsWtGg/CCHIDjcgOTdjGgUZifY3RkdO6QGMaqVh/hRYsxGYNBVLzyI8SbvPKAnL" +
                "VBS9Ysh2x9KAdnG/AmUGU+Uw/Ms80Xsd3TaZneAOGsGXCrTCtgKQ3vJRgWk5y3irx0J2PAK0jfCMcJG7U3J3Yha5ZTKg18OK" +
                "hvAz9rtuzCY7o9Sr97FMyFg/WIoo/Ew8exFJuDSXNQuvoGtMPZdhoYm/YMppUNVKBuFRV5MiT3gEFSJKUMZ6Fbu7qgRaUaCo" +
                "BuVRKABfwwO22WfLFQbCvuOQx9EqiWgVfipDvqUoXSAbAtAU5GY/ETU95OwDlxcq2bhB9cgGZgx6WPguavEZhSTFuLrCpLuW" +
                "5EOBLwScqzxrtLY5mFRTnuqQw7MAVqeyksdrIppi+DDNKHPNqRg+fiEX+KVPdUxVrhAWNdpFbnXINavJ/fp0r6dG3JI2WRoY" +
                "gcej8UcWEcF9PTy1WOeRQDWy+gwgg7ibHKue8nEWWGqSa3iXBNa6NvU+5ePJmOPCtrRHhGsnxaW9d8EbyFs54QpyZ2k7b6EW" +
                "IaeoIZc93rnGzOBjC5ElsGWVCrfE5HQrkvln2qcuq/fEfmfOP9StkNOE9vewVLlTaEgX8cc0xqBpbCiH3Vmhy6dlHTWphhYd" +
                "tDsuVrJ9qzmWpwqfkaKpyCWfg/xdV9VewWFqzSSd/ioh0JkZWtMyRzRHcFUcSUiX/vpYWembaVhOY3pHkOtW+6hSGQsmNXiM" +
                "NKKOl6hBH4ObxxFzOUyr9pGo7ny8G5AxcJWZn2kgnbig/owfnDm1DqYdpaXKg2WtJ3ULKKlnkmEZK/pfBEo91khsiNqcVLmP" +
                "d2sRYCZZcKsu8kW73BGw8MaCDNbF8nOtUeh+NJeeVGtJPkh638NWsqdk5RCZySMFprSuSNaasdyfUrZBqvSN7Ix/DdZV01ye" +
                "w1VpSaaV1uO1RnbMr1gafFOAgylb+xChIDWgaaVWqQaja+eNptMR/GRCGPc8iYCpS1Rr1nJQurim5fSyjxou5eY5VcaoCBsA" +
                "IwiGhkCCYxuWNJHO1gshCdOF9VVBGIeOq5s9SLBYvBQPn6QglSp7pvBmQ2kQ5fmHwLGqg2kWgIfE4OJQZZCLjXF4kQmEP4Ip" +
                "Z1oBkKonc3t6wsvGEnJxBZppx5sztSS2QkV4zRiZ7TDF4jilSEce0FvAHvnFS6cVw983j7xDx2+9KbIEgnna87ur2ukltQM+" +
                "mRL72OCbd7hP7BpX9YT8xZw6GyVGeF5laZ0CXhGdJDGQtPmIsjyuV+Pq8fj/Bg0UGyIpMDc+RUxTWmFob3Z9hIuSmaCnrrW8"

        private const val CT =
            "VEmLFYIOgfhfTpwtp4VcHHKiOi/9Db1c+oZH9i9xSuLUOdzomqdXgeqj7edyzRmkH+FNQTsBTdCRGChuMzr5snzfBorn35iz" +
                "7sz3NC5ynn0J0dShCnYMK9pvaxz+zzG7V50EdAt4bW6xkJWR9QTD5cl8XjbLPfASP/UBIH04VIui5mDFmJRPRjtKlOPQ/iQb" +
                "fPfw7Po1wo923Q5vI+PxCLWDLBuFhTRiX5EMQLKvFF+4kls0CWVfewntHztjmCKmNE7L1oSmVsU0nkGEO+ynlC66V8oBosU4" +
                "Zxp/QAsV08kClxLYbrFvmz2D3QcOn1FVlCxudGyc9zn7Ly67xSYz/jjOPjtLisq4ZJJG/3S0n660LZB5LGXgOBEb9tP5TL3F" +
                "RK5HP+nB3OEhBNvnpFJ2EbJF0rC0WIS/z+Y8n4fRSnKknXZwtPG6Iks3FnAqBt2+JlNLblWZWuztCmcD2lM9d3ojXwY4bXL3" +
                "9svvwa9SFqSwMie/9h8edCs9KTmMX6rqVIH4BZHD31Pey/zgc8NkY4DGZbPSxu1MiXOA9CIRmRcH6lq5UhLoXarhrI4Y+R2+" +
                "Eq0DajL/xXajy9ICxZMz+OgBZtPtU2UOgBp7vp1Mzpd5+VYpDWEIOFF63HuGxhr/VwFstTaF07JRlwGaooK8iX/pndLv0WrW" +
                "qMafornXwZchrARXCDr7pnlEBW/WlztOPfXf0k3dF55pvpzV2a8rtfqBKepgK8NORvj5q2GCFxJl/v5n8UqD7tzTm2YFDrz5" +
                "3+v0T4Wb7UWKqdxjEB1jZi3dhACJekGnFEu7AsbBbKbLPbHfX7AIozE13Q9LxPmseAQ8/Sn8XURnas6AmPM5bUUOm5caDX2R" +
                "zT3EJMTNePXYhCrXZE9+bsuJxq5YBFKP7Zq/0fj9vFueAVpJva0stGC9gE4yZj7XNq4HHCw9W42mOdpYs4FaVXiTleadKn+W" +
                "xYK9SS+rOrFmIC5UqnEXsPA1LSNv+m1y4VCsEDF/zEjIDife7r18Nl9BAHpz8WEilefKrQKPcovSUB88oEPQhnD/xSom89gO" +
                "X4yA37sSdPI2CY6ki7Ahh9s94Rww9oygtQEWW79XRx3PtJXGM7zsPgD/nwxxzfOsau35rJoYQKpLCXUMvrJ+LY0VzRTbJz2w" +
                "10RDGPvVFKB1TLNIrzDNzMZXTRQ2OfB7LhZeM/+DioGKsxtJ712DhBbMhHkMvSjsBu1DI9Wb06cPBVkGd0aPeBbDlEgHa8MI" +
                "QvFzWncuR+nhzd0j8kGB2idt9SIrnjcDvVFHJsMp0WSpzVkKHOtoFADv45FVmjDbgdmweGl6oLswtoEJTc2oct0v31dRS8Ry" +
                "fUHQ9RET9g7dOrHSgYdEYLJKtK/XSrV0fTqj+q8IBZn2Tp7EvyKkvmFzBfYaoq1Xzl/9lW2G74fzieFvoMhi4x/+MBaPu/O2" +
                "7i3JPlR5GzCJbcvMyXew2BZ1izLg3kPxWMR5LoZsaK6Of/AV8hSfFODbfbk+EqOjJLDGRmLC10rwCJS2uqb8lO7+2cK4hhqD" +
                "xs8zns/NbxWwD5yqmuybmZX7nR5XT1J+fTYUlTcdCLQrzrX0q5z9IgpZaA9IkXvWbuTKxY4OvaXkGtoBXEbhA3NV0RiKaljq" +
                "ipm9NLHlr6munu8mCFCSsn57wOQHgsF3Pbz2AXi5f87IrAEKtF0zO9EkW9+0GYJBFUiwmCk0n9NDoQCOwUkVzU+KOTboRS+p" +
                "LbLdbPcU+j3ZfO70I8yWkMnloc0GH0ZVpVMM0bdVr6cZkVDfrg/Rq2xyHWhy3Fimc6A7PUG4rU5JvyR5P9UWzqoKIksl2yOr" +
                "33vvLKRZhEYj0QC1Ftd63EcZ7+LaEI7/D7Ik9Q+Nqb94or5VHCU87WC+wya08gnwYXyImt7R3RPhlj2496KDbAi0RrfHRdzx" +
                "3QsJrDzIfvdUPfBbJcpQZcOrIYS35vgkR1zULbJT8ilOa8XvqznpBd13oJzBIdDDUMKwy+fgxJ53tMcP6WlyO1A4MV4+C798" +
                "H76LqYX+Qz08eqSuKVcwYlVU0TPmt9J2GrheB+7Zsk8icJGvj9hPV6YsPSLk83oiX13/7fuVyWA="
    }

    object MlDsa87Answers : MlDsaAnswers {
        override fun privateKey(): ByteArray = Base64.getDecoder().decode(SK)

        override fun publicKey(): ByteArray = Base64.getDecoder().decode(PK)

        override fun deterministicSignature(): ByteArray = Base64.getDecoder().decode(DETERMINISTIC)

        override val hedgedSha256: ByteArray get() = hexBytes("df355c82536a757d4640d4e28011d82be715fd98cd38ef48423789f98e542a3d")

        private const val SK =
            "XYKRZ9LYS3xp4jzow/Ywh7OiF0lG3DNrVkT10DPnj972D3R7Y5eTKhp7nST/yTyxBHSoSAz3LoPbdnqGrgbfuW1YU1nIvgec" +
                "rUSiHxr78zqYsU5wjalixN32pi7QJl7Izu3/v/YQNyXD5JdL47ZaODdT2XsO/ByGBUxLhkKotWnJiCihmGwigJAYSRATFQkA" +
                "RxAboGiMRhHjwigTkyhTgG3jknBCkgGYhoDBxGxTKAgIOSxhkEyYRAbThFDJGCgLGQHJiEgkAykKhEAMpYwBpkncIBKYGCJE" +
                "hEihEGGiBoGKBmIiAzLZQERkFgwQl0BkQICcKAJQJkwSBEjaSIUKIY7bIgzUxg0kESYYlSSTNHGTOHEApGwcwGEUAG4KKEUE" +
                "kESBwonBMHIkM2XjiIQDkmVQwjEbAhDbSCRTJIWZBA2MkkQSiQUbxI3IsozByEUAEU2JEEoIJWQLNwICFiICMIiCRirEIgoK" +
                "tgWQogDKhEiIhigZlkkUx0kTJQigFmyDJmobCA2bpDGUEIIQMGpQppHKRBLcKIlAsACjQhEctiiZRDALhRBBFiGSqEULJI4R" +
                "BkChAGKLEGBksm1gBgIaoCHaRFIah2wcQyUUiEygkGjhFASIBoRAtojBQgFahGwARCUMQ4QjAizaghGAhBDRhm0MFUKbiIzB" +
                "qIjbKIkKoDGDCBJYMlIIRkacSAARNIrAlkDEJCnSECohMnGLICYCSEUhlA2SKASRmBDgFpAgwyRBRggYOEkbkZECRkxERibR" +
                "yAEkNwYIxTBiwEETJhBBIG7gmAlkGE4kRlEihQ3kEGVSkoXEqIhYFHEKBiZLRokROWEUhwXDQkwSRkWbIoEhRgwMtAgTkUBS" +
                "iGycMDCKIIwiiJAYokQSF4zgQiJQSBKhQGUIA46AsEzBlDDBIoxDmJCUSHGKNEUjgGUciG1kqDEAo1BJsFFLNEUQFyJIiATJ" +
                "JnDURFLcAiRAgknjFiYQJnIBIUZbgC3DuHASQ4QMsJECQSqEhgUaCCSkuHCLMizCRFLgFo0jIg6RtmkjMmQYKIGapA0RCA0C" +
                "NJFhkCDAtpEgFG5COCIMCIkKgw1YAjDKtGljomUDyUQJE4ogR4jgJApTQg4JOAKRKIlaAoVKQAQJEW5DsIESgnCjRoAKEGZY" +
                "GG4iAyDjwnEZswUBsHBCFEyENIpgBCYMswQaAyQKIGZhtFFLsGUAFg4JlkwaGUACgyDjCI5QNoYRgQ2TpkAAg0nYJAlLOCqL" +
                "FEocMEFDEFAMAzBUEpFEBiQDQ0hZyIgkg2wCmWSctAkcuAggAhKRkglaqGVjQBBcJiXMhiFJyE2RgAgQxjBMoohSwGmUxGEB" +
                "EBJTQIKSSIYaGWWhODHLyBDCpmDJlkQIpmREGJEaMBIcBEDStBFTMGUMFmKJQoXBAA1gMC7DGJAKBZCQoJEJJgoAh0xcFm5E" +
                "FGSaEGohllGZuE1SNEBZsm3kMm7DyCzBhIHbhCFBMiSbNHDYtC0cBk6itiHBOHIbFYWYkE0QwWmEAmjaBI6htjDYkijgtiVD" +
                "QIkCAkokR0HDEmBhMhEKEQlMNEIgOCFRtiyBxEgRSI0cFYVMqBEJokVbMmZEkEhRFJLaAiKSMjCgJi1ZEpCcImKEQCHCBIQY" +
                "ECkiAIqKxEUho0jkNoTiQorgwCwglU0jIgBglDAUEVARuGCgBIgEOAIaKWbEQmEAIC7RxA3bREhcNIQcg1DKJEoSJi2htmnj" +
                "BlKDBABZRIYhR4UiuEEZkmSiSBDCBgAYp4CSGARJqATgsoWIxk0ZFAQcIwgZBGUJSTDbFFARESFCxihJtkDMskHDAmkMhZGk" +
                "loVklIDahC0KIYDDNiHYQCVItCgBN2nbhGAhJZAYMEAIhFBUFoVKIEmIpgSjsnBEiCGRQIIkmUQYgnAJE2LbNCFJxA1glAAS" +
                "ki1QSA0iEpIDsWmYAIDEGClaFEJjEnASkElYsIgchHGLkAmYlgnjuI1kJEgAFIrUCEXixCATmGAiMBAkKWTghgwBMwYcCG0D" +
                "NZIIg3BEhI2jEAobJCRAiG0bsgUaMGaZSCjIwlEEBYAUFChkBAaSQmmawixLknFRNFEZwGAbQIX/jsJ8s5GmYXA3eVN164F7" +
                "O+5PpQdemgnVICSn+vYqE81iCIV2FWK7wrGHU3Och2CljqdjwZAqHgeenpt4PjAHUvbMaDWwFam7WbJDzZwdtgXRWRVY9sOF" +
                "19VO1wEiQXQgGUR3yn5Xj/XBq/j74N66B5tXWnEJvvOyxlCETHJDmM9vry5U4YBdkXpUsVn+13RI2E8A5qefYBB6FoyPx02R" +
                "X0MGroo8/WDi1+z6LYYr1kAyfwew4hh5oE16KupaujEAAJuql5ANNE6EKz2P8duGd+ZvhS0iRnKgBy44ZVt/ZkpEG3psJF3I" +
                "nL9Lwhh/J+Jvg8BezLX3qsjsXa5uwlO1cQ6swWdTqswqqKKFYCI0hI9lbPkzCjOghxIR5544F/q19VcYmAquSaIvBL2DdTGt" +
                "Ekr5b3Z6O0tc1l25ZyWkc2gO9+LEF/1bqUN0kpMgKHxqJELkzO9PDE4M6QSg0/D/Ez2EPqiDpkGhHoM8LzbAOt+78tBm2uDe" +
                "zk963H0dNZCdPlGDcqYUfCx+X1kGWzjCkPRDSRci4nBuIYwIjqzhyAxsylEmEqHlzZBLrKQU8fcMHja9q7wQ9OF2EbN8N/jO" +
                "68+RAXxtezInlHkwXFszMRRLVSUhJzgIXmOvJoVTFPTFOlB+SKmopdS9bvAZN6IJCCt/TJmBfjdpC7K3JjFLuOJFkGRdcWaj" +
                "O29WL/z4+iCjFnspssNL1a63tadIL7yeMO5oHBV31mr4QLgKp/fAXmQS/lT4+MWHGWS4tnQa5aLo+AgYadYrbNOE6QvoiUwp" +
                "fZzzhMJEzjKAgv+4LQ7W6VVAdcHC6trNFHOmwlyEacAIQftZ6SM5Aa+Pz/xhZwF/oq7Iu66qIEJVz37/pb6JiRwazwu43L0N" +
                "jASixcZQFVkbOhAn+m6QElOHVgMoKxCCLCPXut/51lUX76pyf6aV91z5WRtVty9YCxQ69caiO9O3x9w3J+noy727jbdRAyw4" +
                "JLB5bpRhRdEDkHNIUJ/mA4ZIBRsbqZ+jUINIykbkALr7t4LCAViHoCHe5GfnIfbeRmGglOsmibBHYvH9OuQWkgQtr2I1kv+7" +
                "AviJh/YKQOe1gjJxvfQj4m728LNVjb/FazJ1Lr4ydCVD1bRkHR0mcYmnzG/l4A/SiYloYG2AqN4RFl3hWUN2y0ZTdguvNKAR" +
                "97op2nC9p9yCn5Os6bJkDtDqUaBEakXT1vqeK97QKtCfFou8UGLxXhQhh12PD3B+zMl9Gf2Yi1MTNDNgshHsaT9LtM1kve6U" +
                "9Eofz5ql8bsdngzP/vTGNsJkPANuhzyU3YB3h0FpxjY0Ma2mS+AQq4VjZ51C5SP2WyhiZR72dNMoKG9tq+0G0gYtafgABwmx" +
                "Ge299/DLyfCIKC5IQeENs9ZMqgey2ss7OG5l+xHwlcNYHvH+emb9GMJlFQChlNnJeUpG8bTdMxFqm6C7rCMfH8DLay/rAnrQ" +
                "0oyJbxKXQVOBIElRHfpMH+8esN1ByXfy88HFnYfACznthRwDPugbi/dNEyUMPNdKkKq0OaxlKjTXOUGX2GiQJmpmqhl3mTGj" +
                "Ul/cpc4l3y9WJ7p4X8GtIbTbLER+wbECN5YEOl/p8KpjK91kor5wK85mVpt6UvIm0WyY4wbHXls9OMRCjpp9VnkaX35vTSeT" +
                "vURW+8oIooZQJkHODs0rsyfoJernw9M2XK/iS91UeHgqRmRf6svg8F+eKAlk8abNyqkuE48gTbT4nh1B7thmklLoxhtTlrac" +
                "u7S3pAfwXFg2wf63d6UvGNlhgk4eJZxjZk58eYELXAY66DgL/WbuOJ06G8W9CgJgedvK3RQdCxQ3BUjeL+NlSgiwb+zgOmde" +
                "++t14BdYCeMZXBiEKvoA4E+1LppcSIfrJPjtawgxQ49bADBtZvQcj5XCPZOUGYwJLvVlenjwgCbVpJ0GQiOVWvpsg4KGuXDA" +
                "0t1kSFzFMw82sRjSmikADh6bI6bAGWE11hkh1hDjYcF7RoxmXgKDC8bIts6dKx68rnYdgXlZCr0qjFzg2WKjfufFP2a0s3x0" +
                "lu8nmSpEz5eDvPk8PxuB+UdvJ0fCrfkezoD/HzsK79FwnA1pNOgkWT3Z5byDCL1zMDkRZ9t4fhYffVZYmgpYeTGdYdAoVD4M" +
                "84+OkThS+RAXXeLX8zN3EnwvWpmzCknGWtdPjOalJ5uIjOagREEn2tVxuRcW7kfKErk4i6n8htFevKx0gJxWX7GIoN4iFaAs" +
                "VsFY4w/BWev3gbp0m7TK5O5lT+iryLUpdg3AV6e7g1VBDQPP4jMprgWQwL6On8uSrwjHwus+SqSFef0e1zhvlb3nQ3ThIaok" +
                "44J5NHW5u8amP8nG7TDXnPA2dgP8xaP3CHDdv5w9KnQBs3Ibw3IFdyCLXeLJsaoa8Ql6Co12efDe2Ds7m4cITW4QqAJ8uveb" +
                "8S5FGd4Uk7On/xW5mmwAzwxgmH63RGEKb1JNLUsql0zuatr1EVydSKzsFfQ30A/I4Bcwa2slCRS0F/dIAdF13yiTdt13lD3m" +
                "4heslQMKBVyEjQCzLEoxGc9t2joKen68h0qfBt3I502luZsbnbiyMZbk4YslcmcISXMNRmYwJ3Mc0x+S7n25G//0WvK7PdOY" +
                "mJ8QZBbrmjmXqnWau9U7D02XJhfidAAkJCWQK0lTEhzNwSe5EryfZUnsHOWdJ8Oux1rSvEH9/czTDGsUXGODEwYnnkFynmrV" +
                "5oLQlq9uWCFYJ3Q70zkWWQu53fjt6iAHTSkdcVaEx3bqIOzKQf3X+9s1EOdqiM225FQwZYrBET1n01/Jus83SV7VxRnRb10b" +
                "90naxFp1NL6npAQIefb/PlHTB3z6aSQBY8KKUawr2twMsoSXai4JWXXrCSnARjROcSgG0Pej3y0MuuEjeUwuPdySDesLNd+M" +
                "d6iPReNER37y0g0lInGRe7wYx6KyUkGljmhNR5s/E3E6Br74pmWQZWpEmOso3i6UVvF/PO1+FNltHaAE8qgiax8ZTzSbiQW0" +
                "K0vifBInC/tqJHf0SzNUdzISqnDjU31m//Be8yC/SzLVpyz5R4XOTh3wv2zB+wz33we2G+3TDVvb23A+m6u+VkhzEU/F9UKt" +
                "+9LNS9kKUQKEzmqPFzWNt5UGrxKQw+Avsv33xGtDRw+xAG44b0rK1F70f6qECTvvQoVtIzvNnvJ9D7tTmTiVUEG4r6oxaDop" +
                "Hl19RJtYfTrJwsh9J9evBNW+29UPz3RvnCRSPADWkGghZRoBI+i0jLYaMTRTmhY1m3BktoQNAu1EOcQuqvaJUUA+v5zPQv96" +
                "aytqUlUz1PmGkVljDdLp1UfHB/W1pWrS+4K+Qw8NAnU3ql+DelEZSF74IaN+HflOHGw1TZlviPJ3MELJ3Zn9Yoygt3GCYtIF" +
                "Wby0tb2S8jkhrsXbusXFd9iklCjlf3USHG10SD2OEm6tZx8kiP4zHE/2HlxaKRYdCuFC93ccNEK+WOJlZj2rdHTRLmr/bhuq" +
                "ySb4GGHQluWHxkAbTD9DhB7WpDEdVhBhqj1gglRA7Ul6+a1rkb1yCOGMTe6dOMUsCdYEbgH8tUKq8Wn87d+zbbipYafMxqpS" +
                "vKPpA6i2Qfy9X8a3qqr7Km8R2XjEhonZycvFTbTDztvCTgK/SuJi2JybsH56kTVfVqZ2ZIuMNFcqbMg3+B7FiAGY9/ws+ZXi" +
                "Ej6eL+dR9ckYtoXZEaeBhuWaO5o2GDW1Cy30vUpxYNyk2RrFWaruEu5u/9eLwdLdJT02ig7suPPNLOeLjH0cKWf/nWhErEgH" +
                "4DZrnJer4nA9h0r/uXGc1RsDCEfGulZUeA/4ORcfhsIUEpgHEpKK0BFZJh+2fnVqlgD0WY8NZVyD8tbeWSdG45Yjy4sZzsfl" +
                "o9xkDbeRr9/VmRj1idL0mynIQ7SzjJCFd5Plb+zS3ipoFjRQpp7SV9h/239Co3Lupue33JgJJrO65aIGdHsy1KrawiHhBDK2" +
                "xiRCk9c2PeSFHdY4ffV3Plm+cyVrkxQYhVWTbOLTBX1rFTqED94YoSvhFd6qmBAG7U83Wo+4jW+KuNZ9IPvO36gxF7Z3AlXm" +
                "L+Ci8uiCBCXfMYQSZv8c793oydgxoTGma4TjFt4Oe5XdPeE0jeLvFftfEaijj42EZ/K7gBVR3uQrYMdjDBTB5+H/BW5GAfcs" +
                "vlWIsZyihm+vcBLkB3fJtzLkH8JQYP3lFzlanA4NSb45Qy4BFFRumyIFvA5DrcYUGO/9nR59EmJC4AROFBP2KjU5bpOq4kVv" +
                "eScRPIJ0ieRgcq4aWnT8rv1JfridQwSQ2xbqvl7UpVSDRWzCGlXD1RVDDSJ15yVuAo5VILuyN5arECiiyaBNtKOqjQmoq4QY" +
                "VGPkwT9UQDuEvd5UhQIW/MIJZmYRgsCwWlhN4dkFq2NBCSOeG7hrKLXVlJBvI7G8dcJKacv6IbjX9NcvhYebaWV4V2Qvgw5C"

        private const val PK =
            "XYKRZ9LYS3xp4jzow/Ywh7OiF0lG3DNrVkT10DPnj95+3VJjnFeuxl8LRfsOdpEPnuo1aiXx3OJ/ZURw3u9zQmnK3imILF8E" +
                "rQSlP9pyo+LG7LDYwsG1JnaNa5vK2HjQfgsTqRqyX+yVnXBjP9Dy8vaILT42kDVZB8bErviDCJ5XGaIncM1z603khsT/db+A" +
                "nDwT/0lzxGH/RfjVYIzEbqb/7vpJatkiiAVANFSj+eAMfi8RfhUG1yqp19M5Du5bLnNYkUjGbkhEI84elV0+AifvRdYkBWTu" +
                "YW/jXaZBYtr668mUFbLvB1VpiQeR9n9wnURI8eEh+jx/FEr+gnVRFgnVTYFzIA5TCoS8aVtZuK0jAddPQSt51vhYHhEN9Ybs" +
                "ryH16xMcPdYyooAsxQlWxS4JrzZ/XZDkLd5xllaQI19EhzygAoFo/jEUa/dxAi9taHNNUs3dxeV6zJLCy298oHown3v6SvFH" +
                "q5AiSIW1NluDtRxL+2HnHPBzHF9rYNTkrtvPZvenmEb+dpUJGAM4gjCQZST8m6CcGi4tlMbeD6JCyhoY0NOzp1vbrVNbsZSO" +
                "AgzI0aJsu9hy7n3lYkFtlJc87d3H/YyfWfMZaLH9D6pmRPZQ2kdlYPrqv16RE4j2QeAxIJ4cI3E57R7zdUTbniT77QBPZIl3" +
                "4B6Yd0KzutHs6GyjAKbeeIlgpOPfVEvTV2q5b92ojK11bWkAnYZeWGCi3YoBA98NZlUI6S2Mo0aV29HaggftPFR979sTCSDm" +
                "2up8KLPhDw9j902p9FcjBo9mflg5vZA3I+S14od1PHLNEvACcSYhiyYySHQbQ6685DUGgx3D35kutBaEcqFXvFv+ldKbhbYa" +
                "6Y38kAM5V0nImeZoz8isVncKzEvWgwcfbpHYcNhtcM2PL7Pu189/IrpQRQriZbpvceFibrV9UZAty2sGqar15ElpAsh+qF1W" +
                "E1pd4Paw5UDMwTkYbSYEUEsCrSlFf7wJk+sJ3NTuaYNuFQTZYLlFBSfCftMt84g5Uyjlot29CW7b3BSvxLHnRKf7D5iW6utJ" +
                "bLM02jHpc3euDC10jgHqW/HMm2jr2rSXSBfcVUb2WbvlA/LrEfxUOXmF2VMuKgFcZdPkYDbiDRhyizQyz2tRunfqz3FDizFX" +
                "HeYrGM9gDNtF5H+wRrklrCujTC6zd2VbKUl4qwJr20k/jw8xvwCkeshgSzRscYU9ViTMGV9wKywlGO8rjflcuwggakUvrWyi" +
                "NkqLiAdm9Zo1Dwclx/uqB3FlbOfJKqZ7/VmY0Y4KwD7HMpZBHb96Lq44XUPe0mRHNXwVAr/mMbF+Z+JP1nslIt3lSJM//vu8" +
                "kL0ULd+/Ka2DAmwqNeIets0SnBhWc+kOTWy+Mc9x8I/cmuWh+GN6wiiHkP2vycVBoyJPgGnMGsI6NcjWsI5JFCxhJnmQKArw" +
                "0EqW1bDhKX70Run4pliy9pobIvyFUYVUqPXrlWsmOvv5gd175bE8t4w7bwIoKMXghGHciNN+oCwpB8igQ1HUfJq8M74ohiQ1" +
                "A/uGcap2MdkV2n+gPVjVRPO45Fwd05uEVqLw6whCdNXlbMmJEdevehd641g5dueDfaLSf53JTE5g54swxfyoEx2p65DKA99A" +
                "7D3kcN9guI6WIRH1E4agxZYJ3TyPVv6ZyGkCE5HV2HJRDC4hp+s2pA2kTwa5pSciI2prjX3+KtGw7izssChonlNhbWXd8Dw7" +
                "a7+B+BzDVO/gSNREL+S6UbDYvZk7xzKxZn9A9cS++CDIxu3WzxhmLiy4UzBy+dB9TIkEcm/76d9hh0fbpgFagwJepzXh2ySm" +
                "5D/LxJJrsxyvJlPVp/+P6JkixvakkDvXERAvnrbiQTWuusGNuMoVIbPK7kJXCgdptvH0M4gs762/cWKGISx5xiw4on3a9AFm" +
                "CT8s9oot5Z8+tKt10/OQ+qte1Dc0fzxrPXWcb9ebl0bzNrtL+Xo7CQjOFcskNIJkBLxNLxq9h5d9D7eyaqM8Ij9NTOCJ4++w" +
                "hqXFXo7eV+H5tsNwyCD9TG+IdIufcECJ60p5++GmXaBnbaHrivy6FKrJ74LxIcqspZi3llW6k9LXBciABk4HFA7Gt3XG/qlt" +
                "kYEhjU+lLegk4vL5r3xsABqgLl6HZb50gUUlRiaT5SHBnXB7eQWKlsC6zhZl4D7/KMTcZ8+Owkwtz7CEoEea2R9PPuIIPhrE" +
                "ALsltf/UO584IjD+UCT/iPTMogunFCHmvjjlEfpk3CnDAh9ihBoBu32YQ/hrH9X2wbzmielKHA5u9UVn9WBhFTsp8Hfs2uOh" +
                "fUGo4+hHxkWJHlbRNO3NEibiYYiiBW91q8kPaiIEjSTrlmxZn8rgXwwkAEqvQWLkUHhncIctIBT5eDNblAyQPA6ro4yuxd2S" +
                "6x5MrbP0Fs3c8wZyP6EfFI2FQgdKTdxL2wppZj5nkaBHL/16YXzuxRVZBQPbovOnq057ApgGtwof01j41gnAe3busD2wvZxK" +
                "FUn1+/Cv4CnoX+o6JBXO9TKLiKC6NIPYOyqik5WGLyWZe/Qp7WhAkD6gQtXEnuV9dlQRpG8rlG12BtFsWTcUyoTPmwia4G2r" +
                "wPJ5R8WhCz2uCRfOK6h6FH/zuuyIXp1jfO/kL0bKO2SNqxqSlFY+F7lDpPHvvssXhPiVxBxvx3assWVEIBiM3lxvy0+t+LV9" +
                "AJy4RAnBxhJJNFwqcQXZdETORGdFrGWwBh26sd69SUMPaKSv4Seq/BVV3ZrpGUZEhAgsWCmH1cNyys1GhaLSivU1SH5UzovA" +
                "uXt3qVNMYJnfY4LA4Dgn85uhvJBepUtVGxuWZPSbPCNkozKZ22hZxbEFW92TMJPF4w8a1EWPIj3OWMJDkjSp3H4TG1Z50suZ" +
                "QCzz8DNGIc7+u59Ep31vi1s6MyLXVyLX2A2Itl/+irFXUH+wRwKtUYGHecV0ErK0QtNrMds+d2g1VRGwg4dHk4/WfGc14527" +
                "vRU04cF5+USkv82yt5vHZUWr/cO/n6qJ0Bx8sg3+PgXF/sx7GqkkBpx0vblo5Z85KBLySEoWI8ppHT31hZgaWDbtPxnUzsTA" +
                "uksf+KHL4jpFZKtV+joxa2HYenbeJZ1XR5s16ZXe6K/Wd1pzfkoLSAUKkklRCi4WEHPLmPvkLAzgw0hqPxCdB9qenImQLuJA" +
                "dNpVpzarFdYLjU49XI2e9RHAmAPi2497Wu+AqGwDcMMtb8JdFpIRsXzYpnBLuhI2rEYgfdMHYjPNjngOFSxCcKg/ow8gHR3i" +
                "bb6zIys7EivHHPG83J2/difQJrdzjteV/ou+Ap9ipmTFbAzl+KWhn18+MoJmCCXm+zB72xG+3oZjkYIyILVDhTTzzjxMXw9O" +
                "+8E9LT+Z/7wKI9c6mSYpRZFxIcBJh0zmT3VVDJ/FRB1g4BbkPCzxMhxTBkkBlMkDGnuhxLLmYzuclx1Rv1qL+Cr8UijwpcWH"

        private const val DETERMINISTIC =
            "QdOi1jYUI/GPBP93ykoZytCunl/wCEGrk6FrG+ZY0r+lhW1sOfxblLqpnZmmoX7tru/h+l7Ob5wg2XbvkxROKHE+eg6Zzk5z" +
                "4B4QtyaCDqTJRcC7s/7pV+MRw9d4FE1Qne/Rax8GSA+A9euGUOOmsAcmOFQRIH94LUGPPf31aeLerre250t9vwutSJ3qmfB9" +
                "ZMNXPZIbU04HcYYd7hVnNMdKkgUeYeLGG0BVImgpB0YoyjwYGgk4bRA8S/S+9BqUW/3SUFcYGjJ/vrG69oqJDBcZtjg2Fds6" +
                "ktkG/7w2qgNsVxqpfb2Ghoc3jLAKwkA3ol7p9Km4VWpv+/jLd4Okvydkp55L5SBogHCugVaEoc6BwSDjppO62Qf7GCecrEZs" +
                "xHaZI4i+Eq+zn7eKgZYxzCLZ+shUZmMk6qDAZtv3PNzjX74UjrXFCfeOZbTgpcXtvPI0zALbkSTcF+vQnP8y1DTO6H0atjzR" +
                "QVtfXN5G6+JXWWUyKfrurk6V1+6OMz+S+rl2X+j0K1ZGAtjoU+yDQg9o3g05a/o7qNEPglXFVpiTWQXKJ8CcT6tPIdOF4Rcj" +
                "om5GC8NCQyb/eUYruNgjV1+FO2HhTJOUxcyoF7J4/kyS65iT6j85Xx60PVb9E0ie3+Nakk3OaAKtkC1FxKtJz0gBioV4w0w6" +
                "bJPizaXFGPaJPhdTWl1fcsLK0sOJTbebU8YL3+zJDA5EwvusrSn8yaRIUvjNVu45U7gIM2p2PFk1mf83kJNfCKTD/Y0Xn8Fx" +
                "3C8/PHbbQPEVFIIpvyjSrbVtQ+fuKN1lybDzSWZtQTttz/DdxxtBjiWVL8YL+raRc0Gl+RizmwFWB8obb+7k9Fj35BnA3w3X" +
                "musNGFm+70p1rBWj7C9T8OQyuUOXyGRIh93nd/0ftjDdPyNTEeJFUkvt490RSIJLzXES0p59GH6uuA0qDHlS2MjulxUzPQ/5" +
                "uwAcWoG1JyFcBlkLtw2/NgceuyEbeAAGOlYBWMroyshHgANausHrgFslyc1LpozKkOIOrj6jtQ98R08ot3jM7BARJ4/yFuRR" +
                "TAP4aBzgg3yucPtBFroYMbJEA2PlAkT2Abr9nLoj3nYqAKJ1FeOenlzrQHHqmBRH3gmjw51Tbjd3bwtyOiizBkB11WTbklp1" +
                "JCScRutMYOQ4H32EgRIlz5WDIa+R+OsqFLzOtAxTNozvCH1eQqG6Ua7phS7QT56D6p4RLvp6i2sr5ahEW4OImYmqAILqiRoj" +
                "oqEG0BUFhtPXOL//kLmCjg0OiR81TxGq5hDLuLKRRZbedPyFjCFlbZt2+AGhh6PTr+dgxcF/ZSU5xRyQAeHbFKZiR8+SI/Mo" +
                "7tGjetisvH2WLVfG2AwGXduxFpTtsA1uybGI3XaZHOj+TmbiKs+A5jiY0DpMCYIEfMyaFgxZJlNbQIPElN4rKHMRK2qeSI//" +
                "euG3gntiGfDSV2wa24K3iKcE9GnOakdmSUOlacAAVpO+yB+ilCZQHLBt6Z86YjWzg02XG7MXSisMg+aa+D9GMdKAwd7bNolI" +
                "f5NTflBY23IwxQ0uH/aXRSnZKtkU7r/OWJVLOdsMTfGMkuJabMIHP8MzkIlVKTXnhDllORrj7QGd94E0oPt6wk49fkX+v0Hu" +
                "VvPZVNO/uPwe44I5lHxCuuQxbJjtFiACtPfCrfu8ggTIcJjVtUcSjTXOKjVlvUElGOXgkb+kAuJLq6zvHppdAJenHmTiIevd" +
                "eu0CzbXbG2ibh1jfft/lBbmcxMzFPNOAh9NUWNKs8JltwiQmk8a3VI/ieO0ilRGk51qZxA7m4KLzJTTZ4V8RM3/uoTipxqbO" +
                "I4OiCSJ+nxbvv4AI2K367G93JTrUDwUN+7q8josJhAv/a0TcTOxbtN7DR2gDn/l3JeOR2IfvO2oflqLfKF5imixMBfCRu4bE" +
                "et+wntGJ5wRdNZ9dFLiNZyE8crsepNAAz+Ek9Y+JGDq2Ja6RvhxE2QcGTtElS0tYTvZt2bOwstSsf8FhkyCEwV1Ee6RuIX00" +
                "OYhoTpYDqFbRQW/DVdsljB0Ubx7gXvW3nh9Dw+a0A3k/eCboPPP0VZwlYnt0dsMrAb1R0HLJR/C/wntvshT7296slfVs2eBY" +
                "NtKFNMpfWriNFMJCO9USebB10EKfbNlAAEh67wUgK/pJ5qhumV/l7rQq05O+zFVCdhmAoFlSYIjdEgrC+gIItvJeoG5jZpvf" +
                "ILYR7G5ieLGwbaM2x3FYtjeFR6QvFW8S1oUNFktlaFGNWy0AhgKie3JaF2519crhb8zCgVac+W8vbRdheH0XJKNM/TxsdL2J" +
                "GR2tzrOjb+ua2W1WTw05uD6V7oXZiovdBellPq0b8JzmaDbuMlpfmT7S6Ui4C+pq+jmpHywOQlZIvRbIjgQfO5Yeey4hUfT5" +
                "R+0fTLtti8GULmmJTkRw1Nvu5VoZSMtxaIjwCO0FNe5YBOR5AZyDHlHOHmd2ZtUPfRcue/GvWNQnd2Yg+kO1ul/opEs+36pp" +
                "6B3xP2Z5UEc22ARxsPE08coL2R5VtnxxukS/nuiSJiQbxOVtp2x9n4g26c8tx9W0dYZYlSM3+mDGO6d7EaNmWD44tZJs8ctI" +
                "aKTfEpWsZIPlp4qNDnDaZTP3OD8yIE7E6dFdNnYLNkGOTLADANQpvoZ+ojITWrtA6sjT7xX2UxevMqyP5XPhy7kv636gKeP6" +
                "ijhk4VPx2QfjMRors1k169gDa2fkNChVwzAt3q6cxl/sHqNMw1/+OVQbEm97oRX6T5AhRpQ787cM4jJfKSum+4zVQSxjresI" +
                "mnDkWc8aPw2uSt2xhHCOAZ+LVuOfuBDAYNelvOgK1SvPKZvqgE4dPfoIZlf3eY+lrEQ6stlGl1uXcEH3gZBV+HbgH92AXEP5" +
                "dWRvjKPEn72afiPiaZXpLSsmuebCn9piA0Uz/KMdwj4raQjR++lCUIaYjaZ2+K4mXPhgu3pcKoXMNa5O1F8j6FTSjgT4HcN1" +
                "CDggNufBrwshKK9csR+7W93Ayi2gyWTCqZLVTY0v/XTLh0aJomMonQsPERKpI6GkUKwUP1Y/YdKOJUdN9l5B6n7lLKrtNUJG" +
                "90/17cEygq+1vC9l4huNQ/KDBf2OMUpPZq104nk4BIsqRfBCNXPtt4WaQf3jRfNHrFfmWOTyRuVeuYIJVToRH4aLuDkoKixt" +
                "sBV7sIY3MRSi2klJV7ZvcfmZulpyvA3RJZ7YZWfZGIP2ZDw5OHyru/9yq1CKm5PgxDDGCTIpqbwbvIJoa+pi19tkDJTpd5EB" +
                "vfEBUEWCSyE/35Uc12F08zgsvWcx4aEuJKqgTrwN2TJH8Z9e4rNuCGQY36ii2+cBz/cylcmGPUoh4a/yeH672xfj04EzRuWU" +
                "Z6BsCHXL1H9wkLahUZlquWhXb51nG0ky9iWVMbjSPEKXLeiLbFiTJp8ktet4a3N2dp+8F4Z1VgOHPEm2YTblUvF61DYOdmCW" +
                "nn3kx65YcIETlkXvR+9s3gtneBHsHzeDV6z5pAdFT9ZEVOxrR3A07XrXf7rl5N0pCGvevYUywZtPtZcV3rb5gMg8Un5pLp0d" +
                "C5i4FwyPYMwE4RYaOPO1B7kylzNQ8hiJmGQVOPtXBrs8qq58bQE9azcVsKy4h1srOvYTJa4cLO9s1GWF9nyrkCH+noub7bNp" +
                "6Sir9/lWtHeTHg0mF8KAEb08/LVja1a0WuZIGp7gQfZt3FJvjGMh6ipKtHpDl1Xan4cWRWy27gsWoxvX2BwFmbBuDGscbrFm" +
                "dfQiEeis04o27cTAz4zVKiBdpO/wNnv5x+BoRFEB4Wse4p7lUBPzZ8626m5P1Kv22DdEXFWiRc7vvusIMK61kpWqAY2m7uje" +
                "ZRD0dUFPTQla9fi4fbYtmS5oWQs20Bpbq6fUZBSkY08tFjRdgsruiP5oWApL/JoyMKWJRmOvdcF8IIedabGX8tR6u14Q+Wya" +
                "UHKB0E4mywj51Ar21zwR99/pPe2EEm8syar2ODjrFjqSQlJaOXy/Dl36Eyrs7hWMCNLQAuv08rO0+yTZvNknYbAQvzqK8XCr" +
                "6mYRv0duSak8wfE6nmdliuWavMFij/ngm9v/OreAFjlRfhQft2IiYpYrVjVcR4WtMX54gf0EZT/sbsBMA+zMkRNfqoF/MG45" +
                "wg8AA3qpFtYNagw1q6fCbvZ8WbQ3JjzeTDx+L5GX8pBxy3OiJJJLr6GxHQgWCUVgEQ9FBK4cKfPrBRYOOUXMi6piK6OMOFdv" +
                "Q5zO28kI2g5Zvp+4l49hqi7DbrGM3NFaxa61xgZ78qWil21KW6hVvu/GlS0wQOGfsgN+qhXjYXVeEwna8fH/a/jr6fgnnTFU" +
                "mZPaVbNfyMDPN374zOg9w+f9gbsJoMWDxxmzR0GE8HRWfQ850Zg5jzofXTyedekkdrccTh/kKNyAA3vJr4IuYK/nd9F7G8c8" +
                "aknDEmS+U1GJ3AjZq5N+/5rUM0wSWOtBt+1yxdyRo1eYdYf6U6vxKoyTKwOQwdwODZTVpsz8f2wanRFiw1siqz9rA9dg526d" +
                "ffLsja1P9BA9ohtfx7pCuL7it5ZPKTRgCWQIELzUO0nUvhmDkH1nMHTbAELHhiKBGWpHo5skx6gWqRHRruOvsMl4sCNCqxmx" +
                "KD08d/5rS589sRoOBf8zeREN3ChCWOYh7LHKmzvT6g8K4trAx1etrOzZkYiOAWzSmVf7t0spPQUS6Wk9uRctOKD8h9NrgSiO" +
                "roXmxEUohhszuabF3/8iYljXyKtIOgZ0kkkxrW/ubPai8q05JlMx7/tDHVo2UBsuq5FBlkFSQncIwHXbpKpENs834ujLt0BC" +
                "y5MsR6j6kWqcJ6kzSz0Cit6PUXr6N/sgjhLlZ0LeRS4vLjo6tecS342qAS779vDJauoSWHt2tRiSs/dbmgHMwVJCKBOvLHNE" +
                "UzBU0cLVLh/8q1qHW7NTpuUJqduYEb4Ri4M5zeJ8+EV2wy5XyRGaGsDmUQSy9daNeMmjS26ob8159sLR/tk/2bRFOzzKrI3y" +
                "3urm+UqERaEfYPNDaMK6ei3mfAlLQKwSSQO26oZlz/9yT3CFRDhjiyl85996LBZYXBJ6kq/LHqpKYyWlZFE31rNBvMRkpH5Y" +
                "ykPbkO6RoSBZfHYnMIXA1Kg/fuHR3ZgBn7N0f9vBeGeC3CS86P3VIVYBvuiB/8Url3wFZrGf/05lXoBGU0gFTkElnu96+to7" +
                "/eBAArxPBH3ve8ma6Hj558j4WGI4t3BMmtEDD5vf90RbjE20Peg98WXkrKR2vrFO0clpMSCcz5KeY3qCBZc+CKuLGADea29k" +
                "qn/DcFG0jQWyNWxPrg34O6WPvfl4tpvdqLjQRkaQftkADAYSCdJ1/eddquvJqU1XJrMuVnHV7FSADk7gZRZFuNLvADzyyS/T" +
                "6UeP4j8UB2hHNipkOVYQ1lPr53Xe9nO1HJw9C/OFwU9UxocKjP14gKs0cng6xn4yJZPwvgfX2oWsgmCBq5O+o2grIWXxOVM+" +
                "i3iXK48AQAnrrGIrG7LuJ4RP4RrGkfsqMNlrvKnFCUhMDfzrao5iMsEWR1kAF0TJcckoA2drwcM/x4Yp423rboSWniDmmdZ6" +
                "8BzqW8gGNkFqUjPTyOHz5HrAupq/a5XsaoaxRJD4InM2jempxWdtpsy1CztvuGa6OP+22KzvVCBvPooGwUWImpoFgYY4vdF2" +
                "TFFt4c6c9iHB9ANc4q68MMwEfXgWyO6ZUR715GT0mZgrsE1/U1Uxc9FRm0GUUqMlaFE15XIpJx+Wv4fXkoKcR0QKQmHAxFh2" +
                "inE6ixSdoKhGu3l0mgLwhN7UaRA4a3yluc6I5PLnPVXUS+9U+uyaQbv3IvDO/FKseJR011TscHZyes5iPMTymk7+u3lge/SR" +
                "HMcX8sK8HIUXP/YTdI82hklU+2w+tI12W8YSg8H8wpDVfeLuBuR5H+L6HWHebzIas268WvPypWkDfhNkYrDNJSobmSgEd9av" +
                "TX7YjMlKumLsEKykV71WB9JYZOzybJ0FWxaPhM5smxImR0G526zI66DlESWSTQzuRNolZIMNV9V5kyftdwaxYbTr0LfNOzz+" +
                "gkRZKJWFRLYOoMTHyNjh/Qtof+L6Faz3+xo8bn2KpbPoBg0aVGF7f4vCxQcfYHWQzur1EEmGkqy0yszV3uI5RmWCl6b4AAAA" +
                "AAAAAAAAAAAAAAAIDREZIys2PQ=="
    }
}
