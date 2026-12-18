import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// Benchmarks of :crypto against the other libraries on each platform. Nothing here is
// published, so the comparison libraries never reach the library's users.
plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.kotlinAllOpen)
    alias(libs.plugins.kotlinxBenchmark)
}

// JMH subclasses @State classes, and Kotlin classes are final.
allOpen {
    annotation("org.openjdk.jmh.annotations.State")
}

kotlin {
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    js {
        // As in :crypto: Kotlin/JS emulates Long, and its AES-GCM and Curve25519 checks in
        // SameOutputJsTest can outlast Mocha's default 2s.
        nodejs { testTask { useMocha { timeout = "10m" } } }
    }

    @OptIn(ExperimentalWasmDsl::class)
    wasmJs {
        nodejs()
    }

    // Kotlin/Native, to compare with native Rust and C (benchmark-native/, outside Gradle).
    linuxX64()

    sourceSets {
        commonMain {
            dependencies {
                implementation(project(":crypto"))
                implementation(libs.kotlinx.benchmark.runtime)
            }
        }

        commonTest {
            dependencies {
                implementation(libs.kotlin.test)
            }
        }

        jvmMain {
            dependencies {
                implementation(libs.bouncycastle)
            }
        }

        // noble is the reference pure-JavaScript implementation, and TweetNaCl the old
        // standby; node:crypto (OpenSSL) needs no package. hpke-js is RFC 9180 HPKE, with X-Wing
        // in its own package. All MIT.
        jsMain {
            dependencies {
                implementation(npm("@noble/hashes", "2.4.0"))
                implementation(npm("@noble/ciphers", "2.4.0"))
                implementation(npm("@noble/curves", "2.4.0"))
                implementation(npm("@noble/post-quantum", "0.8.0"))
                implementation(npm("tweetnacl", "1.0.3"))
                implementation(npm("@hpke/core", "1.10.1"))
                implementation(npm("@hpke/hybridkem-x-wing", "0.7.1"))
            }
        }
    }
}

/** The post-quantum benchmarks' names: SHA-3, SHAKE, ML-KEM, ML-DSA, X-Wing and HPKE. */
val POST_QUANTUM = "\\.(sha3|shake|mlKem|mlDsa|xWing|hpke)[A-Za-z0-9]*$"

benchmark {
    targets {
        register("jvm")
        register("js")
        register("wasmJs")
        register("linuxX64")
    }

    configurations {
        // Average time per operation, in microseconds: the same unit on every platform.
        named("main") {
            mode = "avgt"
            outputTimeUnit = "us"
            warmups = 3
            iterations = 5
            iterationTime = 1
            iterationTimeUnit = "s"
        }

        // The post-quantum operations alone (SHA-3, SHAKE, ML-KEM, ML-DSA, X-Wing, HPKE), with
        // the main configuration's settings: `./gradlew :benchmark:jvmPqBenchmark` and so on.
        register("pq") {
            mode = "avgt"
            outputTimeUnit = "us"
            warmups = 3
            iterations = 5
            iterationTime = 1
            iterationTimeUnit = "s"
            include(POST_QUANTUM)
        }

        // crypto-kmp's own post-quantum rows alone (CryptoKmp), for before/after runs of a change.
        register("pqKmp") {
            mode = "avgt"
            outputTimeUnit = "us"
            warmups = 3
            iterations = 5
            iterationTime = 1
            iterationTimeUnit = "s"
            include("\\.CryptoKmp$POST_QUANTUM")
        }

        register("pqSmoke") {
            mode = "avgt"
            outputTimeUnit = "us"
            warmups = 1
            iterations = 1
            iterationTime = 200
            iterationTimeUnit = "ms"
            include(POST_QUANTUM)
        }

        // A fast pass to check every benchmark runs; its numbers are too noisy to compare.
        register("smoke") {
            mode = "avgt"
            outputTimeUnit = "us"
            warmups = 1
            iterations = 1
            iterationTime = 200
            iterationTimeUnit = "ms"
        }
    }
}
