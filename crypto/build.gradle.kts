import com.vanniktech.maven.publish.KotlinMultiplatform
import com.vanniktech.maven.publish.SourcesJar
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidKotlinMultiplatformLibrary)
    // Releases go to Maven Central (publishAllPublicationsToMavenCentral) and to Nostr + Blossom
    // (publishToNostr, its relays from gradle.properties' magpie.*): the same publications on both.
    alias(libs.plugins.vanniktech.mavenPublish)
    alias(libs.plugins.magpiePublish)
}

kotlin {
    // A library: every public declaration is a choice, and the ABI dump in api/ records it,
    // so a breaking change shows up in review (and in a major version) instead of by accident.
    explicitApi()

    @OptIn(ExperimentalAbiValidation::class)
    abiValidation()

    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    // JVM 17: Quartz, the main consumer, targets 17, and a dependency can't need a newer JVM
    // than the library that uses it.
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
        // Built on JDK 25 for users on Java 17: compile against Java 17's API too (javac's
        // --release), so a call to an API from a newer JDK fails here, not on their JVM. Not the
        // tests, which make providers of Java 21's KEM.
        compilations.named("main") {
            compileTaskProvider.configure { compilerOptions.freeCompilerArgs.add("-Xjdk-release=17") }
        }
    }

    android {
        namespace = "com.vitorpamplona.crypto"
        compileSdk =
            libs.versions.android.compileSdk
                .get()
                .toInt()
        minSdk =
            libs.versions.android.minSdk
                .get()
                .toInt()

        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }

        withHostTest {}

        // commonTest again, on a device or emulator: ART, and Android's own providers
        // (AndroidOpenSSL, BoringSSL) behind JCA, which the host tests' desktop JVM doesn't have.
        // In the "test" tree, so it compiles commonTest like the host tests do.
        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }
    }

    iosArm64()
    iosSimulatorArm64()
    macosArm64()
    linuxX64()

    // The web: Kotlin everywhere, with crypto.getRandomValues for entropy. Web Crypto's
    // digests and ciphers are async-only, so they can't sit behind this synchronous API.
    js {
        browser()
        // Kotlin/JS emulates Long, so the Curve25519 tests that run thousands of scalar
        // multiplications take minutes there; Mocha's default would stop each after 2s.
        // karma.config.d/ raises the browser's limits to match.
        nodejs { testTask { useMocha { timeout = "10m" } } }
    }

    @OptIn(ExperimentalWasmDsl::class)
    wasmJs {
        browser()
        nodejs()
    }

    sourceSets {
        commonTest {
            dependencies {
                implementation(libs.kotlin.test)
            }
        }

        // JCA on the JVM and on Android.
        val jvmAndroid =
            create("jvmAndroid") {
                dependsOn(commonMain.get())
            }

        jvmMain {
            dependsOn(jvmAndroid)
        }

        androidMain {
            dependsOn(jvmAndroid)
        }

        val jvmAndroidTest =
            create("jvmAndroidTest") {
                dependsOn(commonTest.get())
            }

        jvmTest {
            dependsOn(jvmAndroidTest)
        }

        getByName("androidHostTest") {
            dependsOn(jvmAndroidTest)
            dependencies {
                implementation(libs.kotlin.test)
            }
        }

        getByName("androidDeviceTest") {
            dependsOn(jvmAndroidTest)
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.androidx.test.runner)
                implementation(libs.androidx.test.junit)
            }
        }

        // Kotlin implementations shared by every target but the JVM and Android; appleMain
        // swaps in CommonCrypto where it has the algorithm.
        val nonJvmMain =
            create("nonJvmMain") {
                dependsOn(commonMain.get())
            }

        val nonJvmTest =
            create("nonJvmTest") {
                dependsOn(commonTest.get())
            }

        val appleMain =
            create("appleMain") {
                dependsOn(nonJvmMain)
            }

        val appleTest =
            create("appleTest") {
                dependsOn(nonJvmTest)
            }

        // The Kotlin digests, HMAC and AES-CBC, for the targets with no platform library to
        // call: Linux and the web. Each of those brings only its entropy source.
        val portableMain =
            create("portableMain") {
                dependsOn(nonJvmMain)
            }

        val portableTest =
            create("portableTest") {
                dependsOn(nonJvmTest)
            }

        val linuxMain =
            create("linuxMain") {
                dependsOn(portableMain)
            }

        val linuxTest =
            create("linuxTest") {
                dependsOn(portableTest)
            }

        listOf("iosArm64", "iosSimulatorArm64", "macosArm64").forEach { target ->
            getByName("${target}Main") { dependsOn(appleMain) }
            getByName("${target}Test") { dependsOn(appleTest) }
        }

        getByName("linuxX64Main") { dependsOn(linuxMain) }
        getByName("linuxX64Test") { dependsOn(linuxTest) }

        listOf("js", "wasmJs").forEach { target ->
            getByName("${target}Main") { dependsOn(portableMain) }
            getByName("${target}Test") { dependsOn(portableTest) }
        }
    }
}

// One maven-publish setup for both channels: vanniktech's plugin builds the publications (sources
// and empty javadoc jars, signed when CI passes a key) and uploads them to Maven Central, and
// Magpie's publishToNostr publishes the same publications to Nostr + Blossom. groupId, artifactId
// and version come from gradle.properties (GROUP, POM_ARTIFACT_ID, VERSION_NAME), so CI can set
// the version from the tag with ORG_GRADLE_PROJECT_VERSION_NAME. They are the publications'
// coordinates only: the klibs keep their unique name, crypto-kmp:crypto (checkKotlinAbi).
mavenPublishing {
    configure(
        KotlinMultiplatform(
            sourcesJar = SourcesJar.Sources(),
        ),
    )

    publishToMavenCentral(automaticRelease = true)

    // Sign only when a key is configured: the release workflow passes one, while JitPack and
    // local publishToMavenLocal builds have none and would otherwise fail on the signing task.
    // Maven Central still rejects an unsigned upload, so a release can't slip out unsigned.
    if (providers.gradleProperty("signingInMemoryKey").isPresent) {
        signAllPublications()
    }

    pom {
        name = "Crypto for Kotlin Multiplatform"
        description =
            "Pure-Kotlin and platform-backed SHA-1/2, HMAC, HKDF, AES-GCM/CBC, ChaCha20-Poly1305, " +
            "X25519 and Ed25519 for JVM, Android, iOS, macOS, Linux, JavaScript and Wasm"
        inceptionYear = "2026"
        url = "https://github.com/vitorpamplona/crypto-kmp/"
        licenses {
            license {
                name = "MIT License"
                url = "https://github.com/vitorpamplona/crypto-kmp/blob/main/LICENSE"
            }
        }
        developers {
            developer {
                id = "vitorpamplona"
                name = "Vitor Pamplona"
                url = "http://vitorpamplona.com"
                email = "vitor@vitorpamplona.com"
            }
        }
        scm {
            url = "https://github.com/vitorpamplona/crypto-kmp"
            connection = "https://github.com/vitorpamplona/crypto-kmp.git"
        }
    }
}

// The full official vector sets for SHA-3, ML-KEM, ML-DSA, X-Wing, HPKE and HKDF (ACVP, CAVP,
// Wycheproof, CCTV, XKCP, the drafts' and RFC 9180's): about 100 MB, which
// `python3 -I scripts/pq/fetch.py <dir>` downloads at pinned commits and checks against
// scripts/pq/vectors.sha256. They run in their own task, so jvmTest, the pre-push hook and CI never
// need the corpus; commonTest keeps a subset of each set for every platform.
//
//   ./gradlew :crypto:fullVectorsTest -PpqVectorsDir=<dir>     (or PQ_VECTORS_DIR=<dir>)
//   add -PpqVectorsLong=true for the million-test accumulated ML-KEM run
//
// Without a corpus the task fails: it never skips. The per-set counts land in
// build/reports/fullVectorsTest/summary.txt.
val fullVectorsTests = "com.vitorpamplona.crypto.fullvectors.*"

tasks.named<Test>("jvmTest") {
    filter { excludeTestsMatching(fullVectorsTests) }
}

val pqVectorsDir =
    rootDir.let { root ->
        // A local, not a script property, so the configuration cache can store the lambda.
        providers
            .gradleProperty("pqVectorsDir")
            .orElse(providers.environmentVariable("PQ_VECTORS_DIR"))
            .map { path -> File(path).let { if (it.isAbsolute) it else File(root, path) }.absolutePath }
    }
val pqVectorsLong = providers.gradleProperty("pqVectorsLong").orElse("false")
val pqVectorsReport = layout.buildDirectory.file("reports/fullVectorsTest/summary.txt")

tasks.register<Test>("fullVectorsTest") {
    group = "verification"
    description = "Runs every official SHA-3, ML-KEM, ML-DSA, X-Wing, HPKE and HKDF vector from -PpqVectorsDir (see scripts/pq/fetch.py)."
    // jvmTest's compiled classes and classpath, without depending on (running) jvmTest itself.
    val jvmTest = tasks.named<Test>("jvmTest").get()
    testClassesDirs = jvmTest.testClassesDirs
    classpath = jvmTest.classpath
    useJUnit()
    filter { includeTestsMatching(fullVectorsTests) }
    maxHeapSize = "2g"
    inputs.property("pqVectorsDir", pqVectorsDir.orElse(""))
    inputs.property("pqVectorsLong", pqVectorsLong)
    outputs.upToDateWhen { false }
    val dir = pqVectorsDir.orElse("")
    val long = pqVectorsLong
    val report = pqVectorsReport
    jvmArgumentProviders +=
        CommandLineArgumentProvider {
            listOf(
                "-DpqVectorsDir=${dir.get()}",
                "-DpqVectorsLong=${long.get()}",
                "-DpqVectorsReport=${report.get().asFile.absolutePath}",
            )
        }
    testLogging {
        showStandardStreams = true
        events("passed", "failed")
        exceptionFormat = TestExceptionFormat.FULL
    }
    doFirst {
        if (dir.get().isEmpty() || !File(dir.get()).isDirectory) {
            throw GradleException("fullVectorsTest needs the vector corpus ('${dir.get()}'): python3 -I scripts/pq/fetch.py <dir>, then -PpqVectorsDir=<dir>")
        }
        report.get().asFile.let { if (it.exists() && !it.delete()) throw GradleException("could not delete $it") }
    }
}
