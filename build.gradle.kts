import org.jetbrains.kotlin.gradle.tasks.Kotlin2JsCompile
import org.jetbrains.kotlin.gradle.tasks.KotlinCompilationTask
import org.jetbrains.kotlin.gradle.tasks.KotlinNativeCompile

plugins {
    alias(libs.plugins.kotlinMultiplatform) apply false
    alias(libs.plugins.androidKotlinMultiplatformLibrary) apply false
    alias(libs.plugins.androidLibrary) apply false
    alias(libs.plugins.androidxBenchmark) apply false
    alias(libs.plugins.kotlinAllOpen) apply false
    alias(libs.plugins.kotlinxBenchmark) apply false
    alias(libs.plugins.magpiePublish) apply false
    alias(libs.plugins.vanniktech.mavenPublish) apply false
    alias(libs.plugins.diffplugSpotless)
}

allprojects {
    apply(plugin = "com.diffplug.spotless")

    spotless {
        kotlin {
            target("src/**/*.kt")

            // Same ktlint and header as Amethyst and quic-kmp, where this code started, so a
            // file moved between the repos formats identically on every side.
            ktlint("1.8.0")
            licenseHeaderFile(
                rootProject.file("spotless/copyright.kt"),
                "@file:|package|import|class|object|sealed|open|interface|abstract ",
            )
        }
    }
}

subprojects {
    afterEvaluate {
        // Kotlin Multiplatform registers no plain `test` task, so `./gradlew test` would skip
        // :crypto silently. Alias it onto jvmTest.
        if (plugins.hasPlugin("org.jetbrains.kotlin.multiplatform") &&
            tasks.findByName("test") == null &&
            tasks.findByName("jvmTest") != null
        ) {
            tasks.register("test") {
                group = "verification"
                description = "Runs the JVM unit tests for this Kotlin Multiplatform module."
                dependsOn("jvmTest")
            }
        }
    }
}

tasks.register<Copy>("installGitHook") {
    from("git-hooks/pre-commit")
    from("git-hooks/pre-push")
    into(".git/hooks")
    filePermissions { unix("rwxrwxrwx") }
}

// Kotlin/Native and Kotlin/JS klibs record the path of every source file. Recording it relative to
// this repository instead of the checkout's absolute path keeps a klib rebuilt in any folder
// byte-identical to the released one.
subprojects {
    val klibPathBase = "-Xklib-relative-path-base=${rootDir.absolutePath}"
    tasks.withType<KotlinNativeCompile>().configureEach { compilerOptions.freeCompilerArgs.add(klibPathBase) }
    tasks.withType<Kotlin2JsCompile>().configureEach { compilerOptions.freeCompilerArgs.add(klibPathBase) }
}

// Compiler warnings are errors in every compilation (each target, tests included), so the pre-push
// hook, CI and a local build all run the same compiler arguments. `-PwarningsAsErrors=false`
// turns it off locally while iterating; the pre-push hook passes `true` explicitly.
val warningsAsErrors =
    providers
        .gradleProperty("warningsAsErrors")
        .map { it.toBoolean() }
        .orElse(true)

subprojects {
    tasks.withType<KotlinCompilationTask<*>>().configureEach {
        // Except appleMain's metadata compile: Kotlin/Native's KLIB loader warns that the stdlib's
        // commonMain and commonNonJvmMain metadata klibs, which KGP puts on its classpath
        // together, share one unique_name, and no compiler option silences it. appleMain's code is
        // still compiled with warnings as errors by each Apple target's own compile task.
        val klibLoaderWarns = name == "compileAppleMainKotlinMetadata"
        compilerOptions.allWarningsAsErrors.set(if (klibLoaderWarns) provider { false } else warningsAsErrors)
    }
}
