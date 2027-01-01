import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.gradle.jvm.tasks.Jar

plugins {
    java
}

val projectGroup = project.property("group").toString()
val modVersion = project.property("mod_version").toString()
val targetJavaVersion = project.property("target_java_version").toString().toInt()
val bundleHelper = project.findProperty("bundleHelper")?.toString()?.toBoolean() ?: false
val helperBinariesDir = project.findProperty("helperBinariesDir")?.toString()?.takeIf { it.isNotBlank() }

allprojects {
    group = projectGroup
    version = modVersion

    repositories {
        mavenCentral()
        maven("https://maven.fabricmc.net/") { name = "Fabric" }
        maven("https://libraries.minecraft.net/") {
            name = "Mojang"
            content { includeGroup("com.mojang") }
        }
        maven("https://repo.papermc.io/repository/maven-public/") { name = "PaperMC" }
    }
}

subprojects {
    apply(plugin = "java-library")

    java {
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(targetJavaVersion)
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
    }
}

val tsbridgeResourcesDir = layout.buildDirectory.dir("tsbridge-resources")

data class HelperTarget(
    val platformDir: String,
    val goos: String,
    val goarch: String,
    val binaryName: String,
)

val helperTargets = listOf(
    HelperTarget("linux-amd64", "linux", "amd64", "tsbridge"),
    HelperTarget("linux-arm64", "linux", "arm64", "tsbridge"),
    HelperTarget("windows-amd64", "windows", "amd64", "tsbridge.exe"),
)

fun sha256Hex(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n == -1) break
            digest.update(buf, 0, n)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

val buildHelperBinaries = tasks.register("buildHelperBinaries") {
    group = "build"
    description = "Cross-compiles tsbridge Go helper binaries (or stages prebuilt binaries from -PhelperBinariesDir) and writes /bin/<os>-<arch>/tsbridge(.exe) + .sha256 sidecars."
    inputs.dir(file("tsbridge"))
    if (helperBinariesDir != null) {
        inputs.dir(file(helperBinariesDir))
    }
    outputs.dir(tsbridgeResourcesDir)

    doLast {
        val outBase = tsbridgeResourcesDir.get().asFile
        outBase.mkdirs()

        for (target in helperTargets) {
            val destDir = File(outBase, "bin/${target.platformDir}")
            destDir.mkdirs()
            val destBinary = File(destDir, target.binaryName)

            if (helperBinariesDir != null) {
                val srcBinary = File(file(helperBinariesDir), "${target.platformDir}/${target.binaryName}")
                if (!srcBinary.isFile) {
                    throw GradleException("Prebuilt helper binary not found: ${srcBinary.absolutePath}")
                }
                srcBinary.copyTo(destBinary, overwrite = true)
            } else {
                val pb = ProcessBuilder(
                    "go", "build",
                    "-trimpath",
                    "-buildvcs=false",
                    // tsnet copies every message, including interactive login URLs, to its diagnostic log before
                    // tsbridge can redact it, so leave that log out. See tsbridge/logtail_test.go.
                    "-tags=ts_omit_logtail",
                    "-ldflags", "-s -w",
                    "-o", destBinary.absolutePath,
                    "."
                )
                pb.directory(file("tsbridge"))
                pb.environment()["CGO_ENABLED"] = "0"
                pb.environment()["GOOS"] = target.goos
                pb.environment()["GOARCH"] = target.goarch
                pb.inheritIO()
                val proc = try {
                    pb.start()
                } catch (e: Exception) {
                    throw GradleException(
                        "Failed to invoke 'go' to build tsbridge for ${target.platformDir}. " +
                            "Install Go (version in tsbridge/go.mod) or provide prebuilt binaries via -PhelperBinariesDir=<dir>.",
                        e
                    )
                }
                val code = proc.waitFor()
                if (code != 0) {
                    throw GradleException("go build failed for ${target.platformDir} with exit code $code")
                }
            }

            val binSha = sha256Hex(destBinary)
            File(destDir, "${target.binaryName}.sha256").writeText("$binSha  ${target.binaryName}\n")
            logger.lifecycle("Staged bin/${target.platformDir}/${target.binaryName} (sha256=${binSha.take(12)}...)")
        }
    }
}

val platformModules = listOf(":core", ":fabric", ":forge", ":neoforge", ":bukkit", ":velocity")

val universalJar = tasks.register<Jar>("universalJar") {
    group = "build"
    description = "Assembles a single universal JAR compatible with Fabric, Quilt, Forge, NeoForge, Bukkit/Spigot/Paper/Purpur/Folia, and Velocity."
    archiveBaseName.set("tailscale-minecraft")
    archiveClassifier.set("universal")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    from(rootProject.files("LICENSE", "THIRD_PARTY_NOTICES.txt")) { into("META-INF") }

    platformModules.forEach { modulePath ->
        val sub = project(modulePath)
        dependsOn(sub.tasks.named("classes"))
        from(sub.extensions.getByType<SourceSetContainer>().named("main").map { it.output })
    }

    if (bundleHelper) {
        dependsOn(buildHelperBinaries)
        from(tsbridgeResourcesDir)
    }

    manifest {
        attributes(
            "Implementation-Title" to "Tailscale Minecraft",
            "Implementation-Version" to modVersion,
            "Automatic-Module-Name" to "com.github.ike2117.tailscale",
        )
    }
}

val verifyUniversalJar = tasks.register("verifyUniversalJar") {
    group = "verification"
    description = "Verifies universal JAR contains all platform descriptors, zero stub leakage, Java 17 bytecode, and (when bundled) matching helper SHA-256 sidecars."
    dependsOn(universalJar)

    doLast {
        val jarFile = universalJar.get().archiveFile.get().asFile
        require(jarFile.exists()) { "Universal JAR not found: $jarFile" }

        val requiredEntries = mutableSetOf(
            "fabric.mod.json",
            "META-INF/mods.toml",
            "META-INF/neoforge.mods.toml",
            "plugin.yml",
            "velocity-plugin.json",
            "com/github/ike2117/tailscale/TailscaleManager.class",
            "com/github/ike2117/tailscale/binary/BinaryExtractor.class",
            "com/github/ike2117/tailscale/config/TailscaleConfigManager.class",
            "com/github/ike2117/tailscale/command/TailscaleCommandHandler.class",
            "com/github/ike2117/tailscale/fabric/FabricTailscaleBootstrap.class",
            "com/github/ike2117/tailscale/forge/ForgeTailscaleBootstrap.class",
            "com/github/ike2117/tailscale/neoforge/NeoForgeTailscaleBootstrap.class",
            "com/github/ike2117/tailscale/bukkit/BukkitTailscaleBootstrap.class",
            "com/github/ike2117/tailscale/velocity/VelocityTailscaleBootstrap.class",
            "com/github/ike2117/tailscale/velocity/VelocityTailscaleCommand.class",
        )
        val bundledBinaries = listOf(
            "bin/linux-amd64/tsbridge",
            "bin/linux-arm64/tsbridge",
            "bin/windows-amd64/tsbridge.exe",
        )
        if (bundleHelper) {
            for (bin in bundledBinaries) {
                requiredEntries.add(bin)
                requiredEntries.add("$bin.sha256")
            }
        }

        val found = mutableSetOf<String>()
        ZipFile(jarFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                found.add(name)

                if (name.startsWith("net/minecraftforge/")
                    || name.startsWith("net/neoforged/")
                    || name.startsWith("com/velocitypowered/")
                    || name.startsWith("com/google/inject/")
                    || name.startsWith("net/kyori/")
                    || name.startsWith("org/slf4j/")
                    || name.startsWith("net/fabricmc/")
                    || name.startsWith("org/bukkit/")
                    || name.startsWith("io/papermc/")) {
                    throw GradleException("Compile-only stub or API leaked into universal JAR: $name")
                }

                if (name.endsWith(".class")) {
                    if (!name.startsWith("com/github/ike2117/tailscale/")) {
                        throw GradleException("Unexpected third-party or stub class in universal JAR: $name")
                    }
                    zip.getInputStream(entry).use { input ->
                        val header = input.readNBytes(8)
                        require(header.size == 8) { "Truncated class file in JAR: $name" }
                        val majorVersion = ((header[6].toInt() and 0xFF) shl 8) or (header[7].toInt() and 0xFF)
                        val expectedMajor = targetJavaVersion + 44
                        if (majorVersion > expectedMajor) {
                            throw GradleException(
                                "Class $name has bytecode major version $majorVersion (expected <= $expectedMajor for Java $targetJavaVersion)"
                            )
                        }
                    }
                }
            }

            if (bundleHelper) {
                for (bin in bundledBinaries) {
                    val binEntry = zip.getEntry(bin)
                        ?: throw GradleException("Missing bundled binary in universal JAR: $bin")
                    val shaEntry = zip.getEntry("$bin.sha256")
                        ?: throw GradleException("Missing bundled binary checksum sidecar in universal JAR: $bin.sha256")
                    val recordedSha = zip.getInputStream(shaEntry).bufferedReader().use { it.readText() }
                        .trim().split(Regex("\\s+"), limit = 2)[0].lowercase()
                    val actualSha = zip.getInputStream(binEntry).use { input ->
                        val digest = MessageDigest.getInstance("SHA-256")
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = input.read(buf)
                            if (n == -1) break
                            digest.update(buf, 0, n)
                        }
                        digest.digest().joinToString("") { "%02x".format(it) }
                    }
                    if (actualSha != recordedSha) {
                        throw GradleException(
                            "Bundled binary $bin SHA-256 mismatch inside universal JAR: expected $recordedSha, got $actualSha"
                        )
                    }
                }
            }
        }

        val missing = requiredEntries - found
        if (missing.isNotEmpty()) {
            throw GradleException("Universal JAR is missing required entries: $missing")
        }
        logger.lifecycle(
            "Verified universal JAR (${jarFile.name}, ${jarFile.length()} bytes, bundleHelper=$bundleHelper): " +
                "all platforms & Java $targetJavaVersion bytecode OK."
        )
    }
}

tasks.named("assemble") {
    dependsOn(universalJar)
}

tasks.named("check") {
    dependsOn(verifyUniversalJar)
}

tasks.named("jar") {
    enabled = false
}
