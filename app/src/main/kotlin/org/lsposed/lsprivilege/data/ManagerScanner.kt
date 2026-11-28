package org.lsposed.lsprivilege.data

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File

/** Finds root-manager candidates and orders them for ksud resolution. */
object ManagerScanner {
    const val PREF_KEY = "manager_package"

    /** Built-in KernelSU-family and APatch managers, priority order. */
    val BUILTIN = listOf(
        "me.weishu.kernelsu.pr",
        "me.weishu.kernelsu",
        "com.sukisu.nova.pr",
        "com.sukisu.nova",
        "com.sukisu.ultra.pr",
        "com.sukisu.ultra",
        "com.resukisu.resukisu",
        "org.bakasu.bakasu",
        "com.kowx712.supermanager",
        "me.bmax.apatch",
    )

    private val DAEMON_LIBS = listOf("libksud.so", "libapd.so")

    private val NOVA_PACKAGES = setOf("com.sukisu.nova", "com.sukisu.nova.pr")

    /** Returns the first supported manager daemon binary in [nativeLibDir], or null. */
    fun findDaemonBinary(nativeLibDir: String?, packageName: String? = null): File? =
        nativeLibDir?.takeIf { it.isNotBlank() }?.let { dir ->
            DAEMON_LIBS.firstNotNullOfOrNull { File(dir, it).takeIf(File::isFile) }
                ?: if (packageName in NOVA_PACKAGES) {
                    File(dir).listFiles()?.sortedBy { it.name }?.firstOrNull {
                        it.isFile && it.name.startsWith("lib") && it.extension == "so" && isRenamedKsud(it)
                    }
                } else null
        }

    /** Nova's APK build randomizes the daemon name; do not execute libraries to identify it. */
    private fun isRenamedKsud(file: File): Boolean = runCatching {
        file.inputStream().buffered().use { input ->
            val header = ByteArray(64)
            java.io.DataInputStream(input).readFully(header)
            // Android arm64 PIE executables have an entry point; ordinary JNI libraries do not.
            if (header[0] != 0x7f.toByte() || header[1] != 'E'.code.toByte() ||
                header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte() ||
                header[4] != 2.toByte() || header[5] != 1.toByte() ||
                header[16] !in listOf(2.toByte(), 3.toByte()) || header[17] != 0.toByte() ||
                header[18] != 0xb7.toByte() || header[19] != 0.toByte() ||
                header.sliceArray(24..31).all { it == 0.toByte() }
            ) return@use false

            var hasKsud = false
            var hasLateLoad = false
            var tail = ""
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                val text = tail + String(buffer, 0, count, Charsets.ISO_8859_1)
                hasKsud = hasKsud || "ksud" in text
                hasLateLoad = hasLateLoad || "late-load" in text
                if (hasKsud && hasLateLoad) return@use true
                tail = text.takeLast(8)
            }
            false
        }
    }.getOrDefault(false)

    /** First manager daemon binary, including Nova's renamed ksud, in [resolvePackages] order. */
    fun resolveDaemonBinary(pm: PackageManager, chosen: String?): File? =
        resolvePackages(chosen).firstNotNullOfOrNull { pkg ->
            runCatching { findDaemonBinary(pm.getApplicationInfo(pkg, 0).nativeLibraryDir, pkg) }.getOrNull()
        }

    /** True when [binary] is APatch's apd daemon (`libapd.so` / `apd`). */
    fun isApatch(binary: File?): Boolean =
        binary?.name == "libapd.so" || binary?.name == "apd"

    data class Candidate(
        val packageName: String,
        val label: String,
        val hasKsud: Boolean,
        val builtin: Boolean,
    )

    /**
     * All non-system apps, compatible first. Relies on QUERY_ALL_PACKAGES;
     * if that permission is ever dropped, filter to BUILTIN here.
     */
    @Suppress("DEPRECATION")
    fun scan(pm: PackageManager, selfPackage: String): List<Candidate> =
        pm.getInstalledPackages(0)
            .asSequence()
            .mapNotNull { pi -> pi.applicationInfo?.let { pi to it } }
            .filter { (pi, _) -> pi.packageName != selfPackage }
            .filter { (_, ai) -> (ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .map { (pi, ai) ->
                Candidate(
                    packageName = pi.packageName,
                    label = ai.loadLabel(pm).toString(),
                    hasKsud = findDaemonBinary(ai.nativeLibraryDir, pi.packageName) != null,
                    builtin = pi.packageName in BUILTIN,
                )
            }
            .sortedWith(sortComparator())
            .toList()

    /** Pure sort, extracted so it is testable without a PackageManager. */
    fun sortComparator() = compareByDescending<Candidate> { it.builtin && it.hasKsud }
        .thenByDescending { it.hasKsud }
        .thenBy { it.label.lowercase() }

    /** Chosen package first, then the rest of the built-ins in priority order. */
    fun resolvePackages(chosen: String?): List<String> =
        if (chosen.isNullOrBlank()) BUILTIN
        else listOf(chosen) + BUILTIN.filter { it != chosen }
}
