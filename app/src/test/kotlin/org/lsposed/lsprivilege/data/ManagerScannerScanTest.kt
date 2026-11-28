package org.lsposed.lsprivilege.data

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

/** Covers the platform-facing scan(): package enumeration, self/system
 * filtering, and libksud.so detection through a real PackageManager. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ManagerScannerScanTest {
    private lateinit var pm: PackageManager
    private lateinit var app: Application

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication() as Application
        pm = app.packageManager
    }

    private fun install(
        pkg: String,
        system: Boolean,
        ksud: Boolean,
        daemonLib: String = "libksud.so",
        daemonBytes: ByteArray = "stub".toByteArray(),
    ) {
        // Each package gets its own lib dir so ksud/apd presence is independent.
        val dir = File(app.cacheDir, "libs-${pkg}-${System.nanoTime()}").apply { mkdirs() }
        val info = ApplicationInfo().apply {
            packageName = pkg
            flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
            nativeLibraryDir = dir.absolutePath
        }
        if (ksud) File(dir, daemonLib).writeBytes(daemonBytes)
        shadowOf(pm).installPackage(
            PackageInfo().apply {
                packageName = pkg
                applicationInfo = info
            },
        )
    }

    private fun renamedKsud(entryPoint: Boolean = true, commands: String = "ksud late-load"): ByteArray =
        ByteArray(64).apply {
            this[0] = 0x7f
            this[1] = 'E'.code.toByte()
            this[2] = 'L'.code.toByte()
            this[3] = 'F'.code.toByte()
            this[4] = 2 // ELF64
            this[5] = 1 // Little-endian
            this[16] = 3 // ET_DYN (PIE)
            this[18] = 0xb7.toByte() // AArch64
            this[24] = if (entryPoint) 0x40 else 0
        } + commands.toByteArray()

    @Test
    fun `Nova release and PR builds resolve randomized daemon names automatically`() {
        for (pkg in listOf("com.sukisu.nova", "com.sukisu.nova.pr")) {
            install(
                pkg, system = false, ksud = true,
                daemonLib = "libabcdefghij.so", daemonBytes = renamedKsud(),
            )
            val candidate = ManagerScanner.scan(pm, "org.lsposed.lsprivilege")
                .single { it.packageName == pkg }
            assertTrue(candidate.builtin)
            assertTrue(candidate.hasKsud)
            val dir = pm.getApplicationInfo(pkg, 0).nativeLibraryDir
            assertEquals(File(dir, "libabcdefghij.so"), ManagerScanner.resolveDaemonBinary(pm, pkg))
            assertEquals(1, ManagerScanner.resolvePackages(pkg).count { it == pkg })
        }
    }

    @Test
    fun `Nova skips JNI libraries kptools and truncated files`() {
        val pkg = "com.sukisu.nova"
        install(
            pkg, system = false, ksud = true,
            daemonLib = "libcore.so", daemonBytes = renamedKsud(entryPoint = false),
        )
        val dir = pm.getApplicationInfo(pkg, 0).nativeLibraryDir
        File(dir, "libkptools.so").writeBytes(renamedKsud(commands = "kptools"))
        File(dir, "libtruncated.so").writeText("ksud late-load")
        assertFalse(ManagerScanner.scan(pm, "org.lsposed.lsprivilege").single().hasKsud)
        assertEquals(null, ManagerScanner.resolveDaemonBinary(pm, pkg))
        File(dir, "libdaemon.so").writeBytes(renamedKsud())
        assertEquals(File(dir, "libdaemon.so"), ManagerScanner.resolveDaemonBinary(pm, pkg))
    }

    @Test
    fun `renamed daemon recognition handles command strings across buffer boundaries`() {
        val pkg = "com.sukisu.nova"
        install(
            pkg, system = false, ksud = true, daemonLib = "librandom.so",
            daemonBytes = renamedKsud(commands = "ksud" + "x".repeat(8184) + "late-load"),
        )
        assertTrue(ManagerScanner.scan(pm, "org.lsposed.lsprivilege").single().hasKsud)
    }

    @Test
    fun `randomized daemon fallback is limited to Nova packages`() {
        install(
            "custom.pkg", system = false, ksud = true,
            daemonLib = "librandom.so", daemonBytes = renamedKsud(),
        )
        assertFalse(ManagerScanner.scan(pm, "org.lsposed.lsprivilege").single().hasKsud)
        assertEquals(null, ManagerScanner.resolveDaemonBinary(pm, "custom.pkg"))
    }

    @Test
    fun `Nova prefers the standard daemon name when both names exist`() {
        val pkg = "com.sukisu.nova"
        install(pkg, system = false, ksud = true)
        val dir = pm.getApplicationInfo(pkg, 0).nativeLibraryDir
        File(dir, "librandom.so").writeBytes(renamedKsud())
        assertEquals(File(dir, "libksud.so"), ManagerScanner.resolveDaemonBinary(pm, pkg))
    }

    @Test
    fun `scan keeps user apps and drops self and system apps`() {
        install("me.weishu.kernelsu", system = false, ksud = true)
        install("me.bmax.apatch", system = false, ksud = true, daemonLib = "libapd.so")
        install("com.example.no-ksud", system = false, ksud = false)
        install("com.android.settings", system = true, ksud = false)

        val result = ManagerScanner.scan(pm, "org.lsposed.lsprivilege")
        // User apps without libksud/libapd stay visible for the show-all section.
        assertEquals(
            listOf("me.bmax.apatch", "me.weishu.kernelsu", "com.example.no-ksud"),
            result.map { it.packageName },
        )
        assertTrue(result[0].hasKsud)
        assertTrue(result[0].builtin)
        assertTrue(result[1].hasKsud)
        assertTrue(result[1].builtin)
        assertFalse(result[2].hasKsud)
    }

    @Test
    fun `scan drops the self package even if it ships libksud`() {
        install("org.lsposed.lsprivilege", system = false, ksud = true)
        assertTrue(ManagerScanner.scan(pm, "org.lsposed.lsprivilege").isEmpty())
    }

    @Test
    fun `scan reports hasKsud false when the lib dir is empty`() {
        install("com.example.bare", system = false, ksud = false)
        val result = ManagerScanner.scan(pm, "org.lsposed.lsprivilege")
        assertEquals(1, result.size)
        assertFalse(result[0].hasKsud)
        assertFalse(result[0].builtin)
    }
}
