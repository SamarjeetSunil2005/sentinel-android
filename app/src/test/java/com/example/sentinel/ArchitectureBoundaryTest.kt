package com.example.sentinel

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Enforces Clean Architecture package isolation rules inside the single-module `:app` layout.
 */
class ArchitectureBoundaryTest {

    private fun locateMainJavaRoot(): File {
        val candidates = listOf(
            File("src/main/java/com/example/sentinel"),
            File("app/src/main/java/com/example/sentinel")
        )
        return candidates.firstOrNull { it.exists() && it.isDirectory }
            ?: error("Could not locate sentinel source directory from working dir ${File(".").absolutePath}")
    }

    private fun kotlinFilesUnder(dir: File): List<File> {
        if (!dir.exists()) return emptyList()
        return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
    }

    @Test
    fun `engine package has zero android or androidx imports`() {
        val root = locateMainJavaRoot()
        val violations = mutableListOf<String>()
        for (file in kotlinFilesUnder(File(root, "engine"))) {
            file.readLines().forEachIndexed { idx, line ->
                val trimmed = line.trim()
                if (trimmed.startsWith("import android.") || trimmed.startsWith("import androidx.")) {
                    violations += "${file.name}:${idx + 1} -> $trimmed"
                }
            }
        }
        assertTrue("Forbidden imports in engine:\n${violations.joinToString("\n")}", violations.isEmpty())
    }

    @Test
    fun `domain package has zero android, androidx, data, or platform imports`() {
        val root = locateMainJavaRoot()
        val violations = mutableListOf<String>()
        for (file in kotlinFilesUnder(File(root, "domain"))) {
            file.readLines().forEachIndexed { idx, line ->
                val trimmed = line.trim()
                val forbidden = trimmed.startsWith("import android.") ||
                    trimmed.startsWith("import androidx.") ||
                    trimmed.startsWith("import com.example.sentinel.data.") ||
                    trimmed.startsWith("import com.example.sentinel.platform.")
                if (forbidden) {
                    violations += "${file.name}:${idx + 1} -> $trimmed"
                }
            }
        }
        assertTrue("Forbidden imports in domain:\n${violations.joinToString("\n")}", violations.isEmpty())
    }

    @Test
    fun `feature packages never import data, platform, or Room directly`() {
        val root = locateMainJavaRoot()
        val violations = mutableListOf<String>()
        for (file in kotlinFilesUnder(File(root, "feature"))) {
            file.readLines().forEachIndexed { idx, line ->
                val trimmed = line.trim()
                val forbidden = trimmed.startsWith("import com.example.sentinel.data.") ||
                    trimmed.startsWith("import com.example.sentinel.platform.") ||
                    trimmed.startsWith("import androidx.room.")
                if (forbidden) {
                    violations += "${file.name}:${idx + 1} -> $trimmed"
                }
            }
        }
        assertTrue("Forbidden imports in feature:\n${violations.joinToString("\n")}", violations.isEmpty())
    }

    @Test
    fun `no GlobalScope or unauthorized VpnService or ContentResolver file opening`() {
        val root = locateMainJavaRoot()
        val violations = mutableListOf<String>()
        for (file in kotlinFilesUnder(root)) {
            val normalizedPath = file.path.replace('\\', '/')
            val text = file.readText()
            if (text.contains("GlobalScope")) {
                violations += "$normalizedPath uses GlobalScope"
            }
            if (text.contains("android.net.VpnService") && !normalizedPath.contains("/platform/vpn/")) {
                violations += "$normalizedPath references VpnService outside platform/vpn"
            }
            if ((text.contains("openInputStream(") || text.contains("openFileDescriptor(")) &&
                !normalizedPath.contains("/platform/files/")
            ) {
                violations += "$normalizedPath opens ContentResolver stream outside platform/files"
            }
        }
        assertTrue("Architecture boundary violations:\n${violations.joinToString("\n")}", violations.isEmpty())
    }
}
