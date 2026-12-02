package com.khlsu.manager.util

import java.util.Locale

/** Small formatting helpers shared across screens. */
object Formatters {

    /** 1234567 -> "1.2 MB" style sizes for module listings. */
    fun bytes(value: Long): String {
        if (value < 1024) return "$value B"
        val units = listOf("KB", "MB", "GB")
        var v = value.toDouble()
        var unit = "B"
        for (u in units) {
            if (v < 1024) break
            v /= 1024
            unit = u
        }
        return String.format(Locale.US, "%.1f %s", v, unit)
    }

    /** Compact uid display: 10001 -> "u0_a101" style is not available here, keep numeric. */
    fun uid(uid: Int): String = "uid:$uid"

    /** First non-blank line of a multi-line string. */
    fun firstLine(text: String): String =
        text.lineSequence().firstOrNull { it.isNotBlank() }.orEmpty()
}
