package com.khlsu.manager.core.modules

import java.util.Properties

/**
 * Parses module.prop files. Java Properties semantics match what ksud does
 * with java-properties (key=value lines, comments with #).
 */
object ModulePropParser {

    private val REQUIRED_KEYS = listOf("id", "name", "version", "versionCode")

    fun parse(content: String): Map<String, String> {
        val props = Properties()
        // Properties.load expects ISO-8859-1 stream semantics; modules are
        // usually UTF-8, so read through a reader that keeps UTF-8 intact.
        props.load(content.byteInputStream(java.nio.charset.StandardCharsets.UTF_8))
        val map = mutableMapOf<String, String>()
        for (key in props.stringPropertyNames()) {
            map[key] = props.getProperty(key) ?: ""
        }
        return map
    }

    /** Returns the parsed map if [content] is a usable module.prop, else null. */
    fun parseValid(content: String): Map<String, String>? {
        val map = parse(content)
        val id = map["id"]?.trim().orEmpty()
        if (id.isEmpty() || !id.matches(Regex(ModuleFlags.ID_REGEX))) return null
        if (REQUIRED_KEYS.any { map[it].isNullOrBlank() }) return null
        return map
    }
}
