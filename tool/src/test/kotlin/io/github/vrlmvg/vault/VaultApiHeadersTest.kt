package io.github.vrlmvg.vault

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Official Bitwarden cloud rejects requests that don't identify the client (see issues #1, #2, #3):
 * the `Bitwarden-Client-Version` header must be present and recent enough. These tests pin the
 * header set so a future refactor can't silently drop it, and guard the version string's shape.
 */
class VaultApiHeadersTest {
    private val headers = VaultApi.CLIENT_HEADERS.toMap()

    @Test
    fun sendsTheClientVersionHeaderBitwardenRequires() {
        val version = headers["Bitwarden-Client-Version"]
        assertNotNull(version, "Bitwarden-Client-Version header must be present")
        assertTrue(version.isNotBlank(), "Bitwarden-Client-Version must not be blank")
    }

    @Test
    fun identifiesTheClientByNameAndDeviceType() {
        assertEquals("mobile", headers["Bitwarden-Client-Name"])
        assertEquals("0", headers["Device-Type"]) // Android
    }

    @Test
    fun clientVersionLooksLikeACurrentCalendarVersion() {
        val version = assertNotNull(headers["Bitwarden-Client-Version"])
        // Bitwarden uses YYYY.M.minor; an obviously stale year trips invalid_client_version.
        val year = version.substringBefore('.').toIntOrNull()
        assertNotNull(year, "version should start with a calendar year, was: $version")
        assertTrue(year >= 2026, "client version looks stale ($version); bump it to a current release")
        assertTrue(Regex("""\d{4}\.\d{1,2}\.\d+""").matches(version), "unexpected version format: $version")
    }
}
