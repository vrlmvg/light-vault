package io.github.vrlmvg.vault

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Bitwarden cloud asks accounts without 2FA to confirm an emailed code the first time a device
 * signs in (issue #2). These pin how that HTTP 400 reply is recognised, parsing bodies exactly as
 * VaultApi.login does — through [VaultDecryptor.normaliseKeys], which lower-camel-cases keys.
 */
class NewDeviceVerificationTest {
    private fun body(raw: String): JsonObject =
        VaultDecryptor.normaliseKeys(Json.parseToJsonElement(raw)) as JsonObject

    @Test
    fun detectsNewDeviceChallengeFromServerErrorModel() {
        val raw = """
            {"error":"device_error",
             "error_description":"New device verification required",
             "ErrorModel":{"Message":"new device verification required"}}
        """.trimIndent()
        assertTrue(indicatesNewDeviceVerification(body(raw)))
    }

    @Test
    fun detectsWhenOnlyErrorDescriptionIsPresent() {
        val raw = """{"error":"device_error","error_description":"New device verification required"}"""
        assertTrue(indicatesNewDeviceVerification(body(raw)))
    }

    @Test
    fun doesNotMistakeAWrongPasswordForNewDeviceVerification() {
        val raw = """
            {"error":"invalid_grant",
             "error_description":"invalid_username_or_password",
             "ErrorModel":{"Message":"Username or password is incorrect. Try again."}}
        """.trimIndent()
        assertFalse(indicatesNewDeviceVerification(body(raw)))
    }

    @Test
    fun doesNotMistakeA2faChallengeForNewDeviceVerification() {
        val raw = """{"TwoFactorProviders":[0],"error":"invalid_grant"}"""
        assertFalse(indicatesNewDeviceVerification(body(raw)))
    }

    @Test
    fun nullBodyIsNotNewDeviceVerification() {
        assertFalse(indicatesNewDeviceVerification(null))
    }
}
