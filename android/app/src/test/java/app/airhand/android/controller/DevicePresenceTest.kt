package app.airhand.android.controller

import app.airhand.android.data.SavedDevice
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DevicePresenceTest {
    private val address = "relay.example:4433"
    private val presence = DevicePresence(address)
    private val uuid1 = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c5f"
    private val uuid2 = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c60"
    private val device = SavedDevice(uuid1, server = address)

    private fun snapshot(command: JSONObject, online: List<String> = emptyList(), offline: List<String> = emptyList()) {
        presence.snapshot(JSONObject()
            .put("generation", command.getLong("generation"))
            .put("online", JSONArray(online))
            .put("offline", JSONArray(offline)))
    }

    @Test
    fun onlyValidCredentialsForThisRelay() {
        val command = presence.replace(listOf(
            device.copy(server = "other:4433"),
            device.copy(code = "023456"),
            device.copy(code = "123-456"),
            device.copy(code = "not-a-uuid"),
            device.copy(server = address.uppercase()),
        ))!!
        assertEquals("watchDevices", command.getString("cmd"))
        val devices = command.getJSONArray("devices")
        assertEquals(1, devices.length())
        val entry = devices.getJSONObject(0)
        assertEquals(uuid1, entry.getString("deviceId"))
        assertNull(presence.replace(listOf(device.copy(alias = "renamed"))))
    }

    @Test
    fun snapshotsReplaceAndOldGenerationsAreIgnored() {
        val first = presence.replace(listOf(device, device.copy(code = uuid2)))!!
        snapshot(first, listOf(uuid1, "99999999-9999-4999-8999-999999999999"), listOf(uuid2))
        assertEquals(mapOf(uuid1 to true, uuid2 to false), presence.online.value)
        snapshot(first, offline = listOf(uuid1))
        assertEquals(mapOf(uuid1 to false), presence.online.value)
        val second = presence.replace(listOf(device))!!
        assertNotEquals(first.getLong("generation"), second.getLong("generation"))
        snapshot(first, listOf(uuid1))
        assertTrue(presence.online.value.isEmpty())
        snapshot(second, listOf(uuid1))
        assertEquals(true, presence.online.value[device.code])
        val cancel = presence.replace(emptyList())!!
        assertEquals(0, cancel.getJSONArray("devices").length())
        assertTrue(presence.online.value.isEmpty())
        val reconnect = presence.replace(listOf(device))!!
        snapshot(second, listOf(uuid1))
        assertTrue(presence.online.value.isEmpty())
        snapshot(reconnect, listOf(uuid1))
        assertEquals(true, presence.online.value[device.code])
    }
}
