package app.airhand.android.controller

import app.airhand.android.data.SavedDevice
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

/** 每条服务器连接独立管理订阅。在 ControllerClient 的锁内更新，没出现在快照里表示未知。 */
internal class DevicePresence(private val address: String) {
    private var generation = 0L
    private var watched = emptySet<String>()
    private val _online = MutableStateFlow<Map<String, Boolean>>(emptyMap())
    val online = _online.asStateFlow()

    fun replace(devices: List<SavedDevice>): JSONObject? {
        val next = LinkedHashSet<String>()
        for (d in devices) {
            if (address.isEmpty() || !d.server.equals(address, ignoreCase = true)) continue
            if (!UUID.matches(d.code) || !next.add(d.code)) continue
            if (next.size == 128) break
        }
        if (next == watched) return null
        watched = next
        generation = (generation + 1) and 0xffff_ffffL
        _online.value = emptyMap()
        return JSONObject()
            .put("cmd", "watchDevices")
            .put("generation", generation)
            .put("devices", JSONArray(next.map { id -> JSONObject().put("deviceId", id) }))
    }

    fun snapshot(event: JSONObject) {
        if (watched.isEmpty() || event.optLong("generation", -1) != generation) return
        val online = event.optJSONArray("online") ?: return
        val offline = event.optJSONArray("offline") ?: return
        _online.value = buildMap {
            fun add(ids: JSONArray, value: Boolean) {
                for (i in 0 until ids.length()) {
                    val id = ids.optString(i)
                    if (id in watched) put(id, value)
                }
            }
            add(offline, false)
            add(online, true)
        }
    }

    private companion object {
        val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    }
}
