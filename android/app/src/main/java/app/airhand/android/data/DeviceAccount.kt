package app.airhand.android.data

import android.content.Context
import app.airhand.android.core.Native
import app.airhand.android.core.Problem
import app.airhand.android.core.optStringOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** 控制面按当前登录用户策略授权的目标设备（`/api/v1/device/targets`）。 */
data class DeviceTarget(
    val deviceId: String,
    val displayName: String = "",
    val deviceClass: String = "",
    val os: String = "",
    val online: Boolean = false,
    val scopes: List<String> = emptyList(),
    val requiresHostConsent: Boolean = false,
    val requiresAdminApproval: Boolean = false,
    val forceRelay: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("deviceId", deviceId)
        .put("displayName", displayName)
        .put("deviceClass", deviceClass)
        .put("os", os)
        .put("online", online)
        .put("scopes", JSONArray(scopes))
        .put("requiresHostConsent", requiresHostConsent)
        .put("requiresAdminApproval", requiresAdminApproval)
        .put("forceRelay", forceRelay)

    companion object {
        fun parse(o: JSONObject) = DeviceTarget(
            deviceId = o.optString("deviceId"),
            displayName = o.optString("displayName"),
            deviceClass = o.optString("deviceClass"),
            os = o.optString("os"),
            online = o.optBoolean("online"),
            scopes = o.optJSONArray("scopes")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList(),
            requiresHostConsent = o.optBoolean("requiresHostConsent"),
            requiresAdminApproval = o.optBoolean("requiresAdminApproval"),
            forceRelay = o.optBoolean("forceRelay"),
        )
    }
}

/**
 * v11 控制面设备身份与账号（和 Rust `airhand_mobile::device::DeviceSettings` 的 camelCase JSON 一一对应）。
 * 证书、私钥、审计种子和令牌都只保存在应用私有目录的 `device-account.json` 里。
 */
data class DeviceAccount(
    val controlUrl: String = "",
    val controlCaPem: String = "",
    val displayName: String = "",
    val tenantId: String = "",
    val deviceId: String = "",
    val relayEndpoint: String = "",
    val relayFingerprint: String = "",
    val grantPublicKey: String = "",
    val deviceCaPem: String = "",
    val clientCertPem: String = "",
    val clientKeyPem: String = "",
    val auditSeed: String = "",
    val accessToken: String? = null,
    val tokenExpiresAtMs: Long? = null,
    val userEmail: String? = null,
    val userDisplayName: String? = null,
    val controlPlaneName: String = "",
    val targets: List<DeviceTarget> = emptyList(),
) {
    val enrolled: Boolean
        get() = controlUrl.isNotBlank() && tenantId.isNotBlank() && deviceId.isNotBlank() &&
            clientCertPem.isNotBlank() && clientKeyPem.isNotBlank()

    val ready: Boolean
        get() = enrolled && relayEndpoint.isNotBlank() && grantPublicKey.isNotBlank()

    fun tokenValid(now: Long = System.currentTimeMillis()): Boolean =
        !accessToken.isNullOrBlank() && (tokenExpiresAtMs ?: 0) > now

    val loggedIn: Boolean get() = tokenValid()

    val sessionExpired: Boolean get() = !loggedIn && !userEmail.isNullOrBlank()

    fun toJson(): JSONObject = JSONObject()
        .put("controlUrl", controlUrl)
        .put("controlCaPem", controlCaPem)
        .put("displayName", displayName)
        .put("tenantId", tenantId)
        .put("deviceId", deviceId)
        .put("relayEndpoint", relayEndpoint)
        .put("relayFingerprint", relayFingerprint)
        .put("grantPublicKey", grantPublicKey)
        .put("deviceCaPem", deviceCaPem)
        .put("clientCertPem", clientCertPem)
        .put("clientKeyPem", clientKeyPem)
        .put("auditSeed", auditSeed)
        .put("accessToken", accessToken ?: JSONObject.NULL)
        .put("tokenExpiresAtMs", tokenExpiresAtMs ?: JSONObject.NULL)
        .put("userEmail", userEmail ?: JSONObject.NULL)
        .put("userDisplayName", userDisplayName ?: JSONObject.NULL)
        .put("controlPlaneName", controlPlaneName)
        .put("targets", JSONArray(targets.map { it.toJson() }))

    companion object {
        fun parse(o: JSONObject) = DeviceAccount(
            controlUrl = o.optString("controlUrl"),
            controlCaPem = o.optString("controlCaPem"),
            displayName = o.optString("displayName"),
            tenantId = o.optString("tenantId"),
            deviceId = o.optString("deviceId"),
            relayEndpoint = o.optString("relayEndpoint"),
            relayFingerprint = o.optString("relayFingerprint"),
            grantPublicKey = o.optString("grantPublicKey"),
            deviceCaPem = o.optString("deviceCaPem"),
            clientCertPem = o.optString("clientCertPem"),
            clientKeyPem = o.optString("clientKeyPem"),
            auditSeed = o.optString("auditSeed"),
            accessToken = o.optStringOrNull("accessToken"),
            tokenExpiresAtMs = if (o.has("tokenExpiresAtMs") && !o.isNull("tokenExpiresAtMs")) o.optLong("tokenExpiresAtMs") else null,
            userEmail = o.optStringOrNull("userEmail"),
            userDisplayName = o.optStringOrNull("userDisplayName"),
            controlPlaneName = o.optString("controlPlaneName"),
            targets = o.optJSONArray("targets")?.let { a ->
                (0 until a.length()).mapNotNull { i -> a.optJSONObject(i)?.let { runCatching { DeviceTarget.parse(it) }.getOrNull() } }
            } ?: emptyList(),
        )
    }
}

/**
 * 设备账号存储与 Rust 命令桥接。Rust 的 `device::command` 是阻塞的（注册轮询/网络），`call` 会切到 IO 线程。
 */
class DeviceAccountStore(context: Context) {
    private val file = File(context.filesDir, "device-account.json")
    private val _flow = MutableStateFlow(load())
    val flow: StateFlow<DeviceAccount> = _flow.asStateFlow()
    val value: DeviceAccount get() = _flow.value
    private val _busy = MutableStateFlow(false)
    /** 注册/登录/刷新等阻塞命令进行中 */
    val busy: StateFlow<Boolean> = _busy.asStateFlow()
    private val _error = MutableStateFlow<Problem?>(null)
    /** 最近一次命令错误（下次成功或清除时消失） */
    val error: StateFlow<Problem?> = _error.asStateFlow()

    private fun load(): DeviceAccount =
        JsonFile.read(file)?.let { runCatching { DeviceAccount.parse(JSONObject(it)) }.getOrNull() } ?: DeviceAccount()

    @Synchronized
    private fun set(next: DeviceAccount) {
        if (next == _flow.value) return
        _flow.value = next
        JsonFile.write(file, next.toJson().toString())
    }

    @Synchronized
    fun update(f: (DeviceAccount) -> DeviceAccount) = set(f(_flow.value))

    /** 阻塞调用，只能在后台线程（或 `call`）里用。 */
    private fun callBlocking(cmd: JSONObject): JSONObject {
        val reply = runCatching { JSONObject(Native.deviceCall(value.toJson().toString(), cmd.toString())) }
            .getOrElse { JSONObject().put("err", JSONObject().put("kind", "failed").put("detail", it.toString())) }
        reply.optJSONObject("ok")?.optJSONObject("settings")?.let { saved ->
            set(DeviceAccount.parse(saved))
        }
        return reply
    }

    suspend fun call(cmd: JSONObject): JSONObject = withContext(Dispatchers.IO) {
        _busy.value = true
        try {
            val reply = callBlocking(cmd)
            val problem = reply.optJSONObject("err")?.let { Problem.parse(it) }
            _error.value = problem
            reply
        } finally {
            _busy.value = false
        }
    }

    fun err(reply: JSONObject): Problem? = reply.optJSONObject("err")?.let { Problem.parse(it) }

    fun clearError() {
        _error.value = null
    }
}
