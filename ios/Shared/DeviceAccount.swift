import Foundation
import Observation

/// 控制面按当前登录用户策略授权的目标设备（`/api/v1/device/targets`）。
struct DeviceTarget: Equatable, Identifiable {
    var deviceId: String
    var displayName: String = ""
    var deviceClass: String = ""
    var os: String = ""
    var online: Bool = false
    var scopes: [String] = []
    var requiresHostConsent: Bool = false
    var requiresAdminApproval: Bool = false
    var forceRelay: Bool = false

    var id: String { deviceId }

    init(json o: JSON) {
        deviceId = o.str("deviceId") ?? ""
        displayName = o.str("displayName") ?? ""
        deviceClass = o.str("deviceClass") ?? ""
        os = o.str("os") ?? ""
        online = o.bool("online")
        scopes = (o.arr("scopes") ?? []).compactMap { $0 as? String }
        requiresHostConsent = o.bool("requiresHostConsent")
        requiresAdminApproval = o.bool("requiresAdminApproval")
        forceRelay = o.bool("forceRelay")
    }

    init(deviceId: String, displayName: String = "", deviceClass: String = "", os: String = "",
         online: Bool = false, scopes: [String] = [], requiresHostConsent: Bool = false,
         requiresAdminApproval: Bool = false, forceRelay: Bool = false) {
        self.deviceId = deviceId
        self.displayName = displayName
        self.deviceClass = deviceClass
        self.os = os
        self.online = online
        self.scopes = scopes
        self.requiresHostConsent = requiresHostConsent
        self.requiresAdminApproval = requiresAdminApproval
        self.forceRelay = forceRelay
    }

    var json: JSON {
        ["deviceId": deviceId, "displayName": displayName, "deviceClass": deviceClass, "os": os,
         "online": online, "scopes": scopes, "requiresHostConsent": requiresHostConsent,
         "requiresAdminApproval": requiresAdminApproval, "forceRelay": forceRelay]
    }
}

/// v11 控制面设备身份与账号（和 Rust `airhand_mobile::device::DeviceSettings` 的 camelCase JSON 一一对应）。
/// 证书、私钥、审计种子和令牌都只保存在 App Group 私有目录的 `device-account.json` 里。
struct DeviceAccount: Equatable {
    var controlUrl: String = ""
    var controlCaPem: String = ""
    var displayName: String = ""
    var tenantId: String = ""
    var deviceId: String = ""
    var relayEndpoint: String = ""
    var relayFingerprint: String = ""
    var grantPublicKey: String = ""
    var deviceCaPem: String = ""
    var clientCertPem: String = ""
    var clientKeyPem: String = ""
    var auditSeed: String = ""
    var accessToken: String? = nil
    var tokenExpiresAtMs: Int64? = nil
    var userEmail: String? = nil
    var userDisplayName: String? = nil
    var controlPlaneName: String = ""
    var targets: [DeviceTarget] = []

    init() {}

    init(json o: JSON) {
        controlUrl = o.str("controlUrl") ?? ""
        controlCaPem = o.str("controlCaPem") ?? ""
        displayName = o.str("displayName") ?? ""
        tenantId = o.str("tenantId") ?? ""
        deviceId = o.str("deviceId") ?? ""
        relayEndpoint = o.str("relayEndpoint") ?? ""
        relayFingerprint = o.str("relayFingerprint") ?? ""
        grantPublicKey = o.str("grantPublicKey") ?? ""
        deviceCaPem = o.str("deviceCaPem") ?? ""
        clientCertPem = o.str("clientCertPem") ?? ""
        clientKeyPem = o.str("clientKeyPem") ?? ""
        auditSeed = o.str("auditSeed") ?? ""
        accessToken = o.str("accessToken")
        tokenExpiresAtMs = (o["tokenExpiresAtMs"] as? NSNumber)?.int64Value
        userEmail = o.str("userEmail")
        userDisplayName = o.str("userDisplayName")
        controlPlaneName = o.str("controlPlaneName") ?? ""
        targets = (o.arr("targets") ?? []).compactMap { ($0 as? JSON).map { DeviceTarget(json: $0) } }
    }

    private func present(_ s: String) -> Bool { !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var enrolled: Bool {
        present(controlUrl) && present(tenantId) && present(deviceId) && present(clientCertPem) && present(clientKeyPem)
    }

    var ready: Bool { enrolled && present(relayEndpoint) && present(grantPublicKey) }

    func tokenValid(nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) -> Bool {
        guard let token = accessToken, !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        return (tokenExpiresAtMs ?? 0) > nowMs
    }

    var loggedIn: Bool { tokenValid() }

    var sessionExpired: Bool {
        guard !loggedIn, let email = userEmail else { return false }
        return !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var json: JSON {
        var o: JSON = [
            "controlUrl": controlUrl, "controlCaPem": controlCaPem, "displayName": displayName,
            "tenantId": tenantId, "deviceId": deviceId, "relayEndpoint": relayEndpoint,
            "relayFingerprint": relayFingerprint, "grantPublicKey": grantPublicKey,
            "deviceCaPem": deviceCaPem, "clientCertPem": clientCertPem, "clientKeyPem": clientKeyPem,
            "auditSeed": auditSeed, "controlPlaneName": controlPlaneName,
            "targets": targets.map(\.json),
        ]
        if let token = accessToken { o["accessToken"] = token } else { o["accessToken"] = NSNull() }
        if let exp = tokenExpiresAtMs { o["tokenExpiresAtMs"] = NSNumber(value: exp) } else { o["tokenExpiresAtMs"] = NSNull() }
        if let email = userEmail { o["userEmail"] = email } else { o["userEmail"] = NSNull() }
        if let name = userDisplayName { o["userDisplayName"] = name } else { o["userDisplayName"] = NSNull() }
        return o
    }
}

/// 设备账号存储与 Rust 命令桥接。Rust 的 `device::command` 是阻塞的（注册轮询/网络），在后台串行队列执行。
@Observable
final class DeviceAccountStore {
    private(set) var value: DeviceAccount
    private(set) var busy = false
    private(set) var error: Problem?
    @ObservationIgnored var onChange: ((DeviceAccount) -> Void)?
    @ObservationIgnored private let queue = DispatchQueue(label: "airhand.device-account", qos: .userInitiated)
    @ObservationIgnored private var pending = 0

    init() { value = Self.load() }

    static func load() -> DeviceAccount {
        SharedStore.readRaw(SharedStore.deviceAccountFile).map { DeviceAccount(json: $0) } ?? DeviceAccount()
    }

    private func save() { SharedStore.writeRaw(SharedStore.deviceAccountFile, value.json()) }

    /// 在主线程更新本地配置（控制面地址、CA、设备名等）并写回共享文件。
    func update(_ f: @escaping (inout DeviceAccount) -> Void) {
        let mutate = {
            var next = self.value
            f(&next)
            self.set(next)
        }
        if Thread.isMainThread { mutate() } else { DispatchQueue.main.async(execute: mutate) }
    }

    private func set(_ next: DeviceAccount) {
        guard next != value else { return }
        value = next
        save()
        onChange?(next)
    }

    func call(_ cmd: JSON, completion: ((JSON) -> Void)? = nil) {
        let settings = value.json()
        let begin = {
            self.error = nil
            self.pending += 1
            self.busy = true
        }
        if Thread.isMainThread { begin() } else { DispatchQueue.main.async(execute: begin) }
        queue.async { [weak self] in
            let reply = Json.parse(Native.deviceCall(Json.string(settings), Json.string(cmd))) ?? ["err": ["kind": "failed", "detail": "invalid reply"]]
            DispatchQueue.main.async {
                guard let self else { return }
                if let ok = reply.obj("ok"), let saved = ok.obj("settings") {
                    self.set(DeviceAccount(json: saved))
                }
                self.error = reply.obj("err").map { Problem.parse($0) }
                self.pending = max(0, self.pending - 1)
                self.busy = self.pending > 0
                completion?(reply)
            }
        }
    }

    func err(_ reply: JSON) -> Problem? { reply.obj("err").map { Problem.parse($0) } }

    func clearError() {
        let clear = { self.error = nil }
        if Thread.isMainThread { clear() } else { DispatchQueue.main.async(execute: clear) }
    }
}
