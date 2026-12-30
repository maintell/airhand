import Foundation
import Observation
import UIKit

/// v11 连接等待状态：等待管理员审批或等待被控端本机用户同意。
struct ConnectPending: Equatable {
    enum Kind: Equatable { case approval, hostConsent }

    var deviceId: String
    var kind: Kind
    var approvalId: String? = nil
    var expiresAtMs: Int64? = nil
}

/// 控制端与中转服务器的连接（Rust 的 `ControllerService`）：应用在前台、或者有会话时保持连接，
/// 掉线后 Rust 那边自动重连。应用退到后台、也没有会话一段时间后断开，省电。
@Observable
final class ControllerClient {
    let address: String
    private(set) var server: ServerState = .connecting
    private(set) var deviceWatch: DeviceWatch
    /// 正在等待管理员审批或远端主机同意
    private(set) var pending: ConnectPending?
    /// 设置不完整（没有服务器地址）等启动失败的原因
    private(set) var startError: String?

    @ObservationIgnored private let lock = NSLock()
    @ObservationIgnored private var _handle: Int64 = 0
    @ObservationIgnored private var foreground = false
    @ObservationIgnored private var disposed = false
    @ObservationIgnored private var users = 0
    @ObservationIgnored private var stopWork: DispatchWorkItem?
    @ObservationIgnored private let settings: () -> AppSettings
    @ObservationIgnored private let account: () -> DeviceAccount
    @ObservationIgnored private let learnTrust: (String, String) -> Void
    @ObservationIgnored private var hostOnlineHandlers: [UUID: (String) -> Void] = [:]
    @ObservationIgnored private var serverHandlers: [UUID: (ServerState) -> Void] = [:]
    @ObservationIgnored private var cfgKey: String?

    init(address: String, settings: @escaping () -> AppSettings, account: @escaping () -> DeviceAccount,
         learnTrust: @escaping (String, String) -> Void) {
        self.address = address
        deviceWatch = DeviceWatch(server: address)
        self.settings = settings
        self.account = account
        self.learnTrust = learnTrust
    }

    /// 当前的句柄，没有连接（例如设置不对）时为 0
    var handle: Int64 { lock.lock(); defer { lock.unlock() }; return _handle }

    /// 当前的服务器状态（任意线程）
    @ObservationIgnored private var _state: ServerState = .connecting
    var state: ServerState { lock.lock(); defer { lock.unlock() }; return _state }

    /// 在主队列按顺序更新 Rust 本地订阅；不等网络，快照从事件队列返回。
    func watchDevices(_ devices: [SavedDevice]) {
        sendWatch(deviceWatch.replace(devices))
    }

    private func sendWatch(_ command: JSON?) {
        guard let command else { return }
        let h = handle
        if h != 0 { _ = Native.ctlCall(h, Json.string(command)) }
    }

    func onHostOnline(_ f: @escaping (String) -> Void) -> UUID {
        let id = UUID()
        lock.lock(); hostOnlineHandlers[id] = f; lock.unlock()
        return id
    }

    func onServer(_ f: @escaping (ServerState) -> Void) -> UUID {
        let id = UUID()
        lock.lock(); serverHandlers[id] = f; lock.unlock()
        return id
    }

    func removeHandler(_ id: UUID) {
        lock.lock(); hostOnlineHandlers[id] = nil; serverHandlers[id] = nil; lock.unlock()
    }

    func setForeground(_ fg: Bool) {
        lock.lock()
        foreground = fg
        lock.unlock()
        if fg {
            stopWork?.cancel()
            start()
        } else {
            scheduleStop()
        }
    }

    /// 会话开始用这条连接（会话结束时 release）
    func acquire() {
        lock.lock(); users += 1; lock.unlock()
        DispatchQueue.main.async { self.stopWork?.cancel() }
        start()
    }

    func release() {
        lock.lock(); users = max(0, users - 1); lock.unlock()
        DispatchQueue.main.async { self.scheduleStop() }
    }

    /// 被删除或改过信任设置的连接不能再让旧会话启动。
    func dispose() {
        lock.lock(); disposed = true; lock.unlock()
        stopWork?.cancel()
        stop()
    }

    private func scheduleStop() {
        lock.lock(); let idle = !foreground && users == 0; lock.unlock()
        guard idle else { return }
        stopWork?.cancel()
        let w = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.lock.lock(); let idle = !self.foreground && self.users == 0; self.lock.unlock()
            if idle { self.stop() }
        }
        stopWork = w
        DispatchQueue.main.asyncAfter(deadline: .now() + 60, execute: w)
    }

    private func start() {
        lock.lock()
        if disposed || _handle != 0 { lock.unlock(); return }
        let acc = account()
        let s = settings()
        cfgKey = credentialKey(acc)
        guard acc.enrolled else {
            lock.unlock()
            setState(.disconnected(Problem(kind: "notEnrolled")), error: nil)
            return
        }
        guard acc.loggedIn else {
            lock.unlock()
            setState(.disconnected(Problem(kind: "loginRequired")), error: nil)
            return
        }
        guard acc.ready else {
            lock.unlock()
            setState(.disconnected(Problem(kind: "notReady")), error: nil)
            return
        }
        let trust: Any = { () -> Any in
            guard let server = s.v11TrustServer, server == acc.relayEndpoint, let fp = s.v11TrustFp, !fp.isEmpty else { return NSNull() }
            return ["server": server, "fp": fp]
        }()
        let name = acc.displayName.trimmingCharacters(in: .whitespaces).isEmpty ? AppModel.deviceName(s) : acc.displayName
        let cfg: JSON = [
            "server": acc.relayEndpoint, "fingerprint": acc.relayFingerprint, "trust": trust,
            "name": name, "os": AppModel.osName, "identity": IdentityStore.load() ?? NSNull(),
            "device": acc.json,
        ]
        do {
            let h = try Native.ctlStart(Json.string(cfg))
            _handle = h
            _state = .connecting
            lock.unlock()
            setState(.connecting, error: nil, handle: h)
            let t = Thread { [weak self] in self?.pump(h) }
            t.name = "airhand-ctl-events"
            t.start()
        } catch {
            lock.unlock()
            Log.warn("can't start the controller: \(error)")
            setState(.disconnected(Problem(kind: "failed", detail: "\(error)")), error: "\(error)")
        }
    }

    private func credentialKey(_ acc: DeviceAccount) -> String {
        [acc.deviceId, acc.tenantId, acc.accessToken ?? "", acc.relayEndpoint, acc.relayFingerprint,
         acc.grantPublicKey, acc.clientCertPem].joined(separator: "|")
    }

    /// 设备账号/令牌/中继配置变了：按需重建控制器连接（目标列表变化不需要重启）。
    func onAccountChanged() {
        lock.lock()
        if disposed { lock.unlock(); return }
        let key = credentialKey(account())
        if key == cfgKey {
            lock.unlock()
            return
        }
        let active = foreground || users > 0
        lock.unlock()
        stop()
        if active { start() }
    }

    private func stop() {
        lock.lock()
        let h = _handle
        _handle = 0
        _state = .connecting
        cfgKey = nil
        lock.unlock()
        if h != 0 {
            DispatchQueue.global().async { Native.ctlStop(h) }
        }
        DispatchQueue.main.async {
            guard self.handle == 0 else { return }
            self.server = .connecting
            self.pending = nil
            _ = self.deviceWatch.setConnected(false)
        }
    }

    private func setState(_ s: ServerState, error: String?, handle h: Int64 = 0) {
        lock.lock()
        guard _handle == h else { lock.unlock(); return }
        _state = s
        let handlers = Array(serverHandlers.values)
        lock.unlock()
        handlers.forEach { $0(s) }
        DispatchQueue.main.async {
            guard self.handle == h else { return }
            self.server = s
            self.startError = error
            if !s.isConnected { self.pending = nil }
            self.sendWatch(self.deviceWatch.setConnected(s.isConnected))
        }
    }

    private func pump(_ h: Int64) {
        while handle == h {
            guard let text = Native.ctlPollEvent(h, 500), let e = Json.parse(text) else { continue }
            switch e.str("type") {
            case "server":
                setState(ServerState.parse(e.obj("state")), error: nil, handle: h)
            case "devicePresence":
                DispatchQueue.main.async {
                    guard self.handle == h else { return }
                    self.deviceWatch.apply(e)
                }
            case "hostOnline":
                let id = e.str("deviceId") ?? ""
                lock.lock(); let handlers = Array(hostOnlineHandlers.values); lock.unlock()
                handlers.forEach { $0(id) }
            case "connectPending":
                let p = ConnectPending(
                    deviceId: e.str("deviceId") ?? "",
                    kind: .approval,
                    approvalId: e.str("approvalId").flatMap { $0.isEmpty ? nil : $0 },
                    expiresAtMs: (e["expiresAtMs"] as? NSNumber).flatMap { $0.int64Value > 0 ? $0.int64Value : nil })
                DispatchQueue.main.async {
                    guard self.handle == h else { return }
                    self.pending = p
                }
            case "hostConsentPending":
                let p = ConnectPending(deviceId: e.str("deviceId") ?? "", kind: .hostConsent)
                DispatchQueue.main.async {
                    guard self.handle == h else { return }
                    self.pending = p
                }
            case "connectSettled":
                let id = e.str("deviceId") ?? ""
                DispatchQueue.main.async {
                    guard self.handle == h else { return }
                    if let p = self.pending, p.deviceId == id || id.isEmpty { self.pending = nil }
                }
            case "serverTrust":
                if let server = e.str("server"), let fp = e.str("fp") {
                    let acc = account()
                    if server == address || server == acc.relayEndpoint {
                        DispatchQueue.main.async {
                            if self.handle == h { self.learnTrust(server, fp) }
                        }
                    }
                }
            case "identity":
                if let k = e.str("key") { IdentityStore.save(k) }
            default: break
            }
        }
    }
}
