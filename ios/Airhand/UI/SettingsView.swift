import SwiftUI

private enum AccountField: String, Identifiable, Equatable {
    case url, ca, name
    var id: String { rawValue }
}

/// 设置：设备与账号、本机、远程控制的默认值、数据、关于
struct SettingsView: View {
    @Bindable var app: AppModel
    private struct ServerTarget: Identifiable {
        let original: String?
        var id: String { original ?? "new" }
    }
    @State private var editingServer: ServerTarget?
    @State private var name = ""
    @State private var confirmNewCode = false
    @State private var confirmForget = false
    @State private var confirmClear = false
    @State private var showTips = false
    @State private var hostCode = SavedHostCode.load()
    @State private var paired = PairingFile.pairedCount
    @State private var accountField: AccountField?
    @State private var showAccountLogin = false
    @State private var confirmRegister = false
    @State private var confirmAccountLogout = false

    var body: some View {
        NavigationStack {
            Form {
                accountSection

                Section {
                    Picker(L.t("route_preference"), selection: $app.settings.route) {
                        ForEach(RoutePolicy.allCases, id: \.self) { policy in
                            Text(L.t("route_\(policy.rawValue)")).tag(policy)
                        }
                    }
                } footer: {
                    Text(L.t("route_\(app.settings.route.rawValue)_hint"))
                }

                Section(L.t("settings_this_device")) {
                    VStack(alignment: .leading, spacing: 4) {
                        TextField(L.t("device_name"), text: $name, prompt: Text(AppModel.deviceName(AppSettings())))
                        Text(L.t("device_name_hint")).font(.caption).foregroundStyle(Theme.sub)
                    }
                }

                if name.trimmingCharacters(in: .whitespaces) != app.settings.deviceName {
                    Section {
                        Button(L.t("save")) { save() }
                            .frame(maxWidth: .infinity)
                            .font(.headline)
                    } footer: {
                        Text(L.t("server_restart_note"))
                    }
                }

                Section(L.t("settings_remote")) {
                    Picker(L.t("default_quality"), selection: $app.settings.preset) {
                        ForEach(Preset.allCases) { p in
                            Text(L.t("preset_\(p.rawValue)")).tag(p.rawValue)
                        }
                    }
                    Picker(L.t("codec"), selection: $app.settings.codec) {
                        Text(L.t("codec_auto")).tag("")
                        ForEach(VideoDecoder.decodable) { c in Text(c.label).tag(c.wire) }
                    }
                    Picker(L.t("touch_mode"), selection: $app.settings.touchMode) {
                        Text(L.t("mode_auto")).tag("auto")
                        Text(L.t("mode_trackpad")).tag("trackpad")
                        Text(L.t("mode_touch")).tag("touch")
                    }
                    if UIDevice.current.userInterfaceIdiom == .phone {
                        Picker(L.t("session_orientation"), selection: $app.settings.followPhoneOrientation) {
                            Text(L.t("orientation_remote")).tag(false)
                            Text(L.t("orientation_phone")).tag(true)
                        }
                    }
                    Toggle(isOn: $app.settings.audio) { labeled("play_audio", "play_audio_desc") }
                    Toggle(isOn: $app.settings.avSync) { labeled("av_sync", "av_sync_desc") }
                    Toggle(isOn: $app.settings.navKeys) { labeled("nav_keys", "nav_keys_desc") }
                    Toggle(isOn: $app.settings.localCursor) { labeled("local_cursor", "local_cursor_desc") }
                    Toggle(isOn: $app.settings.doubleTapKeyboard) { labeled("double_tap_keyboard", "double_tap_keyboard_desc") }
                    Button(L.t("show_tips")) { showTips = true }
                }

                Section {
                    Button(role: .destructive) { confirmClear = true } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(L.t("clear_devices"))
                            Text(L.t("clear_devices_desc", app.devices.list.count)).font(.caption).foregroundStyle(Theme.sub)
                        }
                    }
                    .disabled(app.devices.list.isEmpty)
                } header: {
                    Text(L.t("settings_data"))
                } footer: {
                    Text(L.t("data_note"))
                }

                Section {
                    LabeledContent(L.t("version"), value: L.t("version_value", AppModel.version, Native.protocolVersion))
                    if let project = URL(string: "https://github.com/sqlpxc/airhand") {
                        Link(destination: project) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("GitHub").foregroundStyle(Theme.text)
                                Text(project.absoluteString).font(.caption)
                            }
                        }
                    }
                    if app.updater.enabled {
                        // 找到了新版本：打开发布页面（iOS 上只能从那里下载、重新签名后安装）；否则马上检查
                        Button {
                            if app.updater.state.release != nil { app.updater.openPage() } else { app.updater.check() }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(updateTitle).foregroundStyle(Theme.text)
                                Text(updateStatus).font(.caption).foregroundStyle(updateFailed ? Theme.bad : Theme.sub)
                            }
                        }
                        .disabled(app.updater.state == .checking)
                        Picker(L.t("update_channel"), selection: $app.settings.updateChannel) {
                            ForEach(UpdateChannel.allCases) { c in Text(L.t("update_channel_\(c.rawValue)")).tag(c.rawValue) }
                        }
                        Toggle(isOn: $app.settings.checkUpdates) { labeled("update_auto", "update_auto_desc") }
                    }
                } header: {
                    Text(L.t("settings_about"))
                } footer: {
                    if app.updater.enabled {
                        Text(L.t("update_channel_\(app.settings.updateChannel)_desc") + " " + L.t("update_ios_note"))
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle(L.t("tab_settings"))
        }
        .onAppear(perform: load)
        .sheet(item: $editingServer) { target in ServerEditor(app: app, original: target.original) }
        .sheet(item: $accountField) { field in AccountFieldEditor(app: app, field: field) }
        .sheet(isPresented: $showAccountLogin) { AccountLoginSheet(app: app) }
        .onChange(of: app.settings.updateChannel) { _, _ in app.updater.channelChanged() }
        .onChange(of: app.settings.checkUpdates) { _, on in if on { app.updater.autoCheck() } }
        .confirmationDialog(L.t("account_register_again"), isPresented: $confirmRegister, titleVisibility: .visible) {
            Button(L.t("account_register_again"), role: .destructive) { registerAccount() }
        } message: { Text(L.t("account_register_again_text")) }
        .confirmationDialog(L.t("account_logout"), isPresented: $confirmAccountLogout, titleVisibility: .visible) {
            Button(L.t("account_logout"), role: .destructive) { app.accountCall(["cmd": "logout"]) }
        } message: { Text(L.t("account_logout_text")) }
        .confirmationDialog(L.t("clear_devices"), isPresented: $confirmClear, titleVisibility: .visible) {
            Button(L.t("delete"), role: .destructive) {
                app.closeSession()
                app.closeTerminals()
                app.devices.clear()
            }
        } message: { Text(L.t("clear_devices_confirm")) }
        .sheet(isPresented: $showTips) { GestureTips(mode: .trackpad).presentationDetents([.large]) }
    }

    // ── 设备与账号（v11 控制面） ──

    private var accountSection: some View {
        let acc = app.account.value
        return Section {
            accountRow(L.t("account_control_url"), acc.controlUrl.isEmpty ? "—" : acc.controlUrl) {
                accountField = .url
            }
            accountRow(L.t("account_ca"), acc.controlCaPem.isEmpty ? L.t("account_ca_none") : L.t("account_ca_set")) {
                accountField = .ca
            }
            accountRow(L.t("account_device_name"), acc.displayName.isEmpty ? AppModel.deviceName(app.settings) : acc.displayName) {
                accountField = .name
            }
            if acc.enrolled {
                accountRow(L.t("account_device_id"), acc.deviceId) {
                    UIPasteboard.general.string = acc.deviceId
                    app.show(L.t("copied"))
                }
                let status = acc.loggedIn
                    ? L.t("account_logged_in", acc.userDisplayName?.isEmpty == false ? acc.userDisplayName! : (acc.userEmail ?? ""))
                    : L.t(acc.sessionExpired ? "account_session_expired" : "account_login_required")
                accountRow(L.t("account_status"), status, warn: acc.sessionExpired) {
                    if acc.loggedIn { confirmAccountLogout = true } else { showAccountLogin = true }
                }
            }
            if let problem = app.account.error {
                Text(Messages.problem(problem)).font(.caption).foregroundStyle(Theme.bad)
            }
            if app.account.busy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(L.t("account_registering")).font(.caption).foregroundStyle(Theme.sub)
                }
            }
            HStack(spacing: 12) {
                Button(acc.enrolled ? L.t("account_register_again") : L.t("account_register")) {
                    if acc.enrolled { confirmRegister = true } else { registerAccount() }
                }
                .disabled(app.account.busy || acc.controlUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Spacer()
                Button(L.t("account_refresh")) {
                    app.accountCall(["cmd": "refresh"])
                }
                .disabled(app.account.busy || !acc.enrolled)
            }
            if acc.enrolled && acc.loggedIn {
                Button(L.t("account_logout"), role: .destructive) { confirmAccountLogout = true }
            }
        } header: {
            Text(L.t("account_section"))
        } footer: {
            Text(L.t("account_register_hint"))
        }
    }

    private func accountRow(_ title: String, _ value: String, warn: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(Theme.text)
                    Text(value).font(.caption).foregroundStyle(warn ? Theme.warn : Theme.sub).lineLimit(2)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(Theme.sub)
            }
        }
    }

    private func registerAccount() {
        let display = AppModel.deviceName(app.settings)
        app.account.update { acc in
            if acc.displayName.trimmingCharacters(in: .whitespaces).isEmpty { acc.displayName = display }
        }
        app.accountCall(["cmd": "enroll", "displayName": display])
    }

    private var servers: some View {
        Section {
            ForEach(app.settings.servers) { relay in
                Button { editingServer = ServerTarget(original: relay.server) } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            let primary = relay.server == app.settings.server
                            Text(primary ? L.t("server_primary") : relay.label).foregroundStyle(Theme.text)
                            if primary || !relay.name.isEmpty {
                                Text(relay.server.isEmpty ? L.t("server_not_set") : relay.server).font(.caption).foregroundStyle(Theme.sub)
                            }
                        }
                        Spacer()
                        if relay.server == app.controller.address && !relay.server.isEmpty { Image(systemName: "checkmark") }
                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(Theme.sub)
                    }
                }
            }
            if !app.settings.server.isEmpty && app.settings.relays.count < Relay.maxExtra {
                Button { editingServer = ServerTarget(original: nil) } label: { Label(L.t("server_add"), systemImage: "plus") }
            }
        } header: {
            Text(L.t("settings_server"))
        } footer: {
            Text(L.t("server_multi_hint"))
        }
    }

    private var currentCode: String {
        if let c = app.hostLive?.code, app.sharing { return L.t("settings_current_code", Code.format(String(c))) }
        if let c = hostCode { return L.t("settings_current_code", Code.format(String(c.code))) }
        return L.t("settings_no_code")
    }

    private var updateTitle: String {
        if let r = app.updater.state.release { return L.t("update_download", r.version) }
        return L.t("update_check")
    }

    private var updateStatus: String {
        switch app.updater.state {
        case .idle: return L.t("update_idle")
        case .checking: return L.t("update_checking")
        case .upToDate: return L.t("update_up_to_date", AppModel.version)
        case .available(let r): return L.t(r.prerelease ? "update_available_pre" : "update_available", r.version)
        case .failed(let detail): return L.t("update_failed", detail)
        }
    }

    private var updateFailed: Bool {
        if case .failed = app.updater.state { return true }
        return false
    }

    private func labeled(_ t: String, _ d: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(L.t(t))
            Text(L.t(d)).font(.caption).foregroundStyle(Theme.sub)
        }
    }

    private func load() {
        name = app.settings.deviceName
        hostCode = SavedHostCode.load()
        paired = PairingFile.pairedCount
    }

    private func save() {
        app.settings.deviceName = name.trimmingCharacters(in: .whitespaces)
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}

private struct AccountFieldEditor: View {
    let app: AppModel
    let field: AccountField
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    private var title: String {
        switch field {
        case .url: return L.t("account_control_url")
        case .ca: return L.t("account_ca")
        case .name: return L.t("account_device_name")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                switch field {
                case .url:
                    Section {
                        TextField(L.t("account_control_url"), text: $text, prompt: Text(L.t("account_control_url_hint")))
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    } footer: {
                        Text(L.t("account_control_url_hint"))
                    }
                case .ca:
                    Section {
                        TextEditor(text: $text).font(.caption.monospaced()).frame(minHeight: 180)
                    } header: {
                        Text(L.t("account_ca"))
                    } footer: {
                        Text(L.t("account_ca_hint"))
                    }
                case .name:
                    Section {
                        TextField(L.t("account_device_name"), text: $text)
                    }
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(L.t("cancel")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button(L.t("save")) { save() } }
            }
            .onAppear {
                let acc = app.account.value
                switch field {
                case .url: text = acc.controlUrl
                case .ca: text = acc.controlCaPem
                case .name: text = acc.displayName
                }
            }
        }
    }

    private func save() {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let which = field
        let value = which == .ca ? text : trimmed
        app.account.update { acc in
            switch which {
            case .url: acc.controlUrl = value
            case .ca: acc.controlCaPem = value
            case .name: acc.displayName = value
            }
        }
        dismiss()
    }
}

private struct AccountLoginSheet: View {
    @Bindable var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var email = ""
    @State private var password = ""

    private var canSubmit: Bool {
        !app.account.busy && !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !password.isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L.t("account_email"), text: $email)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .keyboardType(.emailAddress).textContentType(.username)
                    SecureField(L.t("account_password"), text: $password).textContentType(.password)
                }
                if let problem = app.account.error {
                    Text(Messages.problem(problem)).font(.caption).foregroundStyle(Theme.bad)
                }
                if app.account.busy {
                    HStack { ProgressView(); Spacer() }
                }
            }
            .navigationTitle(L.t("account_login"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(L.t("cancel")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L.t("account_login")) {
                        let mail = email.trimmingCharacters(in: .whitespacesAndNewlines)
                        app.accountCall(["cmd": "login", "email": mail, "password": password]) { reply in
                            if reply.obj("ok") != nil { dismiss() }
                        }
                    }.disabled(!canSubmit)
                }
            }
            .onAppear { email = app.account.value.userEmail ?? "" }
        }
    }
}

private struct ServerEditor: View {
    let app: AppModel
    let original: String?
    @Environment(\.dismiss) private var dismiss
    @State private var address: String
    @State private var fingerprint: String
    @State private var name: String
    @State private var forget = false
    @State private var removing = false

    init(app: AppModel, original: String?) {
        self.app = app
        self.original = original
        let relay = original.flatMap { app.settings.relay($0) }
        _address = State(initialValue: original ?? "")
        _fingerprint = State(initialValue: relay?.fingerprint ?? "")
        _name = State(initialValue: relay?.name ?? "")
    }

    private var old: Relay? { original.flatMap { app.settings.relay($0) } }
    private var primary: Bool { original == app.settings.server }
    private var inUse: Bool { original.map { app.serverInUse($0) } ?? false }
    private var trimmed: String { address.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var addressError: String? {
        guard Relay.validAddress(trimmed) else { return L.t("server_address_invalid") }
        if app.settings.servers.contains(where: { $0.server != original && $0.server.lowercased() == trimmed.lowercased() }) {
            return L.t("server_duplicate")
        }
        return nil
    }
    private var badFp: Bool { Relay.normalizeFp(fingerprint) == nil }
    private var canSave: Bool {
        addressError == nil && !badFp && (!inUse || (address == original && fingerprint == old?.fingerprint && !forget && name != old?.name))
    }

    var body: some View {
        NavigationStack {
            Form {
                if inUse { Text(L.t("server_in_use")).font(.callout) }
                if !primary {
                    TextField(L.t("server_name"), text: $name)
                        .onChange(of: name) { name = String(name.prefix(Relay.maxName)) }
                }
                Section(L.t("server_address")) {
                    TextField(L.t("server_address"), text: $address, prompt: Text("relay.example.com:4433"))
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).disabled(inUse)
                    if let addressError, !address.isEmpty { Text(addressError).font(.caption).foregroundStyle(Theme.bad) }
                }
                Section {
                    TextField(L.t("server_fingerprint"), text: $fingerprint, axis: .vertical)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().font(.callout.monospaced()).disabled(inUse)
                    if badFp {
                        Text(L.t("fingerprint_invalid")).font(.caption).foregroundStyle(Theme.bad)
                    } else if let learned = old?.remembered, trimmed.lowercased() == original?.lowercased(), fingerprint.isEmpty {
                        Text(L.t("fingerprint_learned", learned)).font(.caption).textSelection(.enabled)
                        Toggle(L.t("server_forget"), isOn: $forget).disabled(inUse)
                    }
                } header: {
                    Text(L.t("server_fingerprint"))
                } footer: {
                    Text(L.t("fingerprint_hint"))
                }
                if let original, !primary {
                    Button(L.t("server_remove"), role: .destructive) { removing = true }
                        .disabled(inUse)
                        .confirmationDialog(L.t("server_remove"), isPresented: $removing, titleVisibility: .visible) {
                            Button(L.t("server_remove"), role: .destructive) {
                                guard !inUse else { return }
                                app.settings.removeRelay(original)
                                dismiss()
                            }
                        } message: { Text(L.t("server_remove_text", original)) }
                }
            }
            .navigationTitle(L.t(primary ? "server_primary" : original == nil ? "server_add" : "server_edit"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(L.t("cancel")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L.t("save")) {
                        app.settings.setRelay(original: original, address: address, fingerprint: fingerprint, name: name, forget: forget)
                        dismiss()
                    }.disabled(!canSave)
                }
            }
        }
    }
}
