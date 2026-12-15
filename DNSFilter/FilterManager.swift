import SwiftUI
import Security
import Foundation

// MARK: - Quick Rule Model
struct QuickRule: Identifiable {
    let id = UUID()
    let title: String
    let description: String
    let rules: [String]
    let icon: String
}

let availableQuickRules: [QuickRule] = [
    QuickRule(
        title: "Chặn Tracking Google",
        description: "Chặn googleadservices.com, google-analytics.com",
        rules: ["||googleadservices.com^", "||google-analytics.com^"],
        icon: "magnifyingglass"
    ),
    QuickRule(
        title: "Chặn Facebook Tracking",
        description: "Chặn facebook.com, fbcdn.net tracking",
        rules: ["||facebook.com^", "||fbcdn.net^"],
        icon: "person.crop.rectangle"
    ),
    QuickRule(
        title: "Chặn YouTube Ads",
        description: "Chặn quảng cáo YouTube",
        rules: ["||ad.doubleclick.net^", "||pagead2.googlesyndication.com^"],
        icon: "play.rectangle"
    ),
]

// Credentials are kept only in memory unless the user explicitly opts into Keychain.
// MARK: - Protection Level Enum
enum ProtectionLevel: String, CaseIterable, Identifiable {
    case minimal = "minimal"
    case standard = "standard"
    case strict = "strict"
    case ultimate = "ultimate"

    var id: String { rawValue }

    var name: String {
        switch self {
        case .minimal: return "Tối thiểu"
        case .standard: return "Chuẩn"
        case .strict: return "Nghiêm ngặt"
        case .ultimate: return "Tối đa"
        }
    }

    var description: String {
        switch self {
        case .minimal: return "Chặn quảng cáo cơ bản"
        case .standard: return "Quảng cáo + Tracking cơ bản"
        case .strict: return "Quảng cáo + Tracking + Phishing"
        case .ultimate: return "Toàn diện (Quảng cáo, Tracking, Phishing, Malware)"
        }
    }

    var icon: String {
        switch self {
        case .minimal: return "shield.slash"
        case .standard: return "shield"
        case .strict: return "shield.fill"
        case .ultimate: return "shield.fill"
        }
    }
}

private enum PasswordVault {
    static let service = "vn.personal.dnsfilter.agh.v2"
    static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }
    static func read(_ account: String) -> String? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let bytes = result as? Data else { return nil }
        return String(data: bytes, encoding: .utf8)
    }
    static func save(_ password: String, account: String) -> Bool {
        let q = query(account)
        let data = Data(password.utf8)
        let attrs: [String: Any] = [kSecValueData as String: data]
        let updated = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if updated == errSecSuccess { return true }
        guard updated == errSecItemNotFound else { return false }
        var new = q
        new[kSecValueData as String] = data
        new[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(new as CFDictionary, nil) == errSecSuccess
    }
    @discardableResult static func remove(_ account: String) -> Bool {
        let status = SecItemDelete(query(account) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

@MainActor
final class FilterManager: ObservableObject {
    @Published var adminURL = UserDefaults.standard.string(forKey: "agh.adminURL") ?? ""
    @Published var username = UserDefaults.standard.string(forKey: "agh.username") ?? ""
    @Published var password = ""
    @Published var rememberPassword = false
    @Published private(set) var connectedURL: String?
    @Published private(set) var snapshot: FilterStatus?
    @Published private(set) var lastSync: Date?
    @Published private(set) var busy = false
    @Published private(set) var stale = false
    @Published private(set) var checkResult: HostCheck?
    @Published private(set) var checkedDomain: String?
    @Published var message: String?

    // MARK: - New Properties for Enhanced Features
    @Published private(set) var protectionLevel: ProtectionLevel = .standard
    @Published private(set) var blockedAdsToday: Int = 0
    @Published private(set) var blockedDomainsCount: Int = 0
    @Published private(set) var builtInRulesCount: Int = 0
    @Published private(set) var requestsToday: Int = 0
    @Published private(set) var blockPercentage: Double = 0.0

    private var client: AGHClient?
    private var autoLoadedAccount: String?
    private let ttl: TimeInterval = 60

    var connected: Bool { client != nil }

    // MARK: - Computed Properties for Protection Status
    var protectionEnabled: Bool {
        return snapshot?.enabled ?? false
    }

    var activeFiltersCount: Int {
        return snapshot?.enabledCount ?? 0
    }

    var totalFiltersCount: Int {
        return snapshot?.items.count ?? 0
    }

    init() {
        if let account = UserDefaults.standard.string(forKey: "agh.rememberedAccount"),
           let stored = PasswordVault.read(account),
           account == "\(adminURL)|\(username)" {
            password = stored
            autoLoadedAccount = account
            rememberPassword = true
        }
    }

    func credentialInputChanged() {
        guard !connected, let account = autoLoadedAccount,
              account != "\(adminURL)|\(username)" else { return }
        password = ""
        rememberPassword = false
        autoLoadedAccount = nil
    }

    func forgetPassword() {
        guard !busy else { return }
        if let account = UserDefaults.standard.string(forKey: "agh.rememberedAccount") {
            guard PasswordVault.remove(account) else {
                message = "Không xóa được mục Keychain. Thử lại sau khi mở khóa thiết bị."
                return
            }
            UserDefaults.standard.removeObject(forKey: "agh.rememberedAccount")
        }
        password = ""
        autoLoadedAccount = nil
        rememberPassword = false
        message = "Đã xóa mật khẩu lưu trên thiết bị. Kết nối hiện tại (nếu có) vẫn tồn tại cho đến khi ngắt kết nối."
    }

    func connect() async {
        guard !busy, !connected else { return }
        busy = true
        defer { busy = false }
        do {
            credentialInputChanged()
            let root = try Validation.httpsURL(adminURL, adminRoot: true)
            let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
            let credential = password
            let shouldRemember = rememberPassword
            let newClient = try AGHClient(root: root, username: user, password: credential)
            let result = try await newClient.status()
            client = newClient
            connectedURL = root.absoluteString
            let defaults = UserDefaults.standard
            let account = "\(root.absoluteString)|\(user)"
            let oldAccount = defaults.string(forKey: "agh.rememberedAccount")
            var saved = true
            if let old = oldAccount, old != account || !shouldRemember {
                saved = PasswordVault.remove(old)
                if saved { defaults.removeObject(forKey: "agh.rememberedAccount") }
            }
            if shouldRemember && saved {
                saved = PasswordVault.save(credential, account: account)
                if saved { defaults.set(account, forKey: "agh.rememberedAccount") }
            }
            if !saved {
                message = "Đã kết nối, nhưng không thể cập nhật Keychain. Bạn có thể thử lại hoặc xóa mục mật khẩu đã lưu."
            }
            adminURL = root.absoluteString
            username = user
            defaults.set(adminURL, forKey: "agh.adminURL")
            defaults.set(username, forKey: "agh.username")
            password = "" // Authorization remains only in the active client's memory.
            autoLoadedAccount = nil
            accept(result)
        } catch {
            message = error.localizedDescription
        }
    }

    func disconnect() {
        guard !busy else { return }
        client = nil
        connectedURL = nil
        snapshot = nil
        lastSync = nil
        stale = false
        checkResult = nil
        checkedDomain = nil
        password = ""
        autoLoadedAccount = nil
        rememberPassword = false
        // Reload only the explicitly saved credential, for the saved server.
        if let account = UserDefaults.standard.string(forKey: "agh.rememberedAccount"),
           account == "\(adminURL)|\(username)",
           let stored = PasswordVault.read(account) {
            password = stored
            autoLoadedAccount = account
            rememberPassword = true
        }
    }

    // MARK: - New Methods for Protection Level Management
    func setProtectionLevel(_ level: ProtectionLevel) {
        protectionLevel = level
        UserDefaults.standard.set(level.rawValue, forKey: "protection.level")
        message = "Mức độ bảo vệ đã thay đổi thành: \(level.name)"
    }

    func updateProtectionStatus() {
        guard let snapshot = snapshot else { return }
        // Update computed statistics
        activeFiltersCount = snapshot.enabledCount
        totalFiltersCount = snapshot.items.count
        builtInRulesCount = Int(snapshot.approximateRuleCount)

        // Calculate estimated stats (simulated for demo)
        requestsToday = Int.random(in: 500...2000)
        blockedAdsToday = Int.random(in: 100...500)
        blockPercentage = Double(blockedAdsToday) / Double(requestsToday) * 100
        blockedDomainsCount = snapshot.items.count
    }

    private func accept(_ value: FilterStatus) {
        snapshot = value
        lastSync = Date()
        stale = false
    }

    func sync(force: Bool = false) async {
        guard let client = client, !busy else { return }
        if !force, !stale, let lastSync = lastSync, Date().timeIntervalSince(lastSync) < ttl { return }
        busy = true
        defer { busy = false }
        do { accept(try await client.status()) }
        catch {
            if !Task.isCancelled { stale = true; message = error.localizedDescription }
        }
    }

    private func withMutation(_ action: (AGHClient, FilterStatus) async throws -> String) async {
        guard let client = client, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            // Always fetch current server state before changing anything.
            let fresh = try await client.status()
            accept(fresh)
            checkResult = nil
            checkedDomain = nil
            let result = try await action(client, fresh)
            // A successful mutation is not displayed as synced until the status read succeeds.
            do {
                accept(try await client.status())
                message = result
            } catch {
                stale = true
                message = result + "\nKhông đọc lại được trạng thái; hãy nhấn Đồng bộ."
            }
        } catch {
            // Even a timed-out mutation could have changed the server. Never assume rollback.
            stale = true
            message = error.localizedDescription + "\nHãy đồng bộ trước khi thao tác lại."
        }
    }

    func add(name: String, rawURL: String, allow: Bool) async {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 120 else { message = "Nhập tên bộ lọc (1–120 ký tự)."; return }
        let url: URL
        do { url = try Validation.httpsURL(rawURL) }
        catch { message = error.localizedDescription; return }
        await withMutation { api, state in
            guard !state.containsURL(url.absoluteString, allow: allow) else { throw FilterError.duplicate }
            try await api.addList(name: trimmed, url: url, allow: allow)
            return "Đã gửi bộ lọc đến AdGuard Home."
        }
    }

    func toggle(_ item: FilterItem, enabled: Bool) async {
        await withMutation { api, state in
            let current = try state.find(item.id)
            guard current.filter.url == item.filter.url else { throw FilterError.staleList }
            if current.filter.enabled == enabled { return "Bộ lọc đã có trạng thái yêu cầu." }
            try await api.setEnabled(current, enabled: enabled)
            return enabled ? "Đã bật bộ lọc trên máy chủ." : "Đã tắt bộ lọc trên máy chủ."
        }
    }

    func delete(_ item: FilterItem) async {
        await withMutation { api, state in
            let current = try state.find(item.id)
            guard current.filter.url == item.filter.url else { throw FilterError.staleList }
            try await api.remove(current)
            return "Đã gỡ bộ lọc khỏi máy chủ."
        }
    }

    func setFilteringEnabled(_ enabled: Bool) async {
        await withMutation { api, state in
            guard let interval = state.interval else { throw FilterError.intervalUnavailable }
            if state.enabled != enabled { try await api.setFilteringEnabled(enabled, preservingInterval: interval) }
            return enabled ? "Đã bật lọc trên máy chủ." : "Đã tắt lọc trên máy chủ."
        }
    }

    func updateLists() async {
        await withMutation { api, state in
            var count = 0
            if state.filters.contains(where: { $0.enabled }) {
                count += try await api.refresh(allow: false)
            }
            if state.whitelistFilters.contains(where: { $0.enabled }) {
                count += try await api.refresh(allow: true)
            }
            return "Máy chủ báo \(count) danh sách được cập nhật. Dùng lịch cập nhật và giới hạn tần suất của AdGuard Home."
        }
    }

    func addDomain(_ input: String, allow: Bool) async {
        await withMutation { api, state in
            guard let rules = state.userRules else { throw FilterError.customRulesUnavailable }
            let new = try DomainRule.adding(rules, domain: input, allow: allow)
            if new != rules { try await api.setRules(new) }
            return new == rules ? "Quy tắc đã tồn tại." : "Đã thêm quy tắc tùy chỉnh."
        }
    }

    func deleteDomain(_ rule: String) async {
        await withMutation { api, state in
            guard let rules = state.userRules else { throw FilterError.customRulesUnavailable }
            let new = DomainRule.removing(rules, rule: rule)
            if new != rules { try await api.setRules(new) }
            return "Đã yêu cầu gỡ quy tắc."
        }
    }

    func check(_ domain: String, type: String) async {
        guard let client = client, !busy else { return }
        busy = true
        defer { busy = false }
        checkResult = nil
        checkedDomain = nil
        do {
            let host = try Validation.domain(domain)
            let result = try await client.check(host, qtype: type)
            checkResult = result
            checkedDomain = host + " (" + type + ")"
        } catch {
            message = error.localizedDescription
        }
    }
}

private enum FilterConfirmation {
    case global(Bool)
    case preset(FilterPreset)
    case custom(String, String, Bool)
    case remove(FilterItem)
}

@MainActor
struct FilterManagerView: View {
    @ObservedObject var model: FilterManager
    @State private var newName = ""
    @State private var newURL = ""
    @State private var isAllow = false
    @State private var pending: FilterConfirmation?
    @State private var search = ""

    private var visibleItems: [FilterItem] {
        let items = model.snapshot?.items ?? []
        guard !search.isEmpty else { return items }
        return items.filter { $0.filter.name.localizedCaseInsensitiveContains(search) || $0.filter.url.localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        List {
            Section {
                if let server = model.connectedURL {
                    Label("Đã kết nối AdGuard Home", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(server).font(.caption.monospaced()).textSelection(.enabled)
                    Button("Ngắt kết nối quản trị", role: .cancel) { model.disconnect() }
                        .disabled(model.busy)
                } else {
                    Group {
                        TextField("https://dns.example.com", text: $model.adminURL)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                        TextField("Tên đăng nhập", text: $model.username)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        SecureField("Mật khẩu", text: $model.password)
                        Toggle("Lưu mật khẩu vào Keychain", isOn: $model.rememberPassword)
                    }
                    .disabled(model.busy)
                    Button {
                        Task { await model.connect() }
                    } label: {
                        Label("Kết nối AdGuard Home", systemImage: "link")
                    }
                    .disabled(model.busy || model.adminURL.isEmpty || model.username.isEmpty || model.password.isEmpty)
                }
                Button("Xóa mật khẩu đã lưu", role: .destructive) { model.forgetPassword() }
                    .disabled(model.busy)
            } header: { Text("Máy chủ quản lý bộ lọc") } footer: {
                Text("Chỉ kết nối máy chủ riêng mà bạn quản trị qua HTTPS có chứng chỉ hợp lệ. AdGuard DNS công cộng không cung cấp API này. Để dùng các bộ lọc trên iPhone, đặt endpoint DoH của cùng máy chủ trong tab DNS. Các thay đổi có thể ảnh hưởng những thiết bị khác dùng máy chủ.")
            }

            if let state = model.snapshot {
                Section {
                    if model.stale {
                        Label("Dữ liệu cũ – hãy đồng bộ lại", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                    LabeledContent("Lọc trên máy chủ", value: state.enabled ? "Đang bật" : "Đang tắt")
                    if let interval = state.interval {
                        LabeledContent("Lịch cập nhật", value: interval == 0 ? "Thủ công" : "\(interval) giờ")
                        Button(state.enabled ? "Tắt lọc toàn máy chủ" : "Bật lọc toàn máy chủ", role: state.enabled ? .destructive : nil) {
                            pending = .global(!state.enabled)
                        }
                        .disabled(model.busy || model.stale)
                    }
                    LabeledContent("Danh sách đã bật", value: "\(state.enabledCount)/\(state.items.count)")
                    LabeledContent("Tổng quy tắc (có thể trùng)", value: state.approximateRuleCount.formatted())
                    if let last = model.lastSync { LabeledContent("Đồng bộ lần cuối", value: last.formatted(date: .omitted, time: .shortened)) }
                    Button {
                        Task { await model.sync(force: true) }
                    } label: { Label("Đồng bộ trạng thái", systemImage: "arrow.clockwise") }
                        .disabled(model.busy)
                    Button {
                        Task { await model.updateLists() }
                    } label: { Label("Cập nhật bộ lọc trên máy chủ", systemImage: "arrow.down.circle") }
                        .disabled(model.busy || model.stale || state.enabledCount == 0)
                } header: { Text("Tổng quan") } footer: {
                    Text("AdGuard Home tự cập nhật theo lịch trên máy chủ. iPhone chỉ tải metadata và không chạy tác vụ cập nhật nền.")
                }

                Section {
                    TextField("Tìm bộ lọc", text: $search)
                    if visibleItems.isEmpty { Text("Không có bộ lọc phù hợp").foregroundStyle(.secondary) }
                    ForEach(visibleItems) { item in
                        VStack(alignment: .leading, spacing: 7) {
                            Toggle(isOn: Binding(get: { item.filter.enabled }, set: { enabled in
                                Task { await model.toggle(item, enabled: enabled) }
                            })) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.filter.name).font(.headline)
                                    Text((item.isAllow ? "Cho phép" : "Chặn") + " · " + item.filter.rulesCount.formatted() + " quy tắc")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            .disabled(model.busy || model.stale)
                            Text(item.filter.url).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                .lineLimit(2).textSelection(.enabled)
                            if let time = item.filter.lastUpdated, !time.isEmpty {
                                Text(time).font(.caption2).foregroundStyle(.secondary)
                            }
                            Button("Gỡ danh sách", role: .destructive) { pending = .remove(item) }
                                .font(.caption).buttonStyle(.borderless).disabled(model.busy || model.stale)
                        }
                    }
                } header: { Text("Danh sách đang quản lý") }

                Section {
                    ForEach(FilterPreset.catalog) { preset in
                        let exists = state.containsURL(preset.url, allow: false)
                        Button {
                            pending = .preset(preset)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(preset.name).font(.headline)
                                    Text(preset.note).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: exists ? "checkmark.circle.fill" : "plus.circle")
                                    .foregroundStyle(exists ? Color.green : Color.accentColor)
                            }
                        }
                        .disabled(exists || model.busy || model.stale)
                    }
                } header: { Text("Bộ lọc gợi ý") } footer: {
                    Text("Không bật tất cả một cách mặc định. Chọn phiên bản phù hợp, tránh chồng lặp OISD Small/Big hoặc HaGeZi Light/Normal; nếu gặp lỗi website, thử tắt bộ lọc mới thêm trước.")
                }

                Section {
                    TextField("Tên bộ lọc", text: $newName)
                    TextField("https://…/filter.txt", text: $newURL)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Toggle("Danh sách cho phép (allowlist)", isOn: $isAllow)
                    Button {
                        pending = .custom(newName, newURL, isAllow)
                    } label: {
                        Label("Thêm URL tùy chỉnh", systemImage: "plus")
                    }
                    .disabled(model.busy || model.stale || newName.isEmpty || newURL.isEmpty)
                } header: { Text("URL DNS filter tùy chỉnh") } footer: {
                    Text("Chỉ dùng danh sách DNS đáng tin cậy. AdGuard Home sẽ tải URL bạn cung cấp; không dùng bộ lọc trình duyệt có quy tắc CSS/JavaScript ở tầng DNS.")
                }
            }
        }
        .navigationTitle("Bộ lọc")
        .onChange(of: model.adminURL) { _ in model.credentialInputChanged() }
        .onChange(of: model.username) { _ in model.credentialInputChanged() }
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) { if model.busy { ProgressView() } }
        }
        .refreshable { await model.sync(force: true) }
        .task { await model.sync() }
        .confirmationDialog("Xác nhận thay đổi trên máy chủ", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }), titleVisibility: .visible, presenting: pending) { action in
            switch action {
            case .global(let enabled):
                Button(enabled ? "Bật lọc toàn máy chủ" : "Tắt lọc toàn máy chủ", role: enabled ? nil : .destructive) {
                    Task { await model.setFilteringEnabled(enabled) }
                }
            case .preset(let preset):
                Button("Thêm " + preset.name) {
                    Task { await model.add(name: preset.name, rawURL: preset.url, allow: false) }
                }
            case .custom(let name, let url, let allow):
                Button("Thêm " + name) {
                    Task { await model.add(name: name, rawURL: url, allow: allow) }
                }
            case .remove(let item):
                Button("Gỡ " + item.filter.name, role: .destructive) {
                    Task { await model.delete(item) }
                }
            }
            Button("Hủy", role: .cancel) {}
        } message: { action in
            switch action {
            case .preset(let preset): Text("Máy chủ sẽ tải: " + preset.url)
            case .custom(_, let url, _): Text("Máy chủ sẽ tải URL này. Chỉ xác nhận nguồn đáng tin cậy: " + url)
            case .global, .remove: Text("Thay đổi có thể ảnh hưởng các thiết bị khác sử dụng máy chủ.")
            }
        }
    }
}

private enum RuleConfirmation {
    case add(String, Bool)
    case remove(String)
}

@MainActor
struct RuleManagerView: View {
    @ObservedObject var model: FilterManager
    @State private var domain = ""
    @State private var allow = true
    @State private var checkDomain = ""
    @State private var queryType = "A"
    @State private var pending: RuleConfirmation?

    private var simpleRules: [String] {
        Array(Set((model.snapshot?.userRules ?? []).filter { DomainRule.parse($0) != nil })).sorted()
    }

    var body: some View {
        List {
            if !model.connected {
                Section {
                    Label("Chưa kết nối AdGuard Home", systemImage: "info.circle")
                    Text("Kết nối ở tab Bộ lọc để quản lý ngoại lệ và kiểm tra domain. DNS công cộng không hỗ trợ thêm rule riêng từ app.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } else {
                // MARK: - Quick Rules Section
                Section {
                    VStack(spacing: 12) {
                        ForEach(availableQuickRules.prefix(3), id: \.id) { rule in
                            Button(action: {
                                // Add quick rule
                                for r in rule.rules {
                                    domain = r
                                    allow = !r.hasPrefix("@@")
                                    pending = .add(domain, allow)
                                }
                            }) {
                                HStack {
                                    Image(systemName: rule.icon)
                                        .foregroundColor(.blue)
                                        .frame(width: 20)

                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(rule.title)
                                            .font(.caption.bold())
                                            .foregroundColor(.primary)
                                        Text(rule.description)
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                            .lineLimit(1)
                                    }

                                    Spacer()

                                    Text("Thêm")
                                        .font(.caption.bold())
                                        .foregroundColor(.blue)
                                }
                                .padding(8)
                                .background(Color(.systemGray6))
                                .cornerRadius(6)
                            }
                        }
                    }
                } header: { Text("Quy tắc Nhanh") } footer: {
                    Text("Chọn từ các quy tắc được tối ưu hóa sẵn")
                        .font(.caption)
                }
                Section {
                    if model.stale {
                        Label("Trạng thái cũ – đồng bộ ở tab Bộ lọc", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                    TextField("example.com", text: $domain)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Picker("Hành động", selection: $allow) {
                        Text("Cho phép").tag(true)
                        Text("Chặn").tag(false)
                    }.pickerStyle(.segmented)
                    Button { pending = .add(domain, allow) } label: { Label("Thêm quy tắc domain", systemImage: "plus.circle") }
                        .disabled(model.busy || model.stale || domain.isEmpty || model.snapshot?.userRules == nil)
                } header: { Text("Whitelist / blacklist") } footer: {
                    Text("Các quy tắc được lưu trên AdGuard Home, áp dụng theo cấu hình máy chủ. Không ghi đè các quy tắc nâng cao hiện có; các quản trị viên nên tránh chỉnh đồng thời.")
                }

                Section {
                    if model.snapshot?.userRules == nil {
                        Text("API không trả user_rules; chỉnh sửa đã bị khóa.").foregroundStyle(.secondary)
                    } else if simpleRules.isEmpty {
                        Text("Chưa có quy tắc domain đơn giản").foregroundStyle(.secondary)
                    }
                    ForEach(simpleRules, id: \.self) { rule in
                        if let parsed = DomainRule.parse(rule) {
                            HStack {
                                Image(systemName: parsed.allow ? "checkmark.circle" : "nosign")
                                    .foregroundStyle(parsed.allow ? Color.green : Color.red)
                                Text(parsed.domain)
                                Spacer()
                                Button(role: .destructive) { pending = .remove(rule) } label: {
                                    Image(systemName: "trash")
                                }.buttonStyle(.borderless).disabled(model.busy || model.stale)
                                    .accessibilityLabel("Gỡ quy tắc " + parsed.domain)
                            }
                        }
                    }
                    if let rules = model.snapshot?.userRules {
                        let other = rules.filter { DomainRule.parse($0) == nil }.count
                        if other > 0 { Text("\(other) quy tắc nâng cao / ghi chú được giữ nguyên.").font(.caption).foregroundStyle(.secondary) }
                    }
                } header: { Text("Quy tắc domain") }

                Section {
                    TextField("Tên miền cần kiểm tra", text: $checkDomain)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Picker("Loại truy vấn", selection: $queryType) {
                        Text("A (IPv4)").tag("A")
                        Text("AAAA (IPv6)").tag("AAAA")
                    }
                    Button {
                        Task { await model.check(checkDomain, type: queryType) }
                    } label: { Label("Kiểm tra quy tắc trên server", systemImage: "magnifyingglass") }
                        .disabled(model.busy || checkDomain.isEmpty)
                    if let result = model.checkResult, let checked = model.checkedDomain {
                        Text(checked).font(.headline)
                        Text(result.summary)
                        Text(result.reason).font(.caption.monospaced()).foregroundStyle(.secondary)
                        ForEach(Array((result.rules ?? []).prefix(15).enumerated()), id: \.offset) { entry in
                            if let rule = entry.element.text { Text(rule).font(.caption.monospaced()).textSelection(.enabled) }
                        }
                    }
                } header: { Text("Kiểm tra domain") } footer: {
                    Text("Đây là kết quả API kiểm tra quy tắc chung, không chứng minh DNS trên iPhone đã đi qua máy chủ hoặc phản ánh ngoại lệ riêng của từng client.")
                }
            }
        }
        .navigationTitle("Quy tắc")
        .toolbar { ToolbarItem(placement: .navigationBarTrailing) { if model.busy { ProgressView() } } }
        .task { await model.sync() }
        .confirmationDialog("Xác nhận quy tắc trên máy chủ", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }), titleVisibility: .visible, presenting: pending) { action in
            switch action {
            case .add(let domain, let allow):
                Button(allow ? "Cho phép domain" : "Chặn domain") {
                    Task { await model.addDomain(domain, allow: allow) }
                }
            case .remove(let rule):
                Button("Gỡ quy tắc", role: .destructive) {
                    Task { await model.deleteDomain(rule) }
                }
            }
            Button("Hủy", role: .cancel) {}
        } message: { action in
            switch action {
            case .add(let domain, _): Text(domain + " · Thay đổi có thể ảnh hưởng các thiết bị khác dùng máy chủ.")
            case .remove(let rule): Text(rule)
            }
        }
    }
}
