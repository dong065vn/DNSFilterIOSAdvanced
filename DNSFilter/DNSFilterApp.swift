import SwiftUI
import NetworkExtension
import UIKit
import Network

private let defaultEndpoint = "https://dns.adguard-dns.com/dns-query"
private let defaultAddresses = ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]
private let familyEndpoint = "https://family.adguard-dns.com/dns-query"
private let familyAddresses = ["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"]

enum Resolver: String, CaseIterable, Identifiable {
    case standard = "AdGuard DNS"
    case family = "AdGuard Family"
    case custom = "DNS riêng"
    var id: String { rawValue }
}

enum NativeDNSTransport: String, CaseIterable, Identifiable {
    case https = "DoH (HTTPS)"
    case tls = "DoT (TLS)"
    var id: String { rawValue }
}

struct Config {
    let label: String
    let url: URL
    let addresses: [String]
    let transport: NativeDNSTransport
    let serverName: String?

    static func make(_ resolver: Resolver, custom: String, transport: NativeDNSTransport = .https,
                     customTLSHost: String = "", customTLSAddresses: String = "") throws -> Config {
        let addresses: [String]
        if transport == .tls {
            let host: String
            switch resolver {
            case .standard: host = "dns.adguard-dns.com"; addresses = defaultAddresses
            case .family: host = "family.adguard-dns.com"; addresses = familyAddresses
            case .custom:
                host = try Validation.domain(customTLSHost)
                addresses = customTLSAddresses.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
                guard !addresses.isEmpty, addresses.allSatisfy({ IPv4Address($0) != nil || IPv6Address($0) != nil }) else {
                    throw NSError(domain: "DNSFilter", code: 1, userInfo: [NSLocalizedDescriptionKey: "DoT riêng cần ít nhất một địa chỉ IPv4 hoặc IPv6 hợp lệ, phân cách bằng dấu phẩy hoặc khoảng trắng."])
                }
            }
            guard let url = URL(string: "tls://" + host) else { throw FilterError.invalidDomain }
            return Config(label: resolver.rawValue, url: url, addresses: addresses, transport: .tls, serverName: host)
        }
        let input: String
        switch resolver {
        case .standard: input = defaultEndpoint; addresses = defaultAddresses
        case .family: input = familyEndpoint; addresses = familyAddresses
        case .custom: input = custom; addresses = []
        }
        let url = try Validation.httpsURL(input)
        return Config(label: resolver.rawValue, url: url, addresses: addresses, transport: .https, serverName: nil)
    }

    func makeProfile() throws -> URL {
        var settings: [String: Any]
        if transport == .tls, let serverName = serverName {
            settings = ["DNSProtocol": "TLS", "ServerName": serverName]
        } else {
            settings = ["DNSProtocol": "HTTPS", "ServerURL": url.absoluteString]
        }
        if !addresses.isEmpty { settings["ServerAddresses"] = addresses }
        let payload: [String: Any] = [
            "PayloadType": "com.apple.dnsSettings.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": "vn.personal.dnsfilter.profile.dns",
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": label,
            "DNSSettings": settings
        ]
        let profile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": "vn.personal.dnsfilter.profile",
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": "DNS Filter – " + label,
            "PayloadDescription": "Cấu hình DNS mã hóa " + transport.rawValue + ". Có thể gỡ bỏ trong Cài đặt.",
            "PayloadRemovalDisallowed": false,
            "PayloadContent": [payload]
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent("DNSFilter.mobileconfig")
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        return file
    }
}

@MainActor
final class DNSModel: ObservableObject {
    @Published private(set) var status = "Đang kiểm tra…"
    @Published private(set) var configured = false
    @Published private(set) var enabled = false
    @Published private(set) var busy = false
    @Published private(set) var activeEndpoint: String?
    @Published var message: String?
    private let manager = NEDNSSettingsManager.shared()

    func refresh() {
        guard !busy else { return }
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.readState(error)
                self.busy = false
            }
        }
    }

    private func readState(_ error: Error?) {
        if error != nil {
            status = "Không đọc được cấu hình trong app"
            enabled = false
            configured = false
            activeEndpoint = nil
            return
        }
        configured = manager.dnsSettings != nil
        enabled = configured && manager.isEnabled
        if let tls = manager.dnsSettings as? NEDNSOverTLSSettings {
            activeEndpoint = tls.serverName.map { "tls://" + $0 }
        } else {
            activeEndpoint = (manager.dnsSettings as? NEDNSOverHTTPSSettings)?.serverURL?.absoluteString
        }
        status = enabled ? "Đã bật trong iOS" : (configured ? "Đã lưu, chưa bật" : "Chưa cấu hình")
    }

    func save(_ config: Config) {
        guard !busy else { return }
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let error = error { self.finishError(error); return }
                let sameSettings: Bool
                if config.transport == .tls, let old = self.manager.dnsSettings as? NEDNSOverTLSSettings {
                    sameSettings = old.serverName == config.serverName && Set(old.servers) == Set(config.addresses)
                } else if config.transport == .https, let old = self.manager.dnsSettings as? NEDNSOverHTTPSSettings {
                    sameSettings = old.serverURL == config.url && Set(old.servers) == Set(config.addresses)
                } else {
                    sameSettings = false
                }
                if sameSettings && self.manager.onDemandRules == nil {
                    self.busy = false
                    self.message = "Cấu hình này đã được lưu. Nếu chưa bật, hãy chọn DNS Filter trong Cài đặt iOS."
                    self.refresh()
                    return
                }
                if config.transport == .tls {
                    let settings = NEDNSOverTLSSettings(servers: config.addresses)
                    settings.serverName = config.serverName
                    self.manager.dnsSettings = settings
                } else {
                    let settings = NEDNSOverHTTPSSettings(servers: config.addresses)
                    settings.serverURL = config.url
                    self.manager.dnsSettings = settings
                }
                self.manager.localizedDescription = "DNS Filter – " + config.label
                self.manager.onDemandRules = nil
                self.manager.saveToPreferences { [weak self] error in
                    DispatchQueue.main.async {
                        guard let self = self else { return }
                        if let error = error { self.finishError(error); return }
                        self.busy = false
                        self.message = "Đã lưu. Mở Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → DNS, rồi chọn DNS Filter nếu iOS chưa bật."
                        self.refresh()
                    }
                }
            }
        }
    }

    func remove() {
        guard !busy else { return }
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let error = error { self.finishError(error); return }
                self.manager.removeFromPreferences { [weak self] error in
                    DispatchQueue.main.async {
                        guard let self = self else { return }
                        if let error = error { self.finishError(error); return }
                        self.busy = false
                        self.message = "Đã yêu cầu gỡ cấu hình do app tạo. Profile cài thủ công phải gỡ riêng trong Cài đặt."
                        self.refresh()
                    }
                }
            }
        }
    }

    func removeForLocalFiltering() async throws {
        guard !busy else {
            throw NSError(domain: "DNSFilter", code: 2, userInfo: [NSLocalizedDescriptionKey: "Native DNS đang được cập nhật."])
        }
        busy = true
        defer { busy = false }
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                manager.loadFromPreferences { error in
                    if let error = error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                }
            }
            if manager.dnsSettings != nil {
                // NEDNSSettingsManager only exposes this app's configuration, not other apps' profiles.
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    manager.removeFromPreferences { error in
                        if let error = error { continuation.resume(throwing: error) }
                        else { continuation.resume() }
                    }
                }
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    manager.loadFromPreferences { error in
                        if let error = error { continuation.resume(throwing: error) }
                        else { continuation.resume() }
                    }
                }
            }
            readState(nil)
        } catch {
            readState(error)
            throw error
        }
    }

    private func finishError(_ error: Error) {
        busy = false
        message = "Không thể cập nhật DNS: " + error.localizedDescription + "\nKiểm tra quyền DNS Settings khi ký app, hoặc dùng chức năng xuất profile."
        refresh()
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let file: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [file], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in
            try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
        }
        return controller
    }
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

struct SharedFile: Identifiable {
    let url: URL
    var id: URL { url }
}

@MainActor
struct ContentView: View {
    @StateObject private var manager = FilterManager()
    @StateObject private var local = LocalFilterManager()
    @StateObject private var native = DNSModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        TabView {
            DNSSettingsView(model: native, local: local)
                .tabItem { Label("DNS", systemImage: "shield.lefthalf.filled") }

            protectionTab
                .tabItem { Label("Bảo vệ", systemImage: "shield.fill") }

            filtersTab
                .tabItem { Label("Bộ lọc", systemImage: "list.bullet.rectangle") }

            rulesTab
                .tabItem { Label("Quy tắc", systemImage: "checklist") }

            statsTab
                .tabItem { Label("Thống kê", systemImage: "chart.bar") }
        }
        .task { await local.foreground() }
        .onChange(of: scenePhase) { phase in
            if phase == .active { Task { await local.foreground() } }
        }
        .alert("DNS Filter", isPresented: Binding(get: { local.message != nil || manager.message != nil }, set: {
            if !$0 { local.message = nil; manager.message = nil }
        })) {
            Button("OK", role: .cancel) { local.message = nil; manager.message = nil }
        } message: { Text(local.message ?? manager.message ?? "") }
    }

    private var protectionTab: some View {
        VStack(spacing: 0) {
            LocalModePicker(model: local)
            if local.mode == .local {
                NavigationStack { LocalProtectionView(model: local, native: native) }
            } else {
                ProtectionStatusView(manager: manager)
            }
        }
    }

    private var filtersTab: some View {
        VStack(spacing: 0) {
            LocalModePicker(model: local)
            NavigationStack {
                if local.mode == .local { LocalFiltersView(model: local) }
                else { FilterManagerView(model: manager) }
            }
        }
    }

    private var rulesTab: some View {
        VStack(spacing: 0) {
            LocalModePicker(model: local)
            NavigationStack {
                if local.mode == .local { LocalRulesView(model: local) }
                else { RuleManagerView(model: manager) }
            }
        }
    }

    private var statsTab: some View {
        VStack(spacing: 0) {
            LocalModePicker(model: local)
            if local.mode == .local {
                NavigationStack { LocalStatsView(model: local) }
            } else {
                StatsView(manager: manager)
            }
        }
    }
}

@MainActor
struct DNSSettingsView: View {
    @ObservedObject var model: DNSModel
    @ObservedObject var local: LocalFilterManager
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("resolver") private var resolver: Resolver = .standard
    @AppStorage("customEndpoint") private var customEndpoint = ""
    @AppStorage("nativeDNSTransport") private var transport: NativeDNSTransport = .https
    @AppStorage("customTLSHost") private var customTLSHost = ""
    @AppStorage("customTLSAddresses") private var customTLSAddresses = ""
    @State private var sharedFile: SharedFile?
    @State private var confirmRemove = false
    @State private var probeBusy = false
    @State private var probeResult: String?
    @State private var probeEndpoint: String?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink {
                        LocalProtectionView(model: local, native: model)
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Local VPN — bộ lọc trên thiết bị")
                            Text(local.statusTitle).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Text("Native DNS bên dưới dùng bộ lọc của máy chủ DNS, không dùng danh sách cục bộ. Lưu Native DNS sẽ dừng VPN cục bộ trước.").font(.footnote).foregroundStyle(.secondary)
                } header: { Text("Hai cách cấu hình DNS") }
                Section {
                    VStack(alignment: .leading, spacing: 10) {
                        Label(model.status, systemImage: model.enabled ? "checkmark.shield.fill" : "shield")
                            .font(.title2.bold())
                            .foregroundStyle(model.enabled ? Color.green : Color.primary)
                        if let endpoint = model.activeEndpoint {
                            Text(endpoint).font(.caption.monospaced()).textSelection(.enabled)
                        }
                        Text("Trạng thái chỉ phản ánh cấu hình DNS do ứng dụng quản lý, không xác nhận mọi quảng cáo đã được chặn.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 8)
                } header: { Text("Trạng thái") }

                Section {
                    Picker("Giao thức Native DNS", selection: $transport) {
                        ForEach(NativeDNSTransport.allCases) { item in Text(item.rawValue).tag(item) }
                    }
                    Picker("Máy chủ DNS", selection: $resolver) {
                        ForEach(Resolver.allCases) { option in
                            Text(option.rawValue).tag(option)
                        }
                    }
                    if resolver == .custom && transport == .tls {
                        TextField("Tên máy chủ TLS (dns.example.com)", text: $customTLSHost)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                        TextField("Địa chỉ IP, phân cách bằng dấu phẩy", text: $customTLSAddresses)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Text("DoT dùng cổng 853, xác thực chứng chỉ theo tên máy chủ. Nhập IP của máy chủ để iOS không phải phân giải tên trước.")
                            .font(.footnote).foregroundStyle(.secondary)
                    } else if resolver == .custom {
                        TextField("https://dns.example.com/dns-query", text: $customEndpoint)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        Text("Nhập endpoint DoH của AdGuard Home riêng. Tab Bộ lọc dùng URL quản trị HTTPS của cùng máy chủ.")
                            .font(.footnote).foregroundStyle(.secondary)
                    } else {
                        Text(transport == .tls ? (resolver == .family ? "family.adguard-dns.com:853" : "dns.adguard-dns.com:853") : (resolver == .family ? familyEndpoint : defaultEndpoint))
                            .font(.footnote.monospaced()).textSelection(.enabled)
                        if resolver == .family {
                            Text("Thêm lọc nội dung người lớn và Safe Search khi hỗ trợ.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        withConfig { config in Task { await local.saveNative(config, native: model) } }
                    } label: {
                        Label("Lưu cấu hình DNS", systemImage: "shield.lefthalf.filled")
                    }
                    .disabled(model.busy || local.busy)
                    Button {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url, options: [:], completionHandler: nil)
                        }
                    } label: {
                        Label("Mở Cài đặt ứng dụng", systemImage: "gearshape")
                    }
                    Button(role: .destructive) {
                        confirmRemove = true
                    } label: {
                        Label("Gỡ cấu hình của app", systemImage: "trash")
                    }
                    .disabled(model.busy || local.busy || !model.configured)
                } header: { Text("Cấu hình DNS") } footer: {
                    Text("Sau khi lưu, vào Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → DNS để chọn cấu hình. Việc bật DNS cần sự đồng ý của bạn.")
                }

                if transport == .https {
                Section {
                    Button {
                        withConfig { config in
                            Task { await runProbe(config) }
                        }
                    } label: {
                        Label("Kiểm tra endpoint DoH", systemImage: "speedometer")
                    }
                    .disabled(probeBusy)
                    if probeBusy { ProgressView("Đang truy vấn example.com…") }
                    if let probeResult = probeResult {
                        Text(probeResult).font(.callout)
                        if let probeEndpoint = probeEndpoint {
                            // Display only the hostname, not a potentially private path or query.
                            Text(probeEndpoint).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } header: { Text("Kiểm tra kết nối") } footer: {
                    Text("Gửi một truy vấn HTTPS trực tiếp tới DNS được chọn và đo thời gian phản hồi, không chạy nền. Kết quả không đo độ trễ toàn hệ thống và không xác minh DNS đang được iOS sử dụng.")
                }
                } else {
                    Section("Kiểm tra kết nối") {
                        Text("Công cụ kiểm tra hiện chỉ gửi truy vấn DoH. Với DoT, hãy kiểm tra cấu hình và kết nối thực tế trong iOS; ứng dụng không giả lập kết quả kiểm tra TLS.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }

                Section {
                    Button {
                        withConfig { config in sharedFile = SharedFile(url: try config.makeProfile()) }
                    } label: {
                        Label("Xuất file .mobileconfig", systemImage: "square.and.arrow.up")
                    }
                    Text("Lưu hoặc chia sẻ profile, mở trên iPhone và cài thủ công. Profile không ký số; có thể gỡ bất cứ lúc nào. Tắt VPN cục bộ trước khi bật profile; app không thể gỡ profile do bạn cài thủ công.")
                        .font(.footnote).foregroundStyle(.secondary)
                } header: { Text("Profile dự phòng") }

                Section {
                    Link("Bộ lọc AdGuardSDNSFilter", destination: URL(string: "https://github.com/AdguardTeam/AdGuardSDNSFilter")!)
                    Link("DNS công cộng của AdGuard", destination: URL(string: "https://adguard-dns.io/en/public-dns.html")!)
                    Link("Trang kiểm tra AdGuard", destination: URL(string: "https://adguard.com/en/test.html")!)
                    Text("Native DNS hỗ trợ DoH/DoT và không ghi nhật ký trong app. Local VPN thử nghiệm tải danh sách DNS, lọc và lưu nhật ký cục bộ khi truy vấn đi qua extension. AdGuard Home quản trị bộ lọc trên máy chủ qua API. DNS công cộng không nhận URL bộ lọc tùy chỉnh. DNS không chặn được mọi quảng cáo. Đây không phải ứng dụng chính thức của AdGuard.")
                        .font(.footnote).foregroundStyle(.secondary)
                } header: { Text("Thông tin") }
            }
            .navigationTitle("DNS Filter")
            .refreshable { model.refresh() }
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    if model.busy { ProgressView() }
                    else { Button { model.refresh() } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Làm mới trạng thái") }
                }
            }
            .alert("DNS Filter", isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })) {
                Button("OK", role: .cancel) { model.message = nil }
            } message: {
                Text(model.message ?? "")
            }
            .confirmationDialog("Gỡ cấu hình DNS do app tạo?", isPresented: $confirmRemove, titleVisibility: .visible) {
                Button("Gỡ cấu hình", role: .destructive) { model.remove() }
                Button("Hủy", role: .cancel) {}
            }
            .sheet(item: $sharedFile) { file in ShareSheet(file: file.url) }
        }
        .onChange(of: resolver) { _ in if !probeBusy { probeResult = nil } }
        .onChange(of: customEndpoint) { _ in if !probeBusy { probeResult = nil } }
        .onChange(of: transport) { _ in if !probeBusy { probeResult = nil } }
        .onAppear { model.refresh() }
        .onChange(of: scenePhase) { phase in if phase == .active { model.refresh() } }
    }

    @MainActor
    private func runProbe(_ config: Config) async {
        guard !probeBusy else { return }
        probeBusy = true
        defer { probeBusy = false }
        probeResult = nil
        probeEndpoint = config.url.host
        do {
            let result = try await DNSProbe.run(url: config.url)
            guard transport == .https, (try? currentConfig().url) == config.url else { return }
            let time = result.milliseconds.formatted(.number.precision(.fractionLength(0)))
            if result.rcode == 0 && result.answers > 0 {
                probeResult = "Phản hồi DNS hợp lệ · " + time + " ms · " + result.answers.formatted() + " bản ghi trả lời"
            } else {
                probeResult = "Có phản hồi DNS · " + time + " ms · RCODE " + result.rcode.formatted() + " · " + result.answers.formatted() + " bản ghi"
            }
        } catch {
            if transport == .https, (try? currentConfig().url) == config.url {
                probeResult = "Kiểm tra không thành công: " + error.localizedDescription
            }
        }
    }

    private func withConfig(_ action: (Config) throws -> Void) {
        do { try action(currentConfig()) }
        catch { model.message = error.localizedDescription }
    }

    private func currentConfig() throws -> Config {
        try Config.make(resolver, custom: customEndpoint, transport: transport,
                        customTLSHost: customTLSHost, customTLSAddresses: customTLSAddresses)
    }
}

@main
struct DNSFilterApp: App {
    var body: some Scene {
        WindowGroup { ContentView().tint(Color(red: 0.08, green: 0.55, blue: 0.42)) }
    }
}
