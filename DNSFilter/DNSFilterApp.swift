import SwiftUI
import NetworkExtension
import UIKit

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

struct Config {
    let label: String
    let url: URL
    let addresses: [String]

    static func make(_ resolver: Resolver, custom: String) throws -> Config {
        let input: String
        let addresses: [String]
        switch resolver {
        case .standard: input = defaultEndpoint; addresses = defaultAddresses
        case .family: input = familyEndpoint; addresses = familyAddresses
        case .custom: input = custom; addresses = []
        }
        let url = try Validation.httpsURL(input)
        return Config(label: resolver.rawValue, url: url, addresses: addresses)
    }

    func makeProfile() throws -> URL {
        var settings: [String: Any] = ["DNSProtocol": "HTTPS", "ServerURL": url.absoluteString]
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
            "PayloadDescription": "Cấu hình DNS-over-HTTPS. Có thể gỡ bỏ trong Cài đặt.",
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
        activeEndpoint = (manager.dnsSettings as? NEDNSOverHTTPSSettings)?.serverURL?.absoluteString
        status = enabled ? "Đã bật trong iOS" : (configured ? "Đã lưu, chưa bật" : "Chưa cấu hình")
    }

    func save(_ config: Config) {
        guard !busy else { return }
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let error = error { self.finishError(error); return }
                if let old = self.manager.dnsSettings as? NEDNSOverHTTPSSettings,
                   old.serverURL == config.url, Set(old.servers) == Set(config.addresses),
                   self.manager.onDemandRules == nil {
                    self.busy = false
                    self.message = "Cấu hình này đã được lưu. Nếu chưa bật, hãy chọn DNS Filter trong Cài đặt iOS."
                    self.refresh()
                    return
                }
                let settings = NEDNSOverHTTPSSettings(servers: config.addresses)
                settings.serverURL = config.url
                self.manager.dnsSettings = settings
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

    var body: some View {
        TabView {
            DNSSettingsView()
                .tabItem { Label("DNS", systemImage: "shield.lefthalf.filled") }

            ProtectionStatusView(manager: manager)
                .tabItem { Label("Bảo vệ", systemImage: "shield.fill") }

            NavigationStack { FilterManagerView(model: manager) }
                .tabItem { Label("Bộ lọc", systemImage: "list.bullet.rectangle") }

            NavigationStack { RuleManagerView(model: manager) }
                .tabItem { Label("Quy tắc", systemImage: "checklist") }

            StatsView(manager: manager)
                .tabItem { Label("Thống kê", systemImage: "chart.bar") }
        }
        .alert("AdGuard Home", isPresented: Binding(get: { manager.message != nil }, set: { if !$0 { manager.message = nil } })) {
            Button("OK", role: .cancel) { manager.message = nil }
        } message: { Text(manager.message ?? "") }
    }
}

@MainActor
struct DNSSettingsView: View {
    @StateObject private var model = DNSModel()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("resolver") private var resolver: Resolver = .standard
    @AppStorage("customEndpoint") private var customEndpoint = ""
    @State private var sharedFile: SharedFile?
    @State private var confirmRemove = false
    @State private var probeBusy = false
    @State private var probeResult: String?
    @State private var probeEndpoint: String?

    var body: some View {
        NavigationStack {
            List {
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
                    Picker("Máy chủ DNS", selection: $resolver) {
                        ForEach(Resolver.allCases) { option in
                            Text(option.rawValue).tag(option)
                        }
                    }
                    if resolver == .custom {
                        TextField("https://dns.example.com/dns-query", text: $customEndpoint)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        Text("Nhập endpoint DoH của AdGuard Home riêng. Tab Bộ lọc dùng URL quản trị HTTPS của cùng máy chủ.")
                            .font(.footnote).foregroundStyle(.secondary)
                    } else {
                        Text(resolver == .family ? familyEndpoint : defaultEndpoint)
                            .font(.footnote.monospaced()).textSelection(.enabled)
                        if resolver == .family {
                            Text("Thêm lọc nội dung người lớn và Safe Search khi hỗ trợ.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        withConfig { model.save($0) }
                    } label: {
                        Label("Lưu cấu hình DNS", systemImage: "shield.lefthalf.filled")
                    }
                    .disabled(model.busy)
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
                    .disabled(model.busy || !model.configured)
                } header: { Text("Cấu hình DNS") } footer: {
                    Text("Sau khi lưu, vào Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → DNS để chọn cấu hình. Việc bật DNS cần sự đồng ý của bạn.")
                }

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

                Section {
                    Button {
                        withConfig { config in sharedFile = SharedFile(url: try config.makeProfile()) }
                    } label: {
                        Label("Xuất file .mobileconfig", systemImage: "square.and.arrow.up")
                    }
                    Text("Lưu hoặc chia sẻ profile, mở trên iPhone và cài thủ công. Profile không ký số; có thể gỡ bất cứ lúc nào.")
                        .font(.footnote).foregroundStyle(.secondary)
                } header: { Text("Profile dự phòng") }

                Section {
                    Link("Bộ lọc AdGuardSDNSFilter", destination: URL(string: "https://github.com/AdguardTeam/AdGuardSDNSFilter")!)
                    Link("DNS công cộng của AdGuard", destination: URL(string: "https://adguard-dns.io/en/public-dns.html")!)
                    Link("Trang kiểm tra AdGuard", destination: URL(string: "https://adguard.com/en/test.html")!)
                    Text("v2.0 · Không tạo VPN tunnel, không tải toàn bộ filter vào RAM và không ghi nhật ký truy vấn. Tab Bộ lọc quản lý AdGuard Home qua API; DNS công cộng dùng bộ lọc của nhà cung cấp, không nhận URL tùy chỉnh. DNS không chặn được mọi quảng cáo. Đây không phải ứng dụng chính thức của AdGuard.")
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
            guard (try? Config.make(resolver, custom: customEndpoint).url) == config.url else { return }
            let time = result.milliseconds.formatted(.number.precision(.fractionLength(0)))
            if result.rcode == 0 && result.answers > 0 {
                probeResult = "Phản hồi DNS hợp lệ · " + time + " ms · " + result.answers.formatted() + " bản ghi trả lời"
            } else {
                probeResult = "Có phản hồi DNS · " + time + " ms · RCODE " + result.rcode.formatted() + " · " + result.answers.formatted() + " bản ghi"
            }
        } catch {
            if (try? Config.make(resolver, custom: customEndpoint).url) == config.url {
                probeResult = "Kiểm tra không thành công: " + error.localizedDescription
            }
        }
    }

    private func withConfig(_ action: (Config) throws -> Void) {
        do { try action(Config.make(resolver, custom: customEndpoint)) }
        catch { model.message = error.localizedDescription }
    }
}

@main
struct DNSFilterApp: App {
    var body: some Scene {
        WindowGroup { ContentView().tint(Color(red: 0.08, green: 0.55, blue: 0.42)) }
    }
}
