import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct LocalModePicker: View {
    @ObservedObject var model: LocalFilterManager

    var body: some View {
        Picker("Chế độ bộ lọc", selection: Binding(get: { model.mode }, set: { value in
            Task { await model.selectMode(value) }
        })) {
            ForEach(LocalFilterMode.allCases) { mode in Text(mode.title).tag(mode) }
        }
        .pickerStyle(.segmented)
        .padding(.horizontal)
        .padding(.top, 8)
        .disabled(model.busy)
    }
}

@MainActor
struct LocalOperationNotice: View {
    @ObservedObject var model: LocalFilterManager

    var body: some View {
        if let error = model.availabilityError {
            Section("Không truy cập được bộ lọc cục bộ") {
                Text(error).foregroundStyle(.red)
                Button("Thử tải lại") { Task { await model.foreground() } }.disabled(model.busy)
                NavigationLink("Xem quyền của bản ký") { SigningReportView() }
            }
        }
        if let notice = model.notice {
            Section { Text(notice).font(.footnote).foregroundStyle(.secondary) }
        }
        if model.busy { Section { ProgressView("Đang xử lý…") } }
    }
}

@MainActor
struct LocalProtectionView: View {
    @ObservedObject var model: LocalFilterManager
    @ObservedObject var native: DNSModel
    @State private var confirmStart = false
    @State private var upstream = ""
    @State private var editingUpstream = false

    var body: some View {
        List {
            statusSection
            LocalOperationNotice(model: model)
            upstreamSection
            limitationsSection
            signingSection
        }
        .navigationTitle("Bảo vệ cục bộ")
        .scrollDismissesKeyboard(.interactively)
        .refreshable { await model.foreground() }
        .onAppear { if !editingUpstream { upstream = model.configuration.upstreamURL } }
        .onChange(of: model.configuration.upstreamURL) { value in if !editingUpstream { upstream = value } }
        .confirmationDialog("Bật Local VPN thử nghiệm?", isPresented: $confirmStart, titleVisibility: .visible) {
            Button("Gỡ Native DNS của app và bật VPN") { Task { await model.start(native: native) } }
            Button("Hủy", role: .cancel) {}
        } message: {
            Text("Cấu hình Native DNS do app tạo sẽ bị gỡ để tránh xung đột. iOS có thể hỏi quyền thêm VPN. Profile DNS cài thủ công phải tự tắt; VPN khác có thể bị ngắt. Apple không hỗ trợ Packet Tunnel như cơ chế chặn DNS toàn hệ thống. Đây là thử nghiệm, không cam kết lọc mọi kết nối.")
        }
    }

    private var statusSection: some View {
        Section("Trạng thái do iOS báo") {
            Label(model.statusTitle, systemImage: model.connected ? "checkmark.shield.fill" : "shield")
                .font(.headline).foregroundStyle(model.connected ? Color.green : Color.primary)
            Text("Kết nối VPN không chứng minh mọi truy vấn DNS đi qua bộ lọc.").font(.footnote).foregroundStyle(.secondary)
            if model.hasActiveConnection {
                Button("Tắt VPN cục bộ", role: .destructive) { Task { await model.stop() } }.disabled(model.busy)
            } else {
                Button("Bật VPN cục bộ…") { confirmStart = true }.disabled(model.busy || native.busy || !model.loaded)
            }
            if model.configuration.lists.isEmpty && model.configuration.blacklist.isEmpty {
                Text("Chưa cài danh sách chặn. Hãy thêm bộ lọc ở tab Bộ lọc; VPN không tự tải danh sách mặc định.").font(.footnote)
            }
        }
    }

    private var upstreamSection: some View {
        Section {
            TextField("https://1.1.1.1/dns-query", text: $upstream, onEditingChanged: { editingUpstream = $0 })
                .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                .disabled(!model.canEdit)
            Button("Lưu DNS chuyển tiếp") { Task { await model.setUpstream(upstream) } }
                .disabled(!model.canEdit || upstream == model.configuration.upstreamURL)
        } header: { Text("DNS-over-HTTPS chuyển tiếp") } footer: {
            Text("Chỉ nhận URL HTTPS có host là địa chỉ IP để tránh vòng lặp phân giải DNS (IPv6 đặt trong [ ]). Máy chủ phải có chứng chỉ TLS hợp lệ cho IP; không tắt kiểm tra chứng chỉ. DNS không bị chặn được gửi đến máy chủ này, không phải AdGuard Home đang quản trị.")
        }
    }

    private var limitationsSection: some View {
        Section("Giới hạn thử nghiệm") {
            Text("Chỉ lọc DNS được iOS chuyển đến địa chỉ DNS ảo. Không tạo default route, không chặn hoặc giải mã lưu lượng HTTPS của ứng dụng.")
            Text("DoH/DoT riêng trong ứng dụng, iCloud Private Relay, DNS cache, kết nối IP trực tiếp và VPN khác có thể đi vòng bộ lọc. DNS không chặn được quảng cáo cùng tên miền với nội dung (ví dụ nhiều quảng cáo video), cũng không ẩn phần tử trang web.")
            Text("Không tự bật lại Native DNS khi tắt VPN. Có thể bật lại ở tab DNS. Profile DNS cài thủ công phải quản lý trong Cài đặt iOS.")
        }.font(.footnote)
    }

    private var signingSection: some View {
        Section("Yêu cầu ký và quyền iOS") {
            Text("App và Packet Tunnel extension phải được ký với quyền Network Extension (packet-tunnel-provider) và cùng App Group. Bản IPA chưa ký hoặc dịch vụ ký không cấp các quyền này sẽ không chạy được. Không chỉ đổi tên bundle hoặc bật một công tắc trong giao diện.")
            Text("Apple không hỗ trợ dùng Packet Tunnel làm cơ chế chặn DNS toàn hệ thống. Hoạt động thực tế phụ thuộc iOS, chữ ký và các cấu hình VPN/DNS khác. Không cần MDM; đây không phải DNS Proxy extension.")
            NavigationLink("Xem quyền của bản ký") { SigningReportView() }
        }.font(.footnote)
    }
}

/// Shows what the installed signature allows, so the user knows what their signing method left out.
struct SigningReportView: View {
    var body: some View {
        let app = SigningInfo.entitlements(of: .main)
        let tunnel = SigningInfo.tunnelExtension()
        let tunnelRights = tunnel.flatMap { SigningInfo.entitlements(of: $0) }
        let group = SigningInfo.sharedContainer()?.group
        List {
            Section("Trên máy này") {
                row("Mở được App Group", group != nil)
                if let group = group { Text(group).font(.caption.monospaced()).textSelection(.enabled) }
                row("Còn Packet Tunnel extension", tunnel != nil)
            }
            Section {
                if let app = app {
                    row("App: VPN cục bộ (packet-tunnel-provider)", network(app, "packet-tunnel-provider"))
                    row("App: Native DNS (dns-settings)", network(app, "dns-settings"))
                } else {
                    Text("Không đọc được hồ sơ ký của app.")
                }
                if let rights = tunnelRights {
                    row("Extension: VPN cục bộ", network(rights, "packet-tunnel-provider"))
                } else {
                    Text("Không đọc được hồ sơ ký của extension.")
                }
            } header: { Text("Theo hồ sơ ký (provisioning profile)") } footer: {
                Text("VPN cục bộ cần App Group, extension và quyền packet-tunnel-provider ở cả app lẫn extension. Native DNS cần dns-settings. Quyền Network Extension chỉ tài khoản Apple Developer trả phí hoặc chứng chỉ có bật quyền này mới cấp được; Apple ID miễn phí thì không. Mã nguồn app không tự thêm được quyền.")
            }
        }
        .navigationTitle("Quyền của bản ký")
    }

    private func network(_ entitlements: [String: Any], _ value: String) -> Bool {
        (entitlements[SigningInfo.networkKey] as? [String])?.contains(value) == true
    }
    private func row(_ title: String, _ ok: Bool) -> some View {
        HStack {
            Text(title)
            Spacer()
            Image(systemName: ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(ok ? Color.green : Color.red)
                .accessibilityLabel(ok ? "Có" : "Không")
        }
    }
}

private struct LocalPreset: Identifiable {
    let name: String
    let url: String
    let source: String
    var id: String { url }

    static let all: [LocalPreset] = [
        LocalPreset(name: "AdGuard DNS filter", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", source: "https://github.com/AdguardTeam/AdGuardSDNSFilter"),
        LocalPreset(name: "OISD Big", url: "https://big.oisd.nl", source: "https://oisd.nl/setup"),
        LocalPreset(name: "Bộ lọc tiếng Việt (ABPVN Hosts)", url: "https://abpvn.com/android/abpvn.txt", source: "https://abpvn.com/android/abpvn.txt")
    ]
}

@MainActor
struct LocalFiltersView: View {
    @ObservedObject var model: LocalFilterManager
    @State private var name = ""
    @State private var url = ""
    @State private var showImporter = false
    @State private var deleting: LocalFilterList?

    var body: some View {
        List {
            LocalOperationNotice(model: model)
            installedSection
            updatesSection
            customSection
            presetsSection
            syntaxSection
        }
        .navigationTitle("Bộ lọc cục bộ")
        .scrollDismissesKeyboard(.interactively)
        .refreshable { await model.foreground() }
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.plainText, UTType(filenameExtension: "hosts") ?? .data], allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls): if let file = urls.first { Task { await model.importFile(file) } }
            case .failure(let error): model.message = error.localizedDescription
            }
        }
        .confirmationDialog("Xóa bộ lọc và cache?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
            if let list = deleting {
                Button("Xóa \(list.name)", role: .destructive) { deleting = nil; Task { await model.removeList(list.id) } }
            }
            Button("Hủy", role: .cancel) { deleting = nil }
        }
    }

    private var installedSection: some View {
        Section("Đã cài trên thiết bị") {
            if model.loaded && model.configuration.lists.isEmpty {
                Text("Chưa có danh sách. Thêm từ URL, tập tin hoặc nguồn gợi ý bên dưới.").foregroundStyle(.secondary)
            }
            ForEach(model.configuration.lists) { list in
                LocalFilterRow(model: model, list: list)
                    .swipeActions { Button("Xóa", role: .destructive) { deleting = list }.disabled(!model.canEdit) }
                    .contextMenu { Button("Xóa bộ lọc", role: .destructive) { deleting = list }.disabled(!model.canEdit) }
            }
        }
    }

    private var updatesSection: some View {
        Section {
            Button("Cập nhật tất cả danh sách URL") { Task { await model.refreshAll() } }
                .disabled(!model.canEdit || !model.configuration.lists.contains(where: { $0.url != nil }))
            Picker("Chu kỳ cập nhật", selection: Binding(get: { model.configuration.updateIntervalHours }, set: { value in Task { await model.setInterval(value) } })) {
                ForEach([6, 12, 24], id: \.self) { hours in Text("\(hours) giờ").tag(hours) }
            }.disabled(!model.canEdit)
        } header: { Text("Cập nhật") } footer: {
            Text("Kiểm tra danh sách bật mỗi giờ khi VPN chạy; áp dụng chu kỳ 6/12/24 giờ. Khi VPN tắt, chỉ kiểm tra lúc mở app. iOS không bảo đảm đánh thức nền. Lỗi tải giữ cache tốt trước đó; tập tin nhập không tự cập nhật.")
        }
    }

    private var customSection: some View {
        Section("Thêm danh sách") {
            if !model.loaded && model.availabilityError != nil {
                Text("Các nút thêm bộ lọc đang khoá vì app chưa mở được kho dữ liệu chung. Xem lỗi ở đầu màn hình.")
                    .font(.footnote).foregroundStyle(.orange)
            }
            TextField("Tên bộ lọc", text: $name)
            TextField("URL HTTPS của danh sách DNS", text: $url)
                .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            Button("Tải và thêm URL") { Task { await model.addRemote(name: name, url: url) } }
                .disabled(!model.canEdit || name.trimmingCharacters(in: .whitespaces).isEmpty || url.isEmpty)
            Button("Nhập tập tin .txt / .hosts") { showImporter = true }.disabled(!model.canEdit)
            Text("Chỉ thêm sau khi tải và phân tích thành công. Dữ liệu UTF-8; chỉ HTTPS, không thông tin đăng nhập và không chuyển hướng.").font(.footnote).foregroundStyle(.secondary)
        }.disabled(model.busy)
    }

    private var presetsSection: some View {
        Section("Nguồn DNS gợi ý — không tự cài") {
            ForEach(LocalPreset.all) { preset in
                VStack(alignment: .leading, spacing: 6) {
                    Button("Thêm \(preset.name)") { Task { await model.addRemote(name: preset.name, url: preset.url) } }
                        .disabled(!model.canEdit || model.configuration.lists.contains(where: { $0.url == preset.url }))
                    Text(preset.url).font(.caption.monospaced()).textSelection(.enabled)
                    if let source = URL(string: preset.source) { Link("Nguồn / tác giả", destination: source).font(.caption) }
                }
            }
        }
    }

    private var syntaxSection: some View {
        Section("Cú pháp DNS được hỗ trợ") {
            Text("Tên miền thuần, hosts 0.0.0.0 / 127.0.0.1 / ::, ||domain^ và ngoại lệ @@||domain^. Quy tắc áp dụng cả tên miền con; whitelist được ưu tiên.")
            Text("Không phải bộ máy AdGuard trình duyệt đầy đủ. Quy tắc cosmetic, script, URL path và modifier không hỗ trợ sẽ bị bỏ qua và được đếm riêng trong thông tin từng danh sách. Không cam kết mọi dòng trong preset đều dùng được.")
        }.font(.footnote)
    }
}

@MainActor
private struct LocalFilterRow: View {
    @ObservedObject var model: LocalFilterManager
    let list: LocalFilterList

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle(list.name, isOn: Binding(get: {
                model.configuration.lists.first(where: { $0.id == list.id })?.enabled ?? list.enabled
            }, set: { enabled in Task { await model.setEnabled(list.id, enabled) } })).disabled(!model.canEdit)
            Text(list.url ?? "Tập tin đã nhập — lưu trên thiết bị").font(.caption.monospaced()).textSelection(.enabled)
            if let info = model.cacheInfos[list.id] {
                Text("\(info.acceptedRules.formatted()) quy tắc được nhận · \(info.unsupportedRules.formatted()) dòng không hỗ trợ")
                    .font(.caption).foregroundStyle(info.unsupportedRules == 0 ? Color.secondary : Color.orange)
                Text("Cache: \(info.lastUpdated.formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Text("Không có cache hợp lệ; không thể khởi động với danh sách này đang bật.").font(.caption).foregroundStyle(.red)
            }
        }.padding(.vertical, 4)
    }
}

@MainActor
struct LocalRulesView: View {
    @ObservedObject var model: LocalFilterManager
    @State private var blacklist = ""
    @State private var whitelist = ""
    @State private var edited = false

    var body: some View {
        List {
            LocalOperationNotice(model: model)
            Section("Blacklist — chặn") { ruleEditor(text: $blacklist, label: "Tên miền bị chặn") }
            Section("Whitelist — cho phép ưu tiên") { ruleEditor(text: $whitelist, label: "Tên miền được phép") }
            Section {
                Button("Lưu cả hai danh sách") { Task { await model.setRules(blacklist: blacklist, whitelist: whitelist) } }
                    .disabled(!model.canEdit)
                Button("Nạp lại bản đã lưu") { copySaved(); edited = false }.disabled(!model.canEdit)
            } footer: {
                Text("Mỗi dòng một tên miền (ví dụ example.com), không nhập URL. Áp dụng cả tên miền con; whitelist thắng blacklist và bộ lọc. Xóa dòng rồi lưu để gỡ quy tắc. Chỉ có hiệu lực với DNS đi qua VPN cục bộ.")
            }
        }
        .navigationTitle("Quy tắc cục bộ")
        .scrollDismissesKeyboard(.interactively)
        .onAppear { if !edited { copySaved() } }
        .onChange(of: model.loaded) { _ in if !edited { copySaved() } }
        .onChange(of: model.configuration.blacklist) { _ in if !edited { copySaved() } }
        .onChange(of: model.configuration.whitelist) { _ in if !edited { copySaved() } }
    }

    private func ruleEditor(text: Binding<String>, label: String) -> some View {
        TextEditor(text: Binding(get: { text.wrappedValue }, set: { text.wrappedValue = $0; edited = true }))
            .font(.body.monospaced()).frame(minHeight: 150)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
            .accessibilityLabel(label).disabled(!model.canEdit)
    }

    private func copySaved() {
        blacklist = model.configuration.blacklist.joined(separator: "\n")
        whitelist = model.configuration.whitelist.joined(separator: "\n")
    }
}

@MainActor
struct LocalStatsView: View {
    @ObservedObject var model: LocalFilterManager
    @State private var confirmClear = false

    var body: some View {
        List {
            LocalOperationNotice(model: model)
            if model.loaded {
                countersSection
                logsSection
            } else {
                Section { Text("Chưa đọc được thống kê từ kho dữ liệu chung.") }
            }
            Section {
                Button("Đồng bộ nhật ký và bộ đếm") { Task { await model.refreshTelemetry() } }.disabled(model.busy || model.transitioning)
                Button("Xóa nhật ký và đặt lại bộ đếm…", role: .destructive) { confirmClear = true }.disabled(!model.canEdit)
            } footer: {
                Text("Lưu cục bộ trong App Group: tên miền, thời gian, loại truy vấn và kết quả; tối đa 300 dòng gần nhất. Bộ đếm tích lũy qua các lần chạy, không phải số liệu hôm nay. Chỉ ghi DNS thật sự qua extension; không ghi toàn bộ lưu lượng. Đồng bộ yêu cầu extension ghi dữ liệu trước khi đọc.")
            }
        }
        .navigationTitle("Thống kê cục bộ")
        .task { await model.refreshTelemetry() }
        .refreshable { await model.refreshTelemetry() }
        .confirmationDialog("Xóa vĩnh viễn nhật ký và đặt lại bộ đếm cục bộ?", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("Xóa dữ liệu cục bộ", role: .destructive) { Task { await model.clearTelemetry() } }
            Button("Hủy", role: .cancel) {}
        }
    }

    private var countersSection: some View {
        Section("Tổng số đã ghi nhận") {
            counter("Truy vấn", model.telemetry.totalQueries)
            counter("Bị chặn", model.telemetry.blockedQueries)
            HStack { Text("Tỷ lệ chặn"); Spacer(); Text(blockRate).monospacedDigit() }
            counter("Lỗi phân giải", model.telemetry.failedQueries)
            counter("Quy tắc trong engine lần ghi gần nhất", model.telemetry.ruleCount)
            Text("Từ: \(model.telemetry.startedAt.formatted(date: .abbreviated, time: .shortened))").font(.caption)
            Text("Ghi gần nhất: \(model.telemetry.updatedAt.formatted(date: .abbreviated, time: .standard))").font(.caption)
            if let error = model.telemetry.lastUpdateError { Text("Lỗi cập nhật: \(error)").foregroundStyle(.red).font(.footnote) }
        }
    }

    private var logsSection: some View {
        Section("Nhật ký DNS gần nhất") {
            if model.telemetry.logs.isEmpty { Text("Chưa có truy vấn được ghi nhận.").foregroundStyle(.secondary) }
            ForEach(model.telemetry.logs.reversed()) { entry in
                VStack(alignment: .leading, spacing: 4) {
                    Text(entry.domain).font(.body.monospaced()).textSelection(.enabled)
                    HStack {
                        Text(resultTitle(entry.result))
                            .foregroundStyle(entry.result == "blocked" ? Color.orange : (entry.result == "error" ? Color.red : Color.secondary))
                        Text(queryTitle(entry.queryType))
                        Spacer()
                        Text(entry.date.formatted(date: .abbreviated, time: .standard))
                    }.font(.caption)
                }
            }
        }
    }

    private var blockRate: String {
        let total = model.telemetry.totalQueries
        guard total > 0 else { return "—" }
        return (Double(model.telemetry.blockedQueries) / Double(total)).formatted(.percent.precision(.fractionLength(1)))
    }

    private func counter(_ title: String, _ value: Int) -> some View {
        HStack { Text(title); Spacer(); Text(value.formatted()).monospacedDigit() }
    }
    private func resultTitle(_ value: String) -> String {
        switch value { case "allowed": return "Cho phép"; case "blocked": return "Đã chặn"; case "error": return "Lỗi"; default: return value }
    }
    private func queryTitle(_ value: UInt16) -> String {
        switch value { case 1: return "A"; case 28: return "AAAA"; case 5: return "CNAME"; case 15: return "MX"; case 16: return "TXT"; case 65: return "HTTPS"; default: return "TYPE\(value)" }
    }
}
