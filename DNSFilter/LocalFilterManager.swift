import Foundation
import NetworkExtension
import SwiftUI

enum LocalFilterMode: String, CaseIterable, Identifiable {
    case local, adguardHome
    var id: String { rawValue }
    var title: String { self == .local ? "Cục bộ" : "AdGuard Home" }
}

private struct LocalControlError: LocalizedError {
    let text: String
    var errorDescription: String? { text }
}

@MainActor
private final class ProviderReply {
    private var continuation: CheckedContinuation<Void, Error>?
    var timeout: Task<Void, Never>?

    init(_ continuation: CheckedContinuation<Void, Error>) { self.continuation = continuation }

    func finish(_ result: Result<Void, Error>) {
        guard let continuation = continuation else { return }
        self.continuation = nil
        timeout?.cancel()
        timeout = nil
        continuation.resume(with: result)
    }
}

@MainActor
final class LocalFilterManager: ObservableObject {
    @Published private(set) var mode: LocalFilterMode
    @Published private(set) var configuration = LocalFilterConfiguration()
    @Published private(set) var cacheInfos: [UUID: LocalFilterCacheInfo] = [:]
    @Published private(set) var telemetry = LocalDNSTelemetry()
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var busy = false
    @Published private(set) var loaded = false
    @Published private(set) var availabilityError: String?
    @Published private(set) var notice: String?
    @Published var message: String?

    private var store: LocalFilterStore?
    private var appGroup: String?
    private var tunnel: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        mode = LocalFilterMode(rawValue: UserDefaults.standard.string(forKey: "localFilterMode") ?? "") ?? .adguardHome
        statusObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in self?.updateStatus() }
        }
    }

    deinit {
        if let statusObserver = statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
    }

    var connected: Bool { status == .connected }
    var hasActiveConnection: Bool {
        switch status {
        case .connected, .connecting, .reasserting, .disconnecting: return true
        default: return false
        }
    }
    var transitioning: Bool { hasActiveConnection && !connected }
    var canEdit: Bool { loaded && !busy && !transitioning }
    var statusTitle: String {
        switch status {
        case .connected: return "VPN cục bộ đã kết nối"
        case .connecting: return "VPN đang kết nối…"
        case .disconnecting: return "VPN đang ngắt kết nối…"
        case .reasserting: return "VPN đang khôi phục kết nối…"
        case .disconnected: return "VPN cục bộ đã tắt"
        case .invalid: return "Chưa có cấu hình VPN hợp lệ"
        @unknown default: return "Trạng thái VPN chưa xác định"
        }
    }

    private func identifier(_ key: String) throws -> String {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
              !value.isEmpty, !value.contains("$(") else {
            throw LocalControlError(text: "Thiếu cấu hình ký app: \(key). Cần ký cả app và extension cùng App Group và quyền Network Extension.")
        }
        return value
    }

    private func sharedStore() throws -> LocalFilterStore {
        if let store = store { return store }
        let group = try identifier("LocalFilterAppGroup")
        guard let shared = SigningInfo.sharedContainer() else {
            throw LocalControlError(text: "Không truy cập được App Group \(group). Cách ký IPA hiện tại chưa cấp App Group cho app. Bấm “Xem quyền của bản ký” để biết còn thiếu gì.")
        }
        let value = try LocalFilterStore(directory: shared.url.appendingPathComponent("LocalDNS", isDirectory: true))
        appGroup = shared.group
        store = value
        return value
    }

    /// Re-signing may change bundle IDs, so prefer the ID of the extension actually installed.
    private func providerIdentifier() throws -> String {
        if let id = SigningInfo.tunnelExtension()?.bundleIdentifier { return id }
        return try identifier("LocalFilterProviderBundleIdentifier")
    }

    private func loadTunnel() async throws {
        let providerID = try providerIdentifier()
        let managers: [NETunnelProviderManager] = try await withCheckedThrowingContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error = error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: managers ?? []) }
            }
        }
        let owned = managers.filter { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
        tunnel = owned.first(where: { manager in
            let state = manager.connection.status
            return state != .invalid && state != .disconnected
        }) ?? owned.first
        updateStatus()
    }

    private func updateStatus() { status = tunnel?.connection.status ?? .invalid }

    private func loadSnapshot() async throws {
        let store = try sharedStore()
        let config = try await store.loadConfiguration()
        var infos: [UUID: LocalFilterCacheInfo] = [:]
        for list in config.lists {
            infos[list.id] = try await store.cacheInfo(id: list.id)
        }
        let counters = try await store.readTelemetry()
        configuration = config
        cacheInfos = infos
        telemetry = counters
        loaded = true
        availabilityError = nil
    }

    private func perform(_ action: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        notice = nil
        defer { busy = false; updateStatus() }
        do { try await action() }
        catch { message = error.localizedDescription }
    }

    func foreground() async {
        await perform {
            // Load VPN independently: even a broken shared container must not hide a running tunnel.
            var tunnelError: Error?
            do { try await loadTunnel() } catch { tunnelError = error }
            let store: LocalFilterStore
            do { store = try sharedStore() }
            catch {
                // Shown inline on the filter screens; no popup on every launch.
                availabilityError = error.localizedDescription
                return
            }
            do {
                if connected { try await send("telemetry") }
                else if !hasActiveConnection {
                    let errors = await store.refresh(force: false)
                    if !errors.isEmpty { message = errors.joined(separator: "\n") }
                }
                try await loadSnapshot()
            } catch {
                availabilityError = error.localizedDescription
                throw error
            }
            if let tunnelError = tunnelError { throw tunnelError }
        }
    }

    func selectMode(_ value: LocalFilterMode) async {
        guard value != mode else { return }
        await perform {
            // A signature without VPN rights must not trap the user in one mode.
            try? await loadTunnel()
            if value != .local { try await stopAndWait() }
            mode = value
            UserDefaults.standard.set(value.rawValue, forKey: "localFilterMode")
        }
    }

    func start(native: DNSModel) async {
        guard !native.busy else { message = "Hãy chờ thao tác Native DNS hoàn tất."; return }
        await perform {
            let store = try sharedStore()
            _ = try await store.loadEngine()
            guard SigningInfo.tunnelExtension() != nil else {
                throw LocalControlError(text: "Bản cài này không còn extension DNSFilterTunnel. Khi ký IPA, hãy giữ lại App Extension (không chọn xoá PlugIns).")
            }
            try await loadTunnel()
            guard !hasActiveConnection else { return }
            try await native.removeForLocalFiltering()
            let manager = tunnel ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = try providerIdentifier()
            proto.serverAddress = "Local DNS filtering"
            if let appGroup = appGroup { proto.providerConfiguration = ["appGroup": appGroup] }
            manager.protocolConfiguration = proto
            manager.localizedDescription = "DNS Filter — Cục bộ (thử nghiệm)"
            manager.isEnabled = true
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                manager.saveToPreferences { error in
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
            tunnel = manager
            guard let session = manager.connection as? NETunnelProviderSession else {
                throw LocalControlError(text: "Không tạo được phiên Packet Tunnel. Kiểm tra extension và quyền ký app.")
            }
            try session.startTunnel(options: nil)
            try await waitForStatus(connected: true)
            mode = .local
            UserDefaults.standard.set(mode.rawValue, forKey: "localFilterMode")
            try await send("telemetry")
            try await loadSnapshot()
            notice = "iOS xác nhận VPN đã kết nối. Chỉ truy vấn DNS đi qua tunnel được lọc."
        }
    }

    func stop() async {
        await perform {
            try await loadTunnel()
            try await stopAndWait()
            notice = "iOS xác nhận VPN đã ngắt. Native DNS không tự bật lại."
        }
    }

    func saveNative(_ config: Config, native: DNSModel) async {
        guard !native.busy else { return }
        await perform {
            try? await loadTunnel()
            try await stopAndWait()
            native.save(config)
        }
    }

    private func stopAndWait() async throws {
        updateStatus()
        guard hasActiveConnection, let manager = tunnel else { return }
        // Persistently disable on-demand before stopping so iOS cannot immediately restart it.
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                manager.saveToPreferences { error in
                    if let error = error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                }
            }
        }
        manager.connection.stopVPNTunnel()
        try await waitForStatus(connected: false)
    }

    private func waitForStatus(connected target: Bool) async throws {
        let deadline = Date().addingTimeInterval(30)
        while Date() < deadline {
            updateStatus()
            if target && connected { return }
            if !target && !hasActiveConnection { return }
            if target && (status == .disconnected || status == .invalid) {
                throw LocalControlError(text: "VPN không kết nối được. Kiểm tra quyền packet-tunnel-provider, App Group và chữ ký của extension; VPN khác có thể xung đột. Native DNS của app đã được gỡ, không tự bật lại.")
            }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        throw LocalControlError(text: "Hết thời gian chờ iOS xác nhận trạng thái VPN. Trạng thái hiện tại: \(statusTitle). Kiểm tra Cài đặt → VPN.")
    }

    private func send(_ command: String) async throws {
        updateStatus()
        guard connected, let session = tunnel?.connection as? NETunnelProviderSession else {
            throw LocalControlError(text: "VPN chưa sẵn sàng nhận lệnh. Hãy chờ kết nối ổn định rồi thử lại.")
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let reply = ProviderReply(continuation)
            reply.timeout = Task { @MainActor in
                do { try await Task.sleep(nanoseconds: command == "refresh" ? 180_000_000_000 : 30_000_000_000) }
                catch { return }
                reply.finish(.failure(LocalControlError(text: "Extension chưa xác nhận lệnh \(command). Không thể xác nhận thay đổi đã được áp dụng; hãy làm mới hoặc khởi động lại VPN.")))
            }
            do {
                try session.sendProviderMessage(Data(command.utf8)) { data in
                    Task { @MainActor in
                        let text = data.flatMap { String(data: $0, encoding: .utf8) }
                        if text == "ok" { reply.finish(.success(())) }
                        else { reply.finish(.failure(LocalControlError(text: text ?? "Extension trả phản hồi không hợp lệ."))) }
                    }
                }
            } catch { reply.finish(.failure(error)) }
        }
    }

    private func mutate(_ action: (LocalFilterStore) async throws -> Void) async {
        guard canEdit else { return }
        await perform {
            let store = try sharedStore()
            try await action(store)
            do {
                updateStatus()
                if hasActiveConnection { try await send("reload") }
                try await loadSnapshot()
                notice = connected ? "Đã lưu; extension xác nhận nạp lại bộ lọc." : "Đã lưu trên thiết bị. Sẽ áp dụng khi bật VPN cục bộ."
            } catch {
                try? await loadSnapshot()
                throw LocalControlError(text: "Thay đổi đã được lưu nhưng chưa xác nhận áp dụng trong VPN: \(error.localizedDescription)")
            }
        }
    }

    func addRemote(name: String, url: String) async {
        await mutate { store in _ = try await store.addRemoteList(name: name, url: url) }
    }
    func importFile(_ url: URL) async {
        await mutate { store in
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard ["txt", "hosts"].contains(url.pathExtension.lowercased()) else {
                throw LocalControlError(text: "Chỉ nhập tập tin UTF-8 có đuôi .txt hoặc .hosts.")
            }
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= 64 * 1024 * 1024 else { throw LocalControlError(text: "Tập tin vượt quá 64 MiB.") }
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            _ = try await store.importList(name: url.deletingPathExtension().lastPathComponent, data: data)
        }
    }
    func removeList(_ id: UUID) async { await mutate { try await $0.removeList(id: id) } }
    func setEnabled(_ id: UUID, _ enabled: Bool) async { await mutate { try await $0.setListEnabled(id: id, enabled: enabled) } }
    func setRules(blacklist: String, whitelist: String) async {
        let blocked = blacklist.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let allowed = whitelist.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        await mutate { try await $0.setRules(blacklist: blocked, whitelist: allowed) }
    }
    func setInterval(_ hours: Int) async { await mutate { try await $0.setUpdateInterval(hours: hours) } }
    func setUpstream(_ url: String) async { await mutate { try await $0.setUpstream(url: url) } }

    func refreshAll() async {
        guard canEdit else { return }
        await perform {
            let store = try sharedStore()
            if connected {
                do { try await send("refresh") }
                catch { try? await loadSnapshot(); throw error }
            } else {
                let errors = await store.refresh(force: true)
                try await loadSnapshot()
                if !errors.isEmpty { throw LocalControlError(text: errors.joined(separator: "\n")) }
            }
            try await loadSnapshot()
            notice = connected ? "Extension xác nhận đã cập nhật và nạp lại bộ lọc." : "Đã cập nhật các danh sách từ URL; tập tin nhập giữ nguyên."
        }
    }

    func refreshTelemetry() async {
        guard !transitioning, loaded || availabilityError == nil else { return }
        await perform {
            try await loadTunnel()
            if hasActiveConnection { try await send("telemetry") }
            try await loadSnapshot()
        }
    }

    func clearTelemetry() async {
        guard canEdit else { return }
        await perform {
            try await loadTunnel()
            if hasActiveConnection { try await send("clearTelemetry") }
            else { try await sharedStore().clearTelemetry() }
            try await loadSnapshot()
            notice = "Đã xóa nhật ký và đặt lại các bộ đếm cục bộ."
        }
    }
}
