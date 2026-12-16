import Foundation
import NetworkExtension
import Darwin

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var runtime: LocalTunnelRuntime?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let runtime = LocalTunnelRuntime(provider: self)
        self.runtime = runtime
        Task {
            do {
                try await runtime.start()
                completionHandler(nil)
                readNext(runtime)
            } catch {
                await runtime.stop()
                completionHandler(error)
            }
        }
    }
    private func readNext(_ runtime: LocalTunnelRuntime) {
        packetFlow.readPackets { [weak self] packets, protocols in
            Task {
                if await runtime.consume(packets, protocols: protocols) { self?.readNext(runtime) }
            }
        }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let current = runtime
        runtime = nil
        Task { await current?.stop(); completionHandler() }
    }
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let runtime = runtime, let command = String(data: messageData, encoding: .utf8) else {
            completionHandler?(Data("error: Tunnel chưa hoạt động".utf8)); return
        }
        Task { completionHandler?(Data(await runtime.message(command).utf8)) }
    }
}

private actor LocalTunnelRuntime {
    private weak var provider: PacketTunnelProvider?
    private var store: LocalFilterStore?
    private var resolver: LocalDNSResolver?
    private var telemetry = LocalDNSTelemetry()
    private var dirty = false
    private var telemetryRevision: UInt64 = 0
    private var stopping = false
    private var running = false
    private var maintenance: Task<Void, Never>?
    private var refreshTask: Task<Void, Never>?
    private var refreshInProgress = false
    private var controlInProgress = false
    private var flushing = false
    private var requests: [UUID: Task<Void, Never>] = [:]
    private struct FlowKey: Hashable { let address: UInt32; let port: UInt16 }
    private struct FlowRecord { let flow: DNSTCPFlow; let packet: DNSIPPacket }
    private var flows: [FlowKey: FlowRecord] = [:]
    private let maxRequests = 32
    private let maxFlows = 32

    init(provider: PacketTunnelProvider) { self.provider = provider }
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    func start() async throws {
        guard let provider = provider else { throw CancellationError() }
        // The app passes the group it opened, so both sides read the same files.
        let preferred = (provider.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["appGroup"] as? String
        guard let shared = SigningInfo.sharedContainer(preferred: preferred) else {
            throw LocalDNSError.upstream("Không mở được App Group; kiểm tra chữ ký và entitlement của ứng dụng/extension")
        }
        let store = try LocalFilterStore(directory: shared.url.appendingPathComponent("LocalDNS", isDirectory: true))
        self.store = store
        try await reload()
        telemetry = try await store.readTelemetry()
        telemetry.ruleCount = resolver?.engine.ruleCount ?? 0
        if telemetry.logs.count > 300 { telemetry.logs = Array(telemetry.logs.suffix(300)) }
        markDirty()
        try await flushTelemetry()
        guard !stopping else { throw CancellationError() }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: ["198.18.0.1"])
        dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns; settings.mtu = 1500
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            provider.setTunnelNetworkSettings(settings) { error in
                if let error = error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
        guard !stopping else { throw CancellationError() }
        running = true
        maintenance = Task { [weak self] in
            var seconds = 0
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 1_000_000_000) } catch { break }
                seconds += 1
                await self?.maintain(flush: seconds % 5 == 0, refresh: seconds == 1 || seconds % 3600 == 0)
            }
        }
    }

    private func reload() async throws {
        guard let store = store else { throw LocalDNSError.upstream("Kho dữ liệu chưa sẵn sàng") }
        let config = try await store.loadConfiguration()
        let engine = try await store.loadEngine()
        let next = try LocalDNSResolver(engine: engine, upstreamURL: config.upstreamURL)
        guard !stopping else { throw CancellationError() }
        resolver = next; telemetry.ruleCount = engine.ruleCount; markDirty()
    }
    private func markDirty() { dirty = true; telemetryRevision &+= 1; telemetry.updatedAt = Date() }
    private func flushTelemetry() async throws {
        guard dirty, !flushing, let store = store else { return }
        flushing = true
        let revision = telemetryRevision
        defer { flushing = false }
        try await store.writeTelemetry(telemetry)
        if revision == telemetryRevision { dirty = false }
    }
    private func record(_ result: LocalDNSResolution) {
        telemetry.totalQueries = telemetry.totalQueries == Int.max ? Int.max : telemetry.totalQueries + 1
        if result.result == "blocked" { telemetry.blockedQueries = telemetry.blockedQueries == Int.max ? Int.max : telemetry.blockedQueries + 1 }
        if result.result == "error" { telemetry.failedQueries = telemetry.failedQueries == Int.max ? Int.max : telemetry.failedQueries + 1 }
        telemetry.logs.append(LocalDNSLogEntry(date: Date(), domain: result.question.domain,
                                                queryType: result.question.type, result: result.result))
        if telemetry.logs.count > 300 { telemetry.logs.removeFirst(telemetry.logs.count - 300) }
        markDirty()
    }
    private func send(_ data: Data) {
        guard running, !stopping, !data.isEmpty else { return }
        if provider?.packetFlow.writePackets([data], withProtocols: [NSNumber(value: AF_INET)]) != true {
            fail(LocalDNSError.upstream("Không ghi được gói trả lời vào tunnel"))
        }
    }
    private func fail(_ error: Error) {
        guard !stopping else { return }
        running = false
        provider?.cancelTunnelWithError(error)
    }
    func consume(_ packets: [Data], protocols: [NSNumber]) -> Bool {
        guard running, !stopping else { return false }
        for (index, data) in packets.enumerated() {
            guard index < protocols.count, protocols[index].int32Value == AF_INET,
                  let packet = try? DNSPacketCodec.decodeIPv4(data),
                  packet.destination == DNSPacketCodec.serverAddress,
                  packet.source == DNSPacketCodec.clientAddress, packet.destinationPort == 53,
                  packet.sourcePort != 0 else { continue }
            if let segment = packet.tcp { consumeTCP(packet, segment: segment) }
            else { launch(packet.payload, packet: packet, flow: nil) }
        }
        return running && !stopping
    }
    private func consumeTCP(_ packet: DNSIPPacket, segment: DNSTCPSegment) {
        let key = FlowKey(address: packet.source, port: packet.sourcePort)
        if let record = flows[key] {
            record.flow.receive(segment, now: now)
            drain(key)
        } else if let flow = DNSTCPFlow(syn: segment, initialSequence: UInt32.random(in: .min ... .max), now: now) {
            guard flows.count < maxFlows else { reset(packet, segment: segment); return }
            flows[key] = FlowRecord(flow: flow, packet: packet)
            drain(key)
        } else if segment.flags & DNSTCPSegment.rst == 0 { reset(packet, segment: segment) }
    }
    private func reset(_ packet: DNSIPPacket, segment: DNSTCPSegment) {
        let hasACK = segment.flags & DNSTCPSegment.ack != 0
        let consumed = segment.payload.count + (segment.flags & DNSTCPSegment.syn == 0 ? 0 : 1) + (segment.flags & DNSTCPSegment.fin == 0 ? 0 : 1)
        let reset = DNSTCPSegment(sequence: hasACK ? segment.acknowledgement : 0,
                                  acknowledgement: hasACK ? 0 : segment.sequence &+ UInt32(consumed),
                                  flags: hasACK ? DNSTCPSegment.rst : DNSTCPSegment.rst | DNSTCPSegment.ack,
                                  window: 0, payload: Data())
        send(DNSPacketCodec.reply(to: packet, payload: Data(), tcp: reset))
    }
    private func drain(_ key: FlowKey) {
        guard let record = flows[key] else { return }
        for segment in record.flow.takeOutput() {
            send(DNSPacketCodec.reply(to: record.packet, payload: segment.payload, tcp: segment))
        }
        if record.flow.closed { flows.removeValue(forKey: key); return }
        for query in record.flow.takeQueries() { launch(query, packet: record.packet, flow: (key, record.flow.id)) }
    }
    private func launch(_ query: Data, packet: DNSIPPacket, flow: (FlowKey, UUID)?) {
        guard let resolver = resolver, let parsed = try? DNSPacketCodec.message(query) else {
            if let flow = flow, let record = flows[flow.0], record.flow.id == flow.1 { record.flow.abort(); drain(flow.0) }
            return
        }
        guard requests.count < maxRequests else {
            let result = LocalDNSResolution(response: DNSPacketCodec.response(to: query, code: 2)!,
                                            question: parsed.question, result: "error", error: "Quá nhiều truy vấn đang chờ")
            finish(result, packet: packet, flow: flow); return
        }
        let id = UUID()
        requests[id] = Task { [weak self] in
            do {
                let result = try await resolver.resolve(query, tcp: flow != nil)
                await self?.completed(id, result: result, packet: packet, flow: flow)
            } catch { await self?.cancelled(id, flow: flow) }
        }
    }
    private func completed(_ id: UUID, result: LocalDNSResolution, packet: DNSIPPacket, flow: (FlowKey, UUID)?) {
        requests.removeValue(forKey: id)
        guard running, !stopping else { return }
        finish(result, packet: packet, flow: flow)
    }
    private func cancelled(_ id: UUID, flow: (FlowKey, UUID)?) {
        requests.removeValue(forKey: id)
        if let flow = flow, let record = flows[flow.0], record.flow.id == flow.1 { record.flow.abort(); drain(flow.0) }
    }
    private func finish(_ result: LocalDNSResolution, packet: DNSIPPacket, flow: (FlowKey, UUID)?) {
        record(result)
        if let flow = flow {
            guard let record = flows[flow.0], record.flow.id == flow.1 else { return }
            record.flow.complete(response: result.response, now: now); drain(flow.0)
        } else { send(DNSPacketCodec.reply(to: packet, payload: result.response)) }
    }
    private func maintain(flush: Bool, refresh: Bool) async {
        guard running, !stopping else { return }
        for key in Array(flows.keys) { flows[key]?.flow.tick(now: now); drain(key) }
        if flush {
            do { try await flushTelemetry() } catch { fail(error) }
        }
        if refresh && !refreshInProgress && !controlInProgress {
            refreshTask = Task { [weak self] in _ = await self?.performRefresh(force: false) }
        }
    }
    private func performRefresh(force: Bool) async -> String? {
        guard let store = store, !refreshInProgress, !stopping else { return "Đang cập nhật hoặc tunnel đã dừng" }
        refreshInProgress = true
        defer { refreshInProgress = false }
        let errors = await store.refresh(force: force)
        guard !stopping else { return "Tunnel đã dừng" }
        do {
            try await reload()
            telemetry.lastUpdateError = errors.isEmpty ? nil : errors.joined(separator: "\n")
            markDirty(); try await flushTelemetry()
            return telemetry.lastUpdateError
        } catch {
            telemetry.lastUpdateError = error.localizedDescription; markDirty()
            // An enabled cache/config that cannot load must never silently retain
            // an obsolete allow policy while the UI reports the new policy installed.
            fail(error)
            return error.localizedDescription
        }
    }
    func message(_ command: String) async -> String {
        guard running, !stopping else { return "error: Tunnel chưa hoạt động" }
        guard !controlInProgress else { return "error: Một thao tác khác đang chạy; hãy thử lại" }
        controlInProgress = true
        defer { controlInProgress = false }
        do {
            switch command {
            case "reload":
                guard !refreshInProgress else { return "error: Đang cập nhật danh sách; hãy thử lại" }
                do { try await reload() } catch { fail(error); throw error }
                try await flushTelemetry()
            case "refresh":
                if let error = await performRefresh(force: true) { return "error: \(error)" }
            case "telemetry":
                try await flushTelemetry()
            case "clearTelemetry":
                guard !flushing, let store = store else { return "error: Đang lưu thống kê; hãy thử lại" }
                telemetry = LocalDNSTelemetry(); telemetry.ruleCount = resolver?.engine.ruleCount ?? 0
                markDirty()
                // Write the new snapshot instead of deleting a file that a pending flush could recreate.
                try await store.writeTelemetry(telemetry)
                dirty = true
            default: return "error: Lệnh không được hỗ trợ"
            }
            return "ok"
        } catch { return "error: \(error.localizedDescription)" }
    }
    func stop() async {
        guard !stopping else { return }
        stopping = true; running = false
        maintenance?.cancel(); maintenance = nil
        refreshTask?.cancel(); refreshTask = nil
        for task in requests.values { task.cancel() }
        requests.removeAll(); flows.removeAll(); resolver = nil
        do { try await flushTelemetry() }
        catch { provider?.cancelTunnelWithError(error) }
    }
}
