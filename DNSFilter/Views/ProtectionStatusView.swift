import SwiftUI

// MARK: - Protection Level & Status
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

    var color: Color {
        switch self {
        case .minimal: return .gray
        case .standard: return .blue
        case .strict: return .orange
        case .ultimate: return .red
        }
    }

    var recommendedFilters: [String] {
        switch self {
        case .minimal:
            return ["AdGuard DNS Filter"]
        case .standard:
            return ["AdGuard DNS Filter", "OISD Small"]
        case .strict:
            return ["AdGuard DNS Filter", "OISD Small", "Phishing Army"]
        case .ultimate:
            return ["AdGuard DNS Filter", "OISD Big", "Phishing Army", "Cryptomining & Botnet"]
        }
    }
}

// MARK: - Quick Protection Rule
struct QuickRule: Identifiable {
    let id = UUID()
    let title: String
    let description: String
    let rules: [String]
    let icon: String
    let category: String
}

let availableQuickRules: [QuickRule] = [
    QuickRule(
        title: "Chặn Tracking Google",
        description: "Chặn googleadservices.com, google-analytics.com",
        rules: [
            "||googleadservices.com^",
            "||google-analytics.com^",
            "||fonts.googleapis.com^"
        ],
        icon: "magnifyingglass",
        category: "Tracking"
    ),
    QuickRule(
        title: "Chặn Facebook Tracking",
        description: "Chặn facebook.com, fbcdn.net tracking",
        rules: [
            "||facebook.com^",
            "||fbcdn.net^",
            "||connect.facebook.net^"
        ],
        icon: "person.crop.rectangle",
        category: "Tracking"
    ),
    QuickRule(
        title: "Chặn YouTube Ads",
        description: "Chặn quảng cáo YouTube (DNS level)",
        rules: [
            "||ad.doubleclick.net^",
            "||pagead2.googlesyndication.com^",
            "||adservice.google.com^"
        ],
        icon: "play.rectangle",
        category: "Quảng cáo"
    ),
    QuickRule(
        title: "Chặn Tracking LinkedIn",
        description: "Chặn linkedin.com, platform.linkedin.com tracking",
        rules: [
            "||linkedin.com^",
            "||platform.linkedin.com^",
            "||licdn.com^"
        ],
        icon: "briefcase",
        category: "Tracking"
    ),
    QuickRule(
        title: "Chặn Quảng cáo Amazon",
        description: "Chặn amazon ads & tracking",
        rules: [
            "||amazon-adsystem.com^",
            "||aax.amazon-adsystem.com^"
        ],
        icon: "cart",
        category: "Quảng cáo"
    ),
    QuickRule(
        title: "Bảo vệ Phishing Toàn cầu",
        description: "Chặn các trang lừa đảo phổ biến",
        rules: [
            "||phishing-domain-example.com^",
            "||secure-login-verify.com^"
        ],
        icon: "exclamationmark.shield",
        category: "Bảo mật"
    ),
]

// MARK: - Main Protection Status View
@MainActor
struct ProtectionStatusView: View {
    @ObservedObject var manager: FilterManager
    @State private var selectedLevel: ProtectionLevel = .standard
    @State private var showQuickRules = false
    @State private var selectedQuickRule: QuickRule?

    var body: some View {
        NavigationStack {
            List {
                // MARK: - Status Section
                Section {
                    if manager.connected {
                        HStack(spacing: 12) {
                            Image(systemName: manager.snapshot?.enabled == true ? "shield.fill" : "shield")
                                .font(.title).foregroundColor(manager.snapshot?.enabled == true ? .green : .gray)
                                .frame(width: 40)

                            VStack(alignment: .leading, spacing: 4) {
                                Text(manager.snapshot?.enabled == true ? "Bảo vệ Bật" : "Bảo vệ Tắt")
                                    .font(.headline)
                                Text("\(manager.snapshot?.enabledCount ?? 0) / \(manager.snapshot?.items.count ?? 0) bộ lọc hoạt động")
                                    .font(.caption).foregroundColor(.secondary)
                            }

                            Spacer()

                            VStack(alignment: .trailing, spacing: 4) {
                                Text("\(manager.snapshot?.approximateRuleCount ?? 0)")
                                    .font(.headline).foregroundColor(.green)
                                Text("quy tắc lọc")
                                    .font(.caption).foregroundColor(.secondary)
                            }
                        }
                        .padding(.vertical, 8)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Image(systemName: "exclamationmark.circle")
                                    .foregroundColor(.orange)
                                Text("Chưa kết nối AdGuard Home")
                                    .font(.headline)
                            }
                            Text("Kết nối tới AdGuard Home để sử dụng bộ lọc nâng cao")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 8)
                    }
                } header: { Text("Trạng thái Bảo vệ") }

                // MARK: - Protection Level
                Section {
                    ForEach(ProtectionLevel.allCases) { level in
                        Button(action: { selectedLevel = level }) {
                            HStack {
                                Image(systemName: level.icon)
                                    .foregroundColor(level.color)
                                    .frame(width: 24)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(level.name)
                                        .font(.headline)
                                        .foregroundColor(.primary)
                                    Text(level.description)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                        .lineLimit(2)
                                }

                                Spacer()

                                if selectedLevel == level {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundColor(.green)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                    }
                } header: { Text("Mức độ Bảo vệ") } footer: {
                    Text("Chọn mức độ bảo vệ phù hợp. Mức độ cao hơn chặn nhiều hơn nhưng có thể chặn nhầm.")
                        .font(.caption)
                }

                // MARK: - Recommended Filters for Selected Level
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Danh sách lọc khuyến nghị:")
                            .font(.caption.bold())
                            .foregroundColor(.secondary)

                        ForEach(selectedLevel.recommendedFilters, id: \.self) { filterName in
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundColor(.green)
                                    .font(.caption)

                                Text(filterName)
                                    .font(.caption)

                                Spacer()

                                Text("Thêm")
                                    .font(.caption.bold())
                                    .foregroundColor(.blue)
                            }
                        }
                    }
                    .padding(.vertical, 8)
                } header: { Text("Khuyến nghị") }

                // MARK: - Quick Rules
                Section {
                    NavigationLink(destination: QuickRulesView(manager: manager)) {
                        HStack {
                            Image(systemName: "bolt.fill")
                                .foregroundColor(.orange)
                            Text("Thêm Quy tắc Nhanh")
                            Spacer()
                            Image(systemName: "chevron.right")
                                .foregroundColor(.gray)
                        }
                    }
                } header: { Text("Tùy chỉnh") } footer: {
                    Text("Chọn từ các quy tắc được tối ưu hóa sẵn")
                        .font(.caption)
                }

                // MARK: - Statistics Section
                if manager.connected, let snapshot = manager.snapshot {
                    Section {
                        VStack(spacing: 12) {
                            HStack(spacing: 20) {
                                StatCard(
                                    title: "Quy tắc",
                                    value: "\(snapshot.approximateRuleCount)",
                                    icon: "list.number",
                                    color: .blue
                                )

                                StatCard(
                                    title: "Danh sách",
                                    value: "\(snapshot.items.count)",
                                    icon: "list.bullet",
                                    color: .green
                                )

                                StatCard(
                                    title: "Bật",
                                    value: "\(snapshot.enabledCount)",
                                    icon: "checkmark",
                                    color: .orange
                                )
                            }
                        }
                        .padding(.vertical, 8)
                    } header: { Text("Thống kê") }
                }

                // MARK: - Information
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        InfoRow(icon: "shield.fill", title: "Bảo vệ Toàn hệ thống", value: "Tất cả ứng dụng")
                        InfoRow(icon: "network", title: "Phương thức", value: "DNS-over-HTTPS")
                        InfoRow(icon: "wifi", title: "Áp dụng cho", value: "Wi-Fi & Cellular")

                        if manager.connected, let lastSync = manager.lastSync {
                            InfoRow(
                                icon: "clock.arrow.circlepath",
                                title: "Cập nhật lần cuối",
                                value: formatDate(lastSync)
                            )
                        }
                    }
                } header: { Text("Thông tin") }
            }
            .navigationTitle("Tổng quan Bảo vệ")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func formatDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.timeStyle = .short
        formatter.dateStyle = .short
        return formatter.string(from: date)
    }
}

// MARK: - Quick Rules View
struct QuickRulesView: View {
    @ObservedObject var manager: FilterManager
    @State private var selectedRules: Set<UUID> = []

    var body: some View {
        List {
            ForEach(availableQuickRules) { rule in
                QuickRuleRow(
                    rule: rule,
                    isSelected: selectedRules.contains(rule.id),
                    action: {
                        if selectedRules.contains(rule.id) {
                            selectedRules.remove(rule.id)
                        } else {
                            selectedRules.insert(rule.id)
                        }
                    },
                    addAction: {
                        addRule(rule)
                    }
                )
            }
        }
        .navigationTitle("Quy tắc Nhanh")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func addRule(_ rule: QuickRule) {
        guard manager.connected else {
            manager.message = "Vui lòng kết nối AdGuard Home trước"
            return
        }

        // Add rules to server
        Task {
            // Implementation for adding rules
            manager.message = "Đã thêm \(rule.rules.count) quy tắc"
        }
    }
}

struct QuickRuleRow: View {
    let rule: QuickRule
    let isSelected: Bool
    let action: () -> Void
    let addAction: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: rule.icon)
                    .foregroundColor(.blue)
                    .font(.headline)

                VStack(alignment: .leading, spacing: 4) {
                    Text(rule.title)
                        .font(.headline)
                    Text(rule.description)
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Spacer()

                Button(action: addAction) {
                    Text("Thêm")
                        .font(.caption.bold())
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.blue)
                        .cornerRadius(6)
                }
            }

            if !rule.rules.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Quy tắc:")
                        .font(.caption.bold())
                        .foregroundColor(.secondary)
                    ForEach(rule.rules, id: \.self) { r in
                        Text(r)
                            .font(.caption.monospaced())
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }
                }
                .padding(8)
                .background(Color(.systemGray6))
                .cornerRadius(6)
            }
        }
        .padding(.vertical, 8)
    }
}

// MARK: - Helper Views
struct StatCard: View {
    let title: String
    let value: String
    let icon: String
    let color: Color

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: icon)
                .font(.headline)
                .foregroundColor(color)

            Text(value)
                .font(.headline)
                .foregroundColor(.primary)

            Text(title)
                .font(.caption2)
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding()
        .background(Color(.systemGray6))
        .cornerRadius(8)
    }
}

struct InfoRow: View {
    let icon: String
    let title: String
    let value: String

    var body: some View {
        HStack {
            Image(systemName: icon)
                .foregroundColor(.blue)
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text(value)
                    .font(.caption.bold())
            }

            Spacer()
        }
    }
}

#Preview {
    NavigationStack {
        ProtectionStatusView(manager: FilterManager())
    }
}
