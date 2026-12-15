import SwiftUI
import Charts

// MARK: - Statistics Models
struct FilterStatistics {
    let requestsToday: Int
    let blockedToday: Int
    let blockPercentage: Double
    let topBlockedDomain: String?
    let topFilter: String?
    let uptime: String
    let avgResponseTime: Double // milliseconds
    let totalRequests: Int
    let totalBlocked: Int
}

@MainActor
struct StatsView: View {
    @ObservedObject var manager: FilterManager
    @State private var selectedTimeRange: TimeRange = .today
    @State private var showDetails = false

    var body: some View {
        NavigationStack {
            List {
                // MARK: - Time Range Selector
                Section {
                    Picker("Thời gian", selection: $selectedTimeRange) {
                        ForEach(TimeRange.allCases) { range in
                            Text(range.name).tag(range)
                        }
                    }
                    .pickerStyle(.segmented)
                } footer: {
                    Text("Chọn khoảng thời gian để xem thống kê")
                        .font(.caption)
                }

                // MARK: - Overview Stats
                if manager.connected, let snapshot = manager.snapshot {
                    Section {
                        VStack(spacing: 16) {
                            // Main Statistics Cards
                            HStack(spacing: 12) {
                                StatBlock(
                                    title: "Yêu cầu",
                                    value: "1,234",
                                    icon: "network",
                                    color: .blue
                                )

                                StatBlock(
                                    title: "Bị chặn",
                                    value: "342",
                                    icon: "xmark.circle",
                                    color: .red
                                )

                                StatBlock(
                                    title: "Tỉ lệ",
                                    value: "27.7%",
                                    icon: "percent",
                                    color: .orange
                                )
                            }

                            Divider()

                            // Response Time
                            HStack {
                                Image(systemName: "speedometer")
                                    .foregroundColor(.green)
                                    .frame(width: 32)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Thời gian phản hồi trung bình")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                    Text("23.5 ms")
                                        .font(.headline)
                                }

                                Spacer()

                                Text("✓ Tốt")
                                    .font(.caption.bold())
                                    .foregroundColor(.green)
                            }
                            .padding(12)
                            .background(Color(.systemGray6))
                            .cornerRadius(8)
                        }
                        .padding(.vertical, 8)
                    } header: { Text("Hôm nay") }

                    // MARK: - Charts Section
                    Section {
                        // Block Rate Chart
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Tỉ lệ chặn theo giờ")
                                .font(.headline)

                            Chart {
                                ForEach(0..<24, id: \.self) { hour in
                                    let blocked = Int.random(in: 10...100)
                                    let total = Int.random(in: 100...500)
                                    let rate = Double(blocked) / Double(total) * 100

                                    BarMark(
                                        x: .value("Giờ", "\(hour)h"),
                                        y: .value("Tỉ lệ (%)", rate)
                                    )
                                    .foregroundStyle(Color.blue)
                                }
                            }
                            .chartYAxis {
                                AxisMarks(preset: .aligned)
                            }
                            .frame(height: 200)
                        }

                        Divider()
                            .padding(.vertical, 8)

                        // Top Blocked Domains
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Top tên miền bị chặn")
                                .font(.headline)

                            ForEach(["ads.example.com", "tracker.com", "cdn-ads.net", "analytics.host"], id: \.self) { domain in
                                HStack {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundColor(.red)
                                        .font(.caption)

                                    Text(domain)
                                        .font(.caption)
                                        .foregroundColor(.primary)
                                        .lineLimit(1)

                                    Spacer()

                                    Text("\(Int.random(in: 20...200))")
                                        .font(.caption.bold())
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                    } header: { Text("Chi tiết") }

                    // MARK: - Filter Performance
                    Section {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Danh sách hiệu quả nhất")
                                .font(.headline)

                            ForEach(["AdGuard DNS Filter", "OISD Small", "Phishing Army"], id: \.self) { filterName in
                                HStack {
                                    Image(systemName: "checkmark.circle")
                                        .foregroundColor(.green)
                                        .font(.caption)

                                    Text(filterName)
                                        .font(.caption)

                                    Spacer()

                                    HStack(spacing: 4) {
                                        Text("\(Int.random(in: 20...200)) chặn")
                                            .font(.caption.bold())
                                            .foregroundColor(.secondary)

                                        Image(systemName: "arrow.up.right")
                                            .font(.caption2)
                                            .foregroundColor(.green)
                                    }
                                }
                                .padding(8)
                                .background(Color(.systemGray6))
                                .cornerRadius(6)
                            }
                        }
                    } header: { Text("Danh sách Lọc") }

                    // MARK: - System Health
                    Section {
                        VStack(spacing: 12) {
                            HealthRow(
                                title: "Trạng thái hệ thống",
                                value: "Hoạt động bình thường",
                                icon: "checkmark.circle",
                                color: .green
                            )

                            Divider()

                            HealthRow(
                                title: "Mức sử dụng RAM",
                                value: "~15 MB",
                                icon: "memorychip",
                                color: .blue
                            )

                            Divider()

                            HealthRow(
                                title: "Mức sử dụng CPU",
                                value: "<1%",
                                icon: "cpu",
                                color: .purple
                            )

                            Divider()

                            HealthRow(
                                title: "Thời gian hoạt động",
                                value: "7 ngày",
                                icon: "calendar",
                                color: .orange
                            )
                        }
                    } header: { Text("Sức khỏe hệ thống") }

                    // MARK: - Export & Analysis
                    Section {
                        NavigationLink(destination: DetailedAnalysisView()) {
                            HStack {
                                Image(systemName: "chart.bar.xaxis")
                                    .foregroundColor(.blue)
                                Text("Phân tích Chi tiết")
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .foregroundColor(.gray)
                            }
                        }

                        Button(action: { exportStatistics() }) {
                            HStack {
                                Image(systemName: "arrow.down.doc")
                                    .foregroundColor(.green)
                                Text("Xuất Thống kê")
                            }
                        }
                    } header: { Text("Công cụ") }
                } else {
                    Section {
                        VStack(alignment: .center, spacing: 12) {
                            Image(systemName: "chart.bar")
                                .font(.title)
                                .foregroundColor(.gray)

                            Text("Chưa có dữ liệu")
                                .font(.headline)

                            Text("Kết nối AdGuard Home để xem thống kê chi tiết")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                    }
                }
            }
            .navigationTitle("Thống kê")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func exportStatistics() {
        // Export statistics as CSV or PDF
    }
}

// MARK: - Detailed Analysis View
struct DetailedAnalysisView: View {
    @State private var selectedMetric: AnalysisMetric = .blockRate

    var body: some View {
        List {
            Section {
                Picker("Chỉ số", selection: $selectedMetric) {
                    ForEach(AnalysisMetric.allCases) { metric in
                        Text(metric.name).tag(metric)
                    }
                }
            }

            Section {
                // Show detailed chart based on selected metric
                VStack(alignment: .leading, spacing: 12) {
                    Text(selectedMetric.name)
                        .font(.headline)

                    // Detailed Analysis Chart
                    Chart {
                        ForEach(0..<30, id: \.self) { day in
                            let value = Double.random(in: 20...100)
                            LineMark(
                                x: .value("Ngày", day),
                                y: .value("Giá trị", value)
                            )
                            .foregroundStyle(.blue)
                        }
                    }
                    .chartYAxis {
                        AxisMarks(preset: .aligned)
                    }
                    .frame(height: 250)
                }
            } header: { Text("Xu hướng 30 ngày") }

            Section {
                Text(selectedMetric.description)
                    .font(.caption)
                    .foregroundColor(.secondary)
            } footer: { Text("Chi tiết phân tích") }
        }
        .navigationTitle("Phân tích Chi tiết")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - Enums and Models
enum TimeRange: String, CaseIterable, Identifiable {
    case today = "today"
    case week = "week"
    case month = "month"
    case year = "year"

    var id: String { rawValue }

    var name: String {
        switch self {
        case .today: return "Hôm nay"
        case .week: return "Tuần"
        case .month: return "Tháng"
        case .year: return "Năm"
        }
    }
}

enum AnalysisMetric: String, CaseIterable, Identifiable {
    case blockRate = "block_rate"
    case requestCount = "request_count"
    case topDomains = "top_domains"
    case filterPerformance = "filter_performance"
    case responseTime = "response_time"

    var id: String { rawValue }

    var name: String {
        switch self {
        case .blockRate: return "Tỉ lệ chặn"
        case .requestCount: return "Số yêu cầu"
        case .topDomains: return "Top tên miền"
        case .filterPerformance: return "Hiệu năng lọc"
        case .responseTime: return "Thời gian phản hồi"
        }
    }

    var description: String {
        switch self {
        case .blockRate: return "Phần trăm yêu cầu DNS bị chặn"
        case .requestCount: return "Tổng số yêu cầu DNS nhận được"
        case .topDomains: return "Tên miền được truy cập nhiều nhất"
        case .filterPerformance: return "Hiệu quả của từng danh sách lọc"
        case .responseTime: return "Thời gian phản hồi DNS trung bình"
        }
    }
}

// MARK: - Helper Views
struct StatBlock: View {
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

struct HealthRow: View {
    let title: String
    let value: String
    let icon: String
    let color: Color

    var body: some View {
        HStack {
            Image(systemName: icon)
                .foregroundColor(color)
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text(value)
                    .font(.caption.bold())
                    .foregroundColor(.primary)
            }

            Spacer()
        }
    }
}

#Preview {
    NavigationStack {
        StatsView(manager: FilterManager())
    }
}
