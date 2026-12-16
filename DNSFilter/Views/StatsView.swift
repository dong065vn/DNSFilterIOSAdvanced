import SwiftUI
import Charts

// Every number on this screen comes from GET /control/stats of the connected AdGuard Home.
@MainActor
struct StatsView: View {
    @ObservedObject var manager: FilterManager

    var body: some View {
        NavigationStack {
            List {
                if !manager.connected {
                    emptySection("Kết nối AdGuard Home ở tab Bộ lọc để xem thống kê")
                } else {
                    if let error = manager.statsError {
                        Section {
                            Text("Không tải được thống kê: " + error).foregroundStyle(.red).font(.footnote)
                            if manager.stats != nil {
                                Text("Số liệu bên dưới là lần tải trước.").font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                    }
                    if let stats = manager.stats {
                        overviewSection(stats)
                        chartSection(stats)
                        topSection(stats)
                        Section {
                            ShareLink(item: stats.csv) { Label("Xuất thống kê (CSV)", systemImage: "square.and.arrow.up") }
                        }
                    } else if manager.statsBusy {
                        Section { ProgressView("Đang tải thống kê…") }
                    } else {
                        emptySection("Kéo xuống để tải lại")
                    }
                }
            }
            .navigationTitle("Thống kê")
            .navigationBarTitleDisplayMode(.inline)
            .task(id: manager.connectedURL) { await manager.loadStats() }
            .refreshable { await manager.loadStats() }
        }
    }

    private func emptySection(_ detail: String) -> some View {
        Section {
            VStack(spacing: 12) {
                Image(systemName: "chart.bar").font(.title).foregroundColor(.gray)
                Text("Chưa có dữ liệu").font(.headline)
                Text(detail).font(.caption).foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
        }
    }

    private func overviewSection(_ stats: ServerStats) -> some View {
        Section {
            HStack(spacing: 12) {
                StatBlock(title: "Yêu cầu", value: stats.totalQueries.formatted(), icon: "network", color: .blue)
                StatBlock(title: "Bị chặn", value: stats.blockedByFilters.formatted(), icon: "xmark.circle", color: .red)
                StatBlock(title: "Tỉ lệ", value: stats.blockRate.map { $0.formatted(.percent.precision(.fractionLength(1))) } ?? "—", icon: "percent", color: .orange)
            }
            .padding(.vertical, 8)
            LabeledContent("Chặn do Safe Browsing", value: stats.blockedBySafeBrowsing.formatted())
            LabeledContent("Chặn do kiểm soát phụ huynh", value: stats.blockedByParental.formatted())
            LabeledContent("Thời gian xử lý trung bình", value: (stats.averageProcessingSeconds * 1000).formatted(.number.precision(.fractionLength(1))) + " ms")
        } header: { Text("Toàn máy chủ") } footer: {
            Text("Gồm mọi thiết bị dùng máy chủ, trong khoảng lưu thống kê đã đặt trên AdGuard Home. Nếu máy chủ tắt thống kê, các số sẽ bằng 0.")
        }
    }

    @ViewBuilder
    private func chartSection(_ stats: ServerStats) -> some View {
        let count = min(stats.queriesSeries.count, stats.blockedSeries.count)
        if count > 1 {
            let unit = stats.timeUnits == "days" ? "ngày" : "giờ"
            Section {
                Chart {
                    ForEach(0..<count, id: \.self) { index in
                        BarMark(
                            x: .value("Cách hiện tại (\(unit))", index - count + 1),
                            y: .value("Tỉ lệ (%)", rate(stats.blockedSeries[index], of: stats.queriesSeries[index]))
                        )
                    }
                }
                .frame(height: 200)
            } header: { Text("Tỉ lệ chặn theo \(unit)") } footer: {
                Text("Trục ngang: số \(unit) trước hiện tại (0 là mới nhất). Trục dọc: phần trăm bị chặn.")
            }
        }
    }

    private func rate(_ blocked: Int, of total: Int) -> Double {
        total > 0 ? Double(blocked) / Double(total) * 100 : 0
    }

    private func topSection(_ stats: ServerStats) -> some View {
        Section("Top tên miền bị chặn") {
            if stats.topBlockedDomains.isEmpty {
                Text("Máy chủ chưa ghi nhận tên miền nào").foregroundStyle(.secondary)
            }
            ForEach(Array(stats.topBlockedDomains.prefix(10))) { item in
                HStack {
                    Text(item.domain).font(.caption.monospaced()).lineLimit(1).textSelection(.enabled)
                    Spacer()
                    Text(item.count.formatted()).font(.caption.bold()).foregroundStyle(.secondary)
                }
            }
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
                .lineLimit(1)
                .minimumScaleFactor(0.6)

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

#Preview {
    StatsView(manager: FilterManager())
}
