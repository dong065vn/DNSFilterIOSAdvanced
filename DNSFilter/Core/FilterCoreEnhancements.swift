import Foundation

// MARK: - Filter Category & Organization
enum FilterCategory: String, CaseIterable, Codable {
    case adblocking = "Chặn quảng cáo"
    case privacy = "Quyền riêng tư"
    case security = "Bảo mật"
    case custom = "Tùy chỉnh"

    var icon: String {
        switch self {
        case .adblocking: return "xmark.circle"
        case .privacy: return "eye.slash"
        case .security: return "shield.fill"
        case .custom: return "wrench"
        }
    }

    var color: String {
        switch self {
        case .adblocking: return "#FF6B6B"  // Red
        case .privacy: return "#4ECDC4"     // Teal
        case .security: return "#FF9F1C"    // Orange
        case .custom: return "#6C63FF"      // Purple
        }
    }
}

// MARK: - Enhanced Filter Preset with Category
struct FilterPresetEnhanced: Identifiable {
    let id = UUID()
    let name: String
    let url: String
    let note: String
    let category: FilterCategory
    let priority: Int  // Lower = higher priority
    let estimatedRuleCount: Int
    let lastUpdated: Date?

    // Recommended compatibility check
    func isCompatibleWith(_ other: FilterPresetEnhanced) -> Bool {
        // Some filters shouldn't be used together
        let incompatible: Set<String> = [
            "OISD Small:OISD Big",
            "OISD Big:OISD Small",
            "HaGeZi Multi Light:HaGeZi Multi Normal",
            "HaGeZi Multi Normal:HaGeZi Multi Light"
        ]

        let pair = "\(self.name):\(other.name)"
        return !incompatible.contains(pair)
    }
}

// Enhanced Filter Catalog with new filters
extension FilterPresetEnhanced {
    static let enhancedCatalog: [FilterPresetEnhanced] = [
        // MARK: - Ad Blocking
        FilterPresetEnhanced(
            name: "AdGuard DNS Filter",
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            note: "Chính thức, quảng cáo & tracking",
            category: .adblocking,
            priority: 1,
            estimatedRuleCount: 50000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "AdGuard Mobile Ads",
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/mobile.txt",
            note: "Chặn quảng cáo di động (toàn ứng dụng)",
            category: .adblocking,
            priority: 2,
            estimatedRuleCount: 15000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "OISD Small",
            url: "https://small.oisd.nl",
            note: "Gọn nhẹ, ưu tiên quảng cáo",
            category: .adblocking,
            priority: 3,
            estimatedRuleCount: 8000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "OISD Big",
            url: "https://big.oisd.nl",
            note: "Rộng hơn Small; không dùng cùng",
            category: .adblocking,
            priority: 4,
            estimatedRuleCount: 50000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "HaGeZi Multi Light",
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
            note: "Bảo vệ nhẹ, ít chặn nhầm",
            category: .adblocking,
            priority: 5,
            estimatedRuleCount: 10000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "HaGeZi Multi Normal",
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
            note: "Bảo vệ toàn diện",
            category: .adblocking,
            priority: 6,
            estimatedRuleCount: 100000,
            lastUpdated: Date()
        ),

        // MARK: - Privacy Protection
        FilterPresetEnhanced(
            name: "EasyList",
            url: "https://easylist.to/easylist/easylist.txt",
            note: "Danh sách quảng cáo phổ biến",
            category: .privacy,
            priority: 7,
            estimatedRuleCount: 60000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Tracking Protection",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tracking.txt",
            note: "Chặn trang theo dõi",
            category: .privacy,
            priority: 8,
            estimatedRuleCount: 30000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Facebook Tracker",
            url: "https://raw.githubusercontent.com/jmdugan/blocklists/master/corporations/facebook/all",
            note: "Chặn tất cả domain theo dõi của Facebook",
            category: .privacy,
            priority: 9,
            estimatedRuleCount: 500,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Google Services",
            url: "https://raw.githubusercontent.com/jmdugan/blocklists/master/corporations/google/all",
            note: "Chặn các dịch vụ theo dõi của Google",
            category: .privacy,
            priority: 10,
            estimatedRuleCount: 1000,
            lastUpdated: Date()
        ),

        // MARK: - Security & Malware Protection
        FilterPresetEnhanced(
            name: "Phishing Army Extended",
            url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
            note: "Chặn trang lừa đảo, phishing, malware",
            category: .security,
            priority: 11,
            estimatedRuleCount: 10000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "URLhaus Malware",
            url: "https://urlhaus-api.abuse.ch/downloads/csv_recent/",
            note: "Chặn trang web chứa malware",
            category: .security,
            priority: 12,
            estimatedRuleCount: 5000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Cryptomining & Botnet",
            url: "https://raw.githubusercontent.com/jakejarvis/blocklists/master/blocklists/all.txt",
            note: "Chặn trang đào tiền mã hóa, botnet",
            category: .security,
            priority: 13,
            estimatedRuleCount: 3000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Ransomware Protection",
            url: "https://raw.githubusercontent.com/Windows10Privacy/Windows10Privacy/main/assets/ransomware-domains.txt",
            note: "Chặn các domain liên quan tới ransomware",
            category: .security,
            priority: 14,
            estimatedRuleCount: 2000,
            lastUpdated: Date()
        ),

        // MARK: - Vietnam-specific Protection
        FilterPresetEnhanced(
            name: "VNPHISHING Blocklist",
            url: "https://raw.githubusercontent.com/kvm1419/vnphishing/main/phishing.txt",
            note: "Danh sách lừa đảo Tiếng Việt",
            category: .security,
            priority: 15,
            estimatedRuleCount: 1000,
            lastUpdated: Date()
        ),

        FilterPresetEnhanced(
            name: "Vietnamese Ads",
            url: "https://raw.githubusercontent.com/lightswitch05/hosts/master/ads-and-tracking-extended.txt",
            note: "Chặn quảng cáo tiếng Việt",
            category: .adblocking,
            priority: 16,
            estimatedRuleCount: 5000,
            lastUpdated: Date()
        ),
    ]
}

// MARK: - Advanced Rule Support
enum ADGRuleType {
    case basic(allow: Bool, domain: String)
    case regex(allow: Bool, pattern: String)
    case clientIP(clientIP: String, rule: String)
    case modifiers(rule: String, modifiers: [String: String])
}

struct AdvancedRule: Codable, Identifiable {
    let id: String
    let rule: String
    let description: String?
    let enabled: Bool
    let type: String  // "basic", "regex", "clientIP", etc.
    let category: String
    let createdAt: Date
    let lastModified: Date

    // Parse ADG format rule
    static func fromADGFormat(_ raw: String) -> AdvancedRule? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty && !trimmed.hasPrefix("!") else { return nil }

        var ruleType = "basic"
        var category = "custom"

        if trimmed.hasPrefix("/") && trimmed.hasSuffix("/") {
            ruleType = "regex"
        } else if trimmed.contains("$") {
            ruleType = "modifiers"
        } else if trimmed.contains("@@") {
            category = "whitelist"
        } else {
            category = "blocking"
        }

        return AdvancedRule(
            id: UUID().uuidString,
            rule: trimmed,
            description: nil,
            enabled: true,
            type: ruleType,
            category: category,
            createdAt: Date(),
            lastModified: Date()
        )
    }

    // Validate rule syntax
    static func validate(_ rule: String) -> (valid: Bool, error: String?) {
        let trimmed = rule.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !trimmed.isEmpty else {
            return (false, "Quy tắc không được trống")
        }

        // Check for valid ADG syntax
        if trimmed.hasPrefix("||") || trimmed.hasPrefix("@@||") {
            guard trimmed.hasSuffix("^") else {
                return (false, "Quy tắc domain phải kết thúc bằng ^")
            }
        } else if trimmed.hasPrefix("/") {
            guard trimmed.hasSuffix("/") else {
                return (false, "Quy tắc regex phải kết thúc bằng /")
            }
        }

        return (true, nil)
    }
}

// MARK: - Filter Performance Metrics
struct FilterMetrics: Codable {
    let filterId: Int64
    let filterName: String
    let rulesMatched: Int
    let averageResponseTime: Double  // milliseconds
    let effectiveness: Double  // 0-100%
    let lastUpdated: Date
    let errorRate: Double  // percentage of false positives

    var performance: String {
        switch effectiveness {
        case 80...: return "Xuất sắc"
        case 60...79: return "Tốt"
        case 40...59: return "Trung bình"
        default: return "Cần cải thiện"
        }
    }
}

// MARK: - Filter Recommendation Engine
struct FilterRecommendation {
    let protectionLevel: String
    let recommendedFilters: [String]
    let reasoning: String
    let estimatedTotalRules: Int
    let estimatedMemoryUsage: Int  // MB
    let performanceImpact: String
}

class FilterRecommendationEngine {
    static func recommendFilters(
        for protectionLevel: String,
        excludeIncompatible: Bool = true
    ) -> FilterRecommendation {
        let recommendations = FilterPresetEnhanced.enhancedCatalog

        let (selected, reasoning) = switch protectionLevel {
        case "minimal":
            (["AdGuard DNS Filter"], "Lọc quảng cáo cơ bản với tác động tối thiểu")
        case "standard":
            (["AdGuard DNS Filter", "OISD Small"], "Quảng cáo + Tracking cơ bản")
        case "strict":
            (["AdGuard DNS Filter", "OISD Small", "Phishing Army"], "Quảng cáo + Tracking + Bảo mật")
        case "ultimate":
            (["AdGuard DNS Filter", "OISD Big", "Phishing Army", "Cryptomining & Botnet"],
             "Bảo vệ toàn diện - Quảng cáo, Tracking, Phishing, Malware")
        default:
            (["AdGuard DNS Filter"], "Lọc mặc định")
        }

        let totalRules = recommendations
            .filter { selected.contains($0.name) }
            .reduce(0) { $0 + $1.estimatedRuleCount }

        let memoryUsage = totalRules / 10  // Rough estimate

        return FilterRecommendation(
            protectionLevel: protectionLevel,
            recommendedFilters: selected,
            reasoning: reasoning,
            estimatedTotalRules: totalRules,
            estimatedMemoryUsage: memoryUsage,
            performanceImpact: memoryUsage > 100 ? "Trung bình" : "Tối thiểu"
        )
    }
}

// MARK: - Filter Update Management
struct FilterUpdatePolicy: Codable {
    var autoUpdate: Bool = true
    var updateInterval: TimeInterval = 86400  // 24 hours
    var checkOnAppLaunch: Bool = true
    var allowCellularUpdates: Bool = true
    var notifyOnUpdate: Bool = true
    var maxConcurrentUpdates: Int = 2

    // Optimize based on device characteristics
    static func optimizedFor(_ deviceType: String) -> FilterUpdatePolicy {
        var policy = FilterUpdatePolicy()

        if deviceType == "iPhone" {
            policy.updateInterval = 86400 * 2  // 48 hours
            policy.allowCellularUpdates = false
        } else if deviceType == "iPad" {
            policy.updateInterval = 86400  // 24 hours
        }

        return policy
    }
}

// MARK: - Security Configuration
struct SecurityConfiguration: Codable {
    var supportsDOT: Bool = true  // DNS-over-TLS
    var supportsDoQ: Bool = true  // DNS-over-QUIC
    var validateDNSSEC: Bool = true
    var stripECS: Bool = true  // Encrypted Client Subnet
    var enableQueryLogging: Bool = false
    var logRetentionDays: Int = 7

    enum DNSEncryption: String, Codable {
        case https = "DoH"
        case tls = "DoT"
        case quic = "DoQ"
    }

    var preferredEncryption: DNSEncryption = .https
}

// MARK: - Privacy Protection Lists
struct PrivacyProtectionLists {
    static let googleTrackers = [
        "||google-analytics.com^",
        "||googleadservices.com^",
        "||doubleclick.net^",
        "||gstatic.com^",
        "||googleapis.com^",
    ]

    static let facebookTrackers = [
        "||facebook.com^",
        "||fbcdn.net^",
        "||connect.facebook.net^",
        "||staticxx.facebook.com^",
    ]

    static let amazonTrackers = [
        "||amazon-adsystem.com^",
        "||aax.amazon-adsystem.com^",
        "||ad.amazon.com^",
    ]

    static let linkedInTrackers = [
        "||linkedin.com^",
        "||licdn.com^",
        "||platform.linkedin.com^",
    ]

    static let twitterTrackers = [
        "||twitter.com^",
        "||t.co^",
        "||analytics.twitter.com^",
    ]

    static let allTrackerLists: [String: [String]] = [
        "Google": googleTrackers,
        "Facebook": facebookTrackers,
        "Amazon": amazonTrackers,
        "LinkedIn": linkedInTrackers,
        "Twitter": twitterTrackers,
    ]
}

// MARK: - Extension for checking filter compatibility
extension Array where Element == FilterPresetEnhanced {
    func checkCompatibility() -> (compatible: Bool, conflicts: [String]) {
        var conflicts: [String] = []

        for i in 0..<self.count {
            for j in (i+1)..<self.count {
                if !self[i].isCompatibleWith(self[j]) {
                    conflicts.append("\(self[i].name) & \(self[j].name)")
                }
            }
        }

        return (conflicts.isEmpty, conflicts)
    }
}
