// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DNSFilterCore",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "DNSFilterCore", targets: ["DNSFilterCore"])],
    targets: [
        .target(name: "DNSFilterCore", path: "DNSFilter/Core"),
        .testTarget(name: "DNSFilterCoreTests", dependencies: ["DNSFilterCore"], path: "Tests/DNSFilterCoreTests")
    ]
)
