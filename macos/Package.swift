// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let repoRoot = packageDir.deletingLastPathComponent()

func resolveFFILibDir() -> String? {
    let env = ProcessInfo.processInfo.environment
    if let explicit = env["BOTTOMLESS_FFI_LIB_DIR"], !explicit.isEmpty {
        return explicit
    }
    let candidates = [
        repoRoot.appendingPathComponent("target/release"),
        repoRoot.appendingPathComponent("target/debug"),
    ]
    for dir in candidates {
        let libPath = dir.appendingPathComponent("libbottomless_fskit_ffi.a").path
        if FileManager.default.fileExists(atPath: libPath) {
            return dir.path
        }
    }
    return nil
}

let ffiLibDir = resolveFFILibDir()
let requireAppex = ProcessInfo.processInfo.environment["BOTTOMLESS_BUILD_APPEX"] == "1"

var products: [Product] = [
    .library(
        name: "BottomlessFSKitCore",
        targets: ["BottomlessFSKitCore"]
    ),
]

let cltTestingPlugins = "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"
let testSwiftSettings: [SwiftSetting] = FileManager.default.fileExists(atPath: cltTestingPlugins)
    ? [.unsafeFlags(["-plugin-path", cltTestingPlugins])]
    : []

var targets: [Target] = [
    .target(
        name: "CBottomlessFSKit",
        path: "Sources/CBottomlessFSKit",
        publicHeadersPath: "include"
    ),
    .target(
        name: "BottomlessFSKitCore",
        dependencies: ["CBottomlessFSKit"],
        path: "Sources/BottomlessFSKitCore"
    ),
    .testTarget(
        name: "BottomlessFSKitCoreTests",
        dependencies: ["BottomlessFSKitCore", "CBottomlessFSKit"],
        path: "Tests/BottomlessFSKitCoreTests",
        swiftSettings: testSwiftSettings
    ),
]

if requireAppex {
    var linkerSettings: [LinkerSetting] = [
        .linkedFramework("FSKit", .when(platforms: [.macOS])),
        .linkedFramework("Security", .when(platforms: [.macOS])),
        .linkedFramework("CoreFoundation", .when(platforms: [.macOS])),
    ]
    if let libDir = ffiLibDir {
        linkerSettings.insert(.unsafeFlags(["-L\(libDir)", "-lbottomless_fskit_ffi"]), at: 0)
    }

    products.append(
        .executable(
            name: "BottomlessFS",
            targets: ["BottomlessFS"]
        )
    )
    targets.append(
        .executableTarget(
            name: "BottomlessFS",
            dependencies: ["BottomlessFSKitCore", "CBottomlessFSKit"],
            path: "Sources/BottomlessFS",
            linkerSettings: linkerSettings
        )
    )
}

let package = Package(
    name: "BottomlessMacOS",
    platforms: [
        .macOS(.v15),
    ],
    products: products,
    targets: targets
)
