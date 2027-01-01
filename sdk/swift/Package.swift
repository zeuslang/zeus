// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ZeusRuntime",
    platforms: [
        .macOS(.v13),
        .iOS(.v16)
    ],
    products: [
        .library(name: "ZeusRuntime", targets: ["ZeusRuntime"])
    ],
    targets: [
        .systemLibrary(
            name: "CZeus",
            path: "Sources/CZeus"
        ),
        .target(
            name: "ZeusRuntime",
            dependencies: ["CZeus"],
            path: "Sources/ZeusRuntime"
        ),
        .testTarget(
            name: "ZeusRuntimeTests",
            dependencies: ["ZeusRuntime"],
            path: "Tests/ZeusRuntimeTests"
        )
    ]
)
