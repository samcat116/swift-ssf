// swift-tools-version: 6.2
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "SwiftSSF",
    // Nothing here needs a modern floor: the dependencies are NIO, Crypto,
    // Logging and AsyncHTTPClient, all of which sit far lower, and the sources
    // carry no `@available` guards or macOS 26 stdlib API. Keep the floor no
    // higher than consumers need — a product whose floor exceeds the
    // consumer's is unlinkable, not merely unavailable, and SwiftPM fails the
    // build with "requires minimum platform version 26.0 ... but this target
    // supports 15.0". The other Apple platforms track the same OS generation.
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
        .watchOS(.v11),
        .tvOS(.v18),
        .visionOS(.v2)
    ],
    products: [
        .library(
            name: "SwiftSSF",
            targets: ["SwiftSSF"]
        ),
        .executable(
            name: "ExampleReceiver",
            targets: ["ExampleReceiver"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.58.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"),
        .package(url: "https://github.com/swift-server/async-http-client.git", from: "1.19.0"),
        .package(url: "https://github.com/apple/swift-nio-http2.git", from: "1.28.0")
    ],
    targets: [
        .target(
            name: "SwiftSSF",
            dependencies: [
                .product(name: "NIO", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
                .product(name: "NIOFoundationCompat", package: "swift-nio"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "Logging", package: "swift-log"),
                .product(name: "AsyncHTTPClient", package: "async-http-client"),
                .product(name: "NIOHTTP2", package: "swift-nio-http2")
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .executableTarget(
            name: "ExampleReceiver",
            dependencies: ["SwiftSSF"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SwiftSSFTests",
            dependencies: ["SwiftSSF"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
    ]
)
