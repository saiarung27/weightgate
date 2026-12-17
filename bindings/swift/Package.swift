// swift-tools-version:5.9
//
// Swift API for weightgate. `WeightgateFFI.xcframework` is built by
// tools/build-xcframework.sh (or downloaded from a release) and holds the
// Rust library plus weightgate.h and its module map.
import PackageDescription

let package = Package(
    name: "Weightgate",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "Weightgate", targets: ["Weightgate"]),
    ],
    targets: [
        .binaryTarget(name: "WeightgateFFI", path: "WeightgateFFI.xcframework"),
        .target(name: "Weightgate", dependencies: ["WeightgateFFI"]),
        .testTarget(name: "WeightgateTests", dependencies: ["Weightgate"]),
    ]
)
