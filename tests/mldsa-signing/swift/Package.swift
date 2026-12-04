// swift-tools-version: 5.9
// Wycheproof ML-DSA signing vectors against SwiftDilithium, through its public interface.
// Version pinned with "exact" (the same as in ../../small-packages) so that the log says exactly what was tested.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import PackageDescription

let package = Package(
    name: "MldsaSigningSwift",
    dependencies: [
        .package(url: "https://github.com/leif-ibsen/SwiftDilithium", exact: "3.6.0"),
    ],
    targets: [
        .executableTarget(name: "sign-dilithium", dependencies: [.product(name: "SwiftDilithium", package: "SwiftDilithium")]),
    ]
)
