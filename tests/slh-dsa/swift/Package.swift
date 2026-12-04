// swift-tools-version: 5.9
// NIST ACVP SLH-DSA (FIPS 205) vectors and our own edge cases against SwiftSPHINCS, through its public interface.
// Version pinned with "exact" so that the log says exactly what was tested. Digest (by the same author,
// already a dependency of SwiftSPHINCS) is only used for the SHA-256 fingerprint of the own-case signatures.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import PackageDescription

let package = Package(
    name: "SlhdsaSwift",
    dependencies: [
        .package(url: "https://github.com/leif-ibsen/SwiftSPHINCS", exact: "3.5.0"),
        .package(url: "https://github.com/leif-ibsen/Digest", from: "1.13.0"),
    ],
    targets: [
        .executableTarget(name: "slhdsa-swift", dependencies: [
            .product(name: "SwiftSPHINCS", package: "SwiftSPHINCS"),
            .product(name: "Digest", package: "Digest"),
        ]),
    ]
)
