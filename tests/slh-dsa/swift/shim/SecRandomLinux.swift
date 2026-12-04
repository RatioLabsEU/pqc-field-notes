// Platform patch to build SwiftSPHINCS and its dependency BigInt on Linux; the same as
// tests/small-packages/swift/shim/SecRandomLinux.swift. Both call SecRandomCopyBytes(kSecRandomDefault, n, &buf), which
// belongs to Apple's Security.framework and does not exist in Linux Foundation. languages.sh copies this file into
// each of them (swift package edit). It does not touch the cryptography: it only gives system randomness
// (SystemRandomNumberGenerator uses getrandom on Linux) to random key generation and to randomized signing
// (randomize: true).
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#if os(Linux)
let kSecRandomDefault: OpaquePointer? = nil
let errSecSuccess: Int32 = 0

func SecRandomCopyBytes(_ rnd: OpaquePointer?, _ count: Int, _ bytes: UnsafeMutableRawPointer) -> Int32 {
    var g = SystemRandomNumberGenerator()
    for i in 0 ..< count {
        bytes.storeBytes(of: UInt8.random(in: 0 ... 255, using: &g), toByteOffset: i, as: UInt8.self)
    }
    return errSecSuccess
}
#endif
