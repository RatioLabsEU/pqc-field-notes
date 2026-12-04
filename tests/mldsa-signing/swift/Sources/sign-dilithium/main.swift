// Wycheproof ML-DSA signing vectors against SwiftDilithium 3.6.0, through its public
// interface.
// Usage:  sign-dilithium <sign_NN.txt> <44|65|87>
//
// Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result.
//
// Public interface (Sources/SwiftDilithium/SecretKey.swift and Dilithium.swift, version 3.6.0):
//   - SecretKey(keyBytes:): ONLY the expanded key; the parameter set is deduced from the length and it throws
//     Exception.secretKeySize if it is none of the three. There is no public way to create the key from the seed
//     (only Dilithium.GenerateKeyPair(kind:), at random): the seed vectors are signed with the expanded key derived
//     from the seed with dilithium-py ("expanded-derived"); those with a seed of the wrong length are "no interface".
//   - Sign(message:context:randomize:): randomize = false is the deterministic signature (rnd = 0^32) and is compared
//     byte for byte; the rnd cannot be chosen, so the "Randomized" vector is signed with randomize = true ("random",
//     only verified). It throws Exception.contextSize if the context is longer than 255 bytes.
//   - No external mu: the "Internal" vectors are "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import Foundation
import SwiftDilithium

func field(_ s: Substring) -> [UInt8]? {
    if s == "-" { return nil }
    var b = [UInt8](); b.reserveCapacity(s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        b.append(UInt8(s[i ..< j], radix: 16)!)
        i = j
    }
    return b
}

func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func clean(_ s: String) -> String {
    String(s.replacingOccurrences(of: "|", with: " ").replacingOccurrences(of: "\n", with: " ").prefix(160))
}

let args = CommandLine.arguments
let size = ["44": 2560, "65": 4032, "87": 4896][args[2]]!
var out = ""
for line in try! String(contentsOfFile: args[1], encoding: .utf8).split(separator: "\n") {
    let c = line.split(separator: "|", maxSplits: 12, omittingEmptySubsequences: false)
    if c.count < 13 { continue }
    let tc = String(c[0]), type = c[2]
    let key = field(c[3]) ?? [], skexp = field(c[4]), msg = field(c[6]), ctx = field(c[7]) ?? [], rnd = field(c[9])
    guard let m = msg else { out += "\(tc)|nointerface|SwiftDilithium does not sign with external μ|\n"; continue }
    var bytes = key, via = "expanded"
    if type == "seed" {
        guard let e = skexp else { out += "\(tc)|nointerface|SwiftDilithium does not import seeds|\n"; continue }
        bytes = e; via = "expanded-derived"
    }
    do {
        let sk = try SecretKey(keyBytes: bytes)
        // If the length were that of another set, SecretKey would accept it as that set: it is recorded (it does not
        // happen with these vectors).
        if bytes.count != size { via += "+size-of-another-set" }
        let s = try sk.Sign(message: m, context: ctx, randomize: rnd != nil)
        out += "\(tc)|\(rnd != nil ? "random" : "sig")|\(hex(s))|\(via)\n"
    } catch {
        out += "\(tc)|error|\(clean("\(error)"))|\(via)\n"
    }
}
print(out, terminator: "")
