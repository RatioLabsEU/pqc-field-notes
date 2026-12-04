// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against SwiftSPHINCS 3.5.0, through its public
// interface. Usage:  slhdsa-swift <file.txt>...
//
// Interface and conventions, read in Sources/SwiftSPHINCS/{SecretKey,PublicKey,PreHash,Kind,SPHINCS}.swift (tag 3.5.0):
//   There is no key generation from seeds (SPHINCS.GenerateKeyPair(kind:) uses SecRandomCopyBytes). But
//     SecretKey(kind:keyBytes:) recomputes PK.root with xmssNode(SK.seed, 0, h', PK.seed) and throws
//     Exception.invalidSecretKey if it does not match: the keyGen vectors are run that way, indirectly, with a
//     negative control (a flipped bit in the root must throw). Same as with the SLH-DSA package for Python.
//   SecretKey.Sign(message:context:randomize:) (pure) and Sign(message:ph:context:randomize:) (pre-hash, with the 12
//     ACVP functions in the PreHash enum). randomize: false = deterministic (opt_rand = PK.seed); true = its own
//     randomness (SecRandomCopyBytes; addrnd cannot be set, so those signatures are only verified). They throw
//     Exception.contextSize if |ctx| > 255.
//   PublicKey(kind:keyBytes:) throws if the length is not 2n; Verify(message:signature:context:) and
//     Verify(message:signature:ph:context:) -> Bool.
//   The internal slhSign / slhVerify are not public: the "internal" groups count as "no interface".
// An exception from the library counts as a rejection and is recorded.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import Foundation
import SwiftSPHINCS
import Digest

let name = "SwiftSPHINCS 3.5.0"

func h(_ s: Substring) -> [UInt8] {
    var r = [UInt8](); r.reserveCapacity(s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        r.append(UInt8(s[i ..< j], radix: 16)!)
        i = j
    }
    return r
}
func toHex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

let paramSets: [String: Kind] = [
    "SLH-DSA-SHA2-128s": .SHA2_128s, "SLH-DSA-SHA2-128f": .SHA2_128f, "SLH-DSA-SHA2-192s": .SHA2_192s,
    "SLH-DSA-SHA2-192f": .SHA2_192f, "SLH-DSA-SHA2-256s": .SHA2_256s, "SLH-DSA-SHA2-256f": .SHA2_256f,
    "SLH-DSA-SHAKE-128s": .SHAKE_128s, "SLH-DSA-SHAKE-128f": .SHAKE_128f, "SLH-DSA-SHAKE-192s": .SHAKE_192s,
    "SLH-DSA-SHAKE-192f": .SHAKE_192f, "SLH-DSA-SHAKE-256s": .SHAKE_256s, "SLH-DSA-SHAKE-256f": .SHAKE_256f,
]
let hashes: [String: PreHash] = [
    "SHA2-224": .SHA2_224, "SHA2-256": .SHA2_256, "SHA2-384": .SHA2_384, "SHA2-512": .SHA2_512,
    "SHA2-512/224": .SHA2_512_224, "SHA2-512/256": .SHA2_512_256, "SHA3-224": .SHA3_224, "SHA3-256": .SHA3_256,
    "SHA3-384": .SHA3_384, "SHA3-512": .SHA3_512, "SHAKE-128": .SHAKE128, "SHAKE-256": .SHAKE256,
]

/// Result: value, rejection (reason) or "no interface" (category).
enum R<T> { case ok(T), err(String), noInterface(String) }

func keygen(_ j: String, _ a: [UInt8], _ b: [UInt8], _ c: [UInt8], _ skExp: [UInt8]) -> R<([UInt8], [UInt8])> {
    guard let k = paramSets[j] else { return .noInterface("parameter set \(j)") }
    let n = a.count
    do {
        let sk = try SecretKey(kind: k, keyBytes: a + b + c + Array(skExp[3 * n ..< 4 * n]))
        var bad = skExp; bad[bad.count - 1] ^= 1
        if (try? SecretKey(kind: k, keyBytes: bad)) != nil { return .err("negative control: accepted a modified root") }
        return .ok((sk.keyBytes, sk.publicKey.keyBytes))
    } catch { return .err("\(error)") }
}

func sign(_ j: String, _ itf: String, _ ph: String, _ ha: String, _ sk: [UInt8], _ msg: [UInt8], _ ctx: [UInt8], _ ad: [UInt8]?) -> R<([UInt8], Bool)> {
    guard let k = paramSets[j] else { return .noInterface("parameter set \(j)") }
    if itf == "internal" { return .noInterface("internal (not public)") }
    let randomized = ad != nil
    do {
        let s = try SecretKey(kind: k, keyBytes: sk)
        if ph == "preHash" {
            guard let p = hashes[ha] else { return .noInterface("pre-hash \(ha)") }
            return .ok((try s.Sign(message: msg, ph: p, context: ctx, randomize: randomized), !randomized))
        }
        return .ok((try s.Sign(message: msg, context: ctx, randomize: randomized), !randomized))
    } catch { return .err("\(error)") }
}

func verify(_ j: String, _ itf: String, _ ph: String, _ ha: String, _ pk: [UInt8], _ msg: [UInt8], _ ctx: [UInt8], _ sig: [UInt8]) -> R<Bool> {
    guard let k = paramSets[j] else { return .noInterface("parameter set \(j)") }
    if itf == "internal" { return .noInterface("internal (not public)") }
    do {
        let p = try PublicKey(kind: k, keyBytes: pk)
        if ph == "preHash" {
            guard let f = hashes[ha] else { return .noInterface("pre-hash \(ha)") }
            return .ok(p.Verify(message: msg, signature: sig, ph: f, context: ctx))
        }
        return .ok(p.Verify(message: msg, signature: sig, context: ctx))
    } catch { return .err("public key rejected on import: \(error)") }
}

// ---------- shared part: reading, counting and output (same format as the other languages) ----------
func run(_ file: String) {
    let t0 = Date()
    var n = 0, pass = 0, vr = 0, ia = 0, diff = 0, nv = 0, ni = 0
    var mode = "", pset = ""
    var fingerprints = [String]()
    guard let text = try? String(contentsOfFile: file, encoding: .utf8) else { print("could not open \(file)"); return }
    for line in text.split(separator: "\n") {
        let x = line.split(separator: "|", omittingEmptySubsequences: false)
        if x.count < 9 { continue }
        let own = x[1].hasPrefix("P")
        mode = x[0] == "K" ? "keyGen" : own ? "own" : x[0] == "G" ? "sigGen" : "sigVer"
        pset = String(x[2])
        let tc = String(x[1])
        n += 1
        func note(_ kind: String, _ com: Substring, _ extra: String = "") {
            print("  \(kind) [\(name) · \(mode)] tcId=\(tc) \(com)\(extra.isEmpty ? "" : " — " + extra)")
        }
        func noIface(_ cat: String) { ni += 1; print("  no interface [\(name) · \(mode)] \(cat)") }
        if x[0] == "K" {
            switch keygen(pset, h(x[3]), h(x[4]), h(x[5]), h(x[6])) {
            case .noInterface(let c): noIface(c)
            case .err(let e): vr += 1; note("valid rejected", x[8], e)
            case .ok(let (sk, pk)): if sk == h(x[6]) && pk == h(x[7]) { pass += 1 } else { diff += 1; note("KEY DIFFERS", x[8]) }
            }
        } else if x[0] == "G" {
            let itf = String(x[3]), ph = String(x[4]), ha = String(x[5]), det = x[6] == "1", exp = x[7] == "1", com = x[14]
            let pk = h(x[9]), msg = h(x[11]), ctx = h(x[12]), sig = h(x[13])
            switch sign(pset, itf, ph, ha, h(x[8]), msg, ctx, det ? nil : h(x[10])) {
            case .noInterface(let c): noIface(c)
            case .err(let e): if exp { vr += 1; note("valid rejected", com, e) } else { pass += 1 }
            case .ok(let (s, comparable)):
                if !exp {
                    ia += 1; note("INVALID ACCEPTED", com, s == sig ? "the signature is the one for (empty ctx, C‖M)" : "signature differs from the one for (empty ctx, C‖M)")
                } else if !sig.isEmpty && comparable {
                    if s == sig { pass += 1 } else { diff += 1; note("SIGNATURE DIFFERS", com) }
                } else {
                    switch verify(pset, itf, ph, ha, pk, msg, ctx, s) {
                    case .ok(true):
                        pass += 1
                        if sig.isEmpty && comparable { fingerprints.append("\(tc)=\(toHex(Array(MessageDigest(.SHA2_256).digest(s)[0 ..< 8])))") }
                        if !comparable { note("only verified", com, "library's own randomness: cannot be compared with the vector's") }
                    case .ok(false): nv += 1; note("SIGNATURE DOES NOT VERIFY", com)
                    case .err(let e), .noInterface(let e): nv += 1; note("SIGNATURE DOES NOT VERIFY", com, e)
                    }
                }
            }
        } else if x[0] == "V" {
            let itf = String(x[3]), ph = String(x[4]), ha = String(x[5]), exp = x[6] == "1", com = x[11]
            switch verify(pset, itf, ph, ha, h(x[7]), h(x[8]), h(x[9]), h(x[10])) {
            case .noInterface(let c): noIface(c)
            case .err(let e): if exp { vr += 1; note("valid rejected", com, e) } else { pass += 1 }
            case .ok(let b):
                if b == exp { pass += 1 } else if exp { vr += 1; note("valid rejected", com) } else { ia += 1; note("INVALID ACCEPTED", com) }
            }
        }
    }
    let t = Date().timeIntervalSince(t0)
    print("\(name) · \(mode) · \(pset): \(n) vectors | pass \(pass) | valid rejected \(vr) | INVALID ACCEPTED \(ia) | different \(diff) | signatures not verifying \(nv) | no interface \(ni) | \(String(format: "%.1f", t)) s")
    if !fingerprints.isEmpty { print("# fingerprints \(name) \(pset): \(fingerprints.joined(separator: " "))") }
}

setvbuf(stdout, nil, _IOLBF, 0)
for f in CommandLine.arguments.dropFirst() { run(f) }
