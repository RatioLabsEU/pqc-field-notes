// Wycheproof ML-DSA signing vectors against the Zig standard library (std.crypto.sign.mldsa), through its public
// interface. The vectors (sign_44/65/87.txt) are embedded at build time, as in ../../zig-std, so as not to depend on
// the file interface, which changes between versions.
// Writes one raw line per vector, "tcId|status|data|via", to standard error (std.debug.print).
//
// Public interface (lib/std/crypto/ml_dsa.zig, the same in 0.16.0, 0.17.1 and the development version):
//   - KeyPair.generateDeterministic(seed: [32]u8): another length does not fit the type (counted as a rejection).
//   - SecretKey.fromBytes([encoded_length]u8) !SecretKey: expanded private key.
//   - SecretKey.signerWithContext(noise: ?[32]u8, ctx) -> Signer; update(msg); finalize(). noise = null is the
//     deterministic signature (rnd = 0); with the vector's rnd, the "Randomized" signature is compared byte for byte.
//   - No signing with external mu: the "Internal" vectors are "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
const std = @import("std");
const builtin = @import("builtin");

fn unhex(buf: []u8, s: []const u8) ?[]u8 {
    if (s.len % 2 != 0 or s.len / 2 > buf.len) return null;
    return std.fmt.hexToBytes(buf, s) catch null;
}

fn run(comptime D: type, comptime data: []const u8) void {
    var bkey: [6000]u8 = undefined;
    var bmsg: [4096]u8 = undefined;
    var bctx: [600]u8 = undefined;
    var brnd: [64]u8 = undefined;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw| {
        const line = if (raw.len > 0 and raw[raw.len - 1] == '\r') raw[0 .. raw.len - 1] else raw;
        var x: [13][]const u8 = undefined;
        var n: usize = 0;
        var fields = std.mem.splitScalar(u8, line, '|');
        while (fields.next()) |c| {
            if (n < 13) {
                x[n] = c;
                n += 1;
            }
        }
        if (n < 13) continue;
        const tc = x[0];
        const is_seed = std.mem.eql(u8, x[2], "seed");
        const via: []const u8 = if (is_seed) "seed" else "expanded";
        const key = unhex(&bkey, x[3]) orelse unreachable;
        // 1. private key
        var sk: D.SecretKey = undefined;
        if (is_seed) {
            if (key.len != 32) {
                std.debug.print("{s}|error|seed of {d} bytes: generateDeterministic only takes [32]u8|{s}\n", .{ tc, key.len, via });
                continue;
            }
            // the error is not captured: in some versions the inferred error set is empty
            const kp = D.KeyPair.generateDeterministic(key[0..32].*) catch {
                std.debug.print("{s}|error|generateDeterministic returned an error|{s}\n", .{ tc, via });
                continue;
            };
            sk = kp.secret_key;
        } else {
            if (key.len != D.SecretKey.encoded_length) {
                std.debug.print("{s}|error|expanded key of {d} bytes: fromBytes only takes [{d}]u8|{s}\n", .{ tc, key.len, D.SecretKey.encoded_length, via });
                continue;
            }
            sk = D.SecretKey.fromBytes(key[0..D.SecretKey.encoded_length].*) catch {
                std.debug.print("{s}|error|SecretKey.fromBytes returned an error|{s}\n", .{ tc, via });
                continue;
            };
        }
        // 2. message (without one, the vector is "Internal": mu only)
        if (std.mem.eql(u8, x[6], "-")) {
            std.debug.print("{s}|nointerface|Zig does not sign with external μ|\n", .{tc});
            continue;
        }
        const msg = unhex(&bmsg, x[6]) orelse unreachable;
        const ctx: []const u8 = if (std.mem.eql(u8, x[7], "-")) "" else (unhex(&bctx, x[7]) orelse unreachable);
        var noise: ?[32]u8 = null;
        if (!std.mem.eql(u8, x[9], "-")) {
            const r = unhex(&brnd, x[9]) orelse unreachable;
            noise = r[0..32].*;
        }
        // 3. signature
        var st = sk.signerWithContext(noise, ctx) catch |e| {
            std.debug.print("{s}|error|{s}|{s}\n", .{ tc, @errorName(e), via });
            continue;
        };
        st.update(msg);
        const sig = st.finalize();
        std.debug.print("{s}|sig|{s}|{s}\n", .{ tc, &std.fmt.bytesToHex(sig.toBytes(), .lower), via });
    }
}

pub fn main() void {
    const d = std.crypto.sign.mldsa;
    // "#set NN" separates the output of each parameter set (languages.sh splits it into one file per set)
    std.debug.print("#set 44\n", .{});
    run(d.MLDSA44, @embedFile("sign_44.txt"));
    std.debug.print("#set 65\n", .{});
    run(d.MLDSA65, @embedFile("sign_65.txt"));
    std.debug.print("#set 87\n", .{});
    run(d.MLDSA87, @embedFile("sign_87.txt"));
    std.debug.print("#end Zig {s} {s} {s}\n", .{ builtin.zig_version_string, @tagName(builtin.cpu.arch), @tagName(builtin.mode) });
}
