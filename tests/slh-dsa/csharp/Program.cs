// SLH-DSA (FIPS 205): NIST ACVP vectors (keyGen, sigGen, sigVer) and our own edge cases against Bouncy Castle
// for C# (NuGet package BouncyCastle.Cryptography, version pinned in SlhdsaBC.csproj), through its lightweight API.
// Usage:  dotnet SlhdsaBC.dll <file.txt>...
//
// Interface and conventions, read in bc-csharp (tag release-2.7.0), crypto/src/crypto/{signers,parameters,generators}:
//   SlhDsaKeyPairGenerator.GenerateKeyPair(): reads SK.seed, SK.prf and PK.seed from the SecureRandom of
//     SlhDsaKeyGenerationParameters (SecureRandom.GetNextBytes, in that order): it is given one that returns the seeds.
//   SlhDsaSigner(parameters, deterministic): Init(true, ParametersWithContext(ParametersWithRandom(key, random), ctx)).
//     With deterministic = true, opt_rand = PK.seed; with false, addrnd = GetNextBytes(random, n): it is given a
//     SecureRandom that returns addrnd. Init throws ArgumentOutOfRangeException if |ctx| > 255 (GetContext, maxLen 255).
//     GenerateSignature() / VerifySignature(signature) -> bool (false if the signature is not SignatureLength long).
//   HashSlhDsaSigner: only with the "..._with_sha256 / _with_sha512 / _with_shake128 / _with_shake256" parameters; the
//     hash function is fixed by the set (as in Java). Vectors with another function: "no interface".
//   SlhDsaPrivateKeyParameters.FromEncoding / SlhDsaPublicKeyParameters.FromEncoding: ArgumentException if the length
//     is not 4n / 2n.
//   SignInternal / VerifyInternal are "internal" (not public): the "internal" groups count as "no interface".
// An exception from the library counts as a rejection; its class and message are recorded.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;

/// <summary>SecureRandom that returns exactly the given bytes (the keyGen seeds or addrnd).</summary>
sealed class Fixed : SecureRandom
{
    private readonly byte[] data; private int pos;
    public Fixed(byte[] data) { this.data = data; }
    public override void NextBytes(byte[] buf) => NextBytes(buf, 0, buf.Length);
    public override void NextBytes(byte[] buf, int off, int len)
    {
        if (pos + len > data.Length) throw new InvalidOperationException("fixed randomness exhausted");
        Array.Copy(data, pos, buf, off, len); pos += len;
    }
    public override void NextBytes(Span<byte> buf)
    {
        if (pos + buf.Length > data.Length) throw new InvalidOperationException("fixed randomness exhausted");
        data.AsSpan(pos, buf.Length).CopyTo(buf); pos += buf.Length;
    }
}

/// <summary>Result: value, rejection (reason) or "no interface" (category).</summary>
record R<T>(T V, string Err, string None)
{
    public static R<T> Ok(T v) => new(v, null, null);
    public static R<T> E(string e) => new(default, e, null);
    public static R<T> N(string s) => new(default, null, s);
}

static class Program
{
    // AssemblyVersion is 2.0.0.0 across the whole 2.x series: the informational version (version number + commit) is used
    static string Name = "Bouncy Castle C# " + (typeof(SlhDsaSigner).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "?");

    static SlhDsaParameters Pure(string j) => j switch
    {
        "SLH-DSA-SHA2-128s" => SlhDsaParameters.slh_dsa_sha2_128s, "SLH-DSA-SHA2-128f" => SlhDsaParameters.slh_dsa_sha2_128f,
        "SLH-DSA-SHA2-192s" => SlhDsaParameters.slh_dsa_sha2_192s, "SLH-DSA-SHA2-192f" => SlhDsaParameters.slh_dsa_sha2_192f,
        "SLH-DSA-SHA2-256s" => SlhDsaParameters.slh_dsa_sha2_256s, "SLH-DSA-SHA2-256f" => SlhDsaParameters.slh_dsa_sha2_256f,
        "SLH-DSA-SHAKE-128s" => SlhDsaParameters.slh_dsa_shake_128s, "SLH-DSA-SHAKE-128f" => SlhDsaParameters.slh_dsa_shake_128f,
        "SLH-DSA-SHAKE-192s" => SlhDsaParameters.slh_dsa_shake_192s, "SLH-DSA-SHAKE-192f" => SlhDsaParameters.slh_dsa_shake_192f,
        "SLH-DSA-SHAKE-256s" => SlhDsaParameters.slh_dsa_shake_256s, "SLH-DSA-SHAKE-256f" => SlhDsaParameters.slh_dsa_shake_256f,
        _ => null,
    };

    /// <summary>BC pre-hash parameter set and the hash function (ACVP name) it has fixed.</summary>
    static (SlhDsaParameters, string) WithHash(string j) => j switch
    {
        "SLH-DSA-SHA2-128s" => (SlhDsaParameters.slh_dsa_sha2_128s_with_sha256, "SHA2-256"),
        "SLH-DSA-SHA2-128f" => (SlhDsaParameters.slh_dsa_sha2_128f_with_sha256, "SHA2-256"),
        "SLH-DSA-SHA2-192s" => (SlhDsaParameters.slh_dsa_sha2_192s_with_sha512, "SHA2-512"),
        "SLH-DSA-SHA2-192f" => (SlhDsaParameters.slh_dsa_sha2_192f_with_sha512, "SHA2-512"),
        "SLH-DSA-SHA2-256s" => (SlhDsaParameters.slh_dsa_sha2_256s_with_sha512, "SHA2-512"),
        "SLH-DSA-SHA2-256f" => (SlhDsaParameters.slh_dsa_sha2_256f_with_sha512, "SHA2-512"),
        "SLH-DSA-SHAKE-128s" => (SlhDsaParameters.slh_dsa_shake_128s_with_shake128, "SHAKE-128"),
        "SLH-DSA-SHAKE-128f" => (SlhDsaParameters.slh_dsa_shake_128f_with_shake128, "SHAKE-128"),
        "SLH-DSA-SHAKE-192s" => (SlhDsaParameters.slh_dsa_shake_192s_with_shake256, "SHAKE-256"),
        "SLH-DSA-SHAKE-192f" => (SlhDsaParameters.slh_dsa_shake_192f_with_shake256, "SHAKE-256"),
        "SLH-DSA-SHAKE-256s" => (SlhDsaParameters.slh_dsa_shake_256s_with_shake256, "SHAKE-256"),
        "SLH-DSA-SHAKE-256f" => (SlhDsaParameters.slh_dsa_shake_256f_with_shake256, "SHAKE-256"),
        _ => (null, null),
    };

    static string Exc(Exception e) => e.GetType().Name + ": " + e.Message;

    static R<(byte[], byte[])> Keygen(string j, byte[] a, byte[] b, byte[] c)
    {
        var p = Pure(j);
        if (p == null) return R<(byte[], byte[])>.N("parameter set " + j);
        try
        {
            var g = new SlhDsaKeyPairGenerator();
            g.Init(new SlhDsaKeyGenerationParameters(new Fixed(a.Concat(b).Concat(c).ToArray()), p));
            var kp = g.GenerateKeyPair();
            return R<(byte[], byte[])>.Ok((((SlhDsaPrivateKeyParameters)kp.Private).GetEncoded(),
                ((SlhDsaPublicKeyParameters)kp.Public).GetEncoded()));
        }
        catch (Exception e) { return R<(byte[], byte[])>.E(Exc(e)); }
    }

    static R<byte[]> Sign(string j, string itf, string ph, string ha, byte[] sk, byte[] msg, byte[] ctx, byte[] addrnd)
    {
        if (itf == "internal") return R<byte[]>.N("internal (SignInternal is not public)");
        try
        {
            ISigner s;
            SlhDsaParameters p;
            if (ph == "preHash")
            {
                var (pp, h) = WithHash(j);
                if (h != ha) return R<byte[]>.N("pre-hash " + ha);
                p = pp; s = new HashSlhDsaSigner(p, addrnd == null);
            }
            else { p = Pure(j); s = new SlhDsaSigner(p, addrnd == null); }
            ICipherParameters par = SlhDsaPrivateKeyParameters.FromEncoding(p, sk);
            if (addrnd != null) par = new ParametersWithRandom(par, new Fixed(addrnd));
            s.Init(true, new ParametersWithContext(par, ctx));
            s.BlockUpdate(msg, 0, msg.Length);
            return R<byte[]>.Ok(s.GenerateSignature());
        }
        catch (Exception e) { return R<byte[]>.E(Exc(e)); }
    }

    static R<bool> Verify(string j, string itf, string ph, string ha, byte[] pk, byte[] msg, byte[] ctx, byte[] sig)
    {
        if (itf == "internal") return R<bool>.N("internal (VerifyInternal is not public)");
        try
        {
            ISigner s;
            SlhDsaParameters p;
            if (ph == "preHash")
            {
                var (pp, h) = WithHash(j);
                if (h != ha) return R<bool>.N("pre-hash " + ha);
                p = pp; s = new HashSlhDsaSigner(p, true);
            }
            else { p = Pure(j); s = new SlhDsaSigner(p, true); }
            s.Init(false, new ParametersWithContext(SlhDsaPublicKeyParameters.FromEncoding(p, pk), ctx));
            s.BlockUpdate(msg, 0, msg.Length);
            return R<bool>.Ok(s.VerifySignature(sig));
        }
        catch (Exception e) { return R<bool>.E(Exc(e)); }
    }

    // ---------- shared part: reading, counting and output (same format as the other languages) ----------
    static void Run(string file)
    {
        var t0 = DateTime.UtcNow;
        int n = 0, pass = 0, vr = 0, ia = 0, diff = 0, nv = 0, ni = 0;
        string mode = "", pset = "";
        var fingerprints = new List<string>();
        foreach (var line in File.ReadLines(file))
        {
            var x = line.Split('|');
            if (x.Length < 9) continue;
            bool own = x[1].StartsWith("P");
            mode = x[0] == "K" ? "keyGen" : own ? "own" : x[0] == "G" ? "sigGen" : "sigVer";
            pset = x[2];
            string tc = x[1];
            n++;
            void Note(string kind, string com, string extra = "") =>
                Console.WriteLine($"  {kind} [{Name} · {mode}] tcId={tc} {com}{(extra != "" ? " — " + extra : "")}");
            void NoIface(string cat) { ni++; Console.WriteLine($"  no interface [{Name} · {mode}] {cat}"); }
            byte[] H(string s) => Hex.Decode(s);
            if (x[0] == "K")
            {
                var r = Keygen(x[2], H(x[3]), H(x[4]), H(x[5]));
                if (r.None != null) NoIface(r.None);
                else if (r.Err != null) { vr++; Note("valid rejected", x[8], r.Err); }
                else if (r.V.Item1.SequenceEqual(H(x[6])) && r.V.Item2.SequenceEqual(H(x[7]))) pass++;
                else { diff++; Note("KEY DIFFERS", x[8]); }
            }
            else if (x[0] == "G")
            {
                string itf = x[3], ph = x[4], ha = x[5], com = x[14];
                bool det = x[6] == "1", exp = x[7] == "1";
                byte[] pk = H(x[9]), msg = H(x[11]), ctx = H(x[12]), sig = H(x[13]);
                var r = Sign(x[2], itf, ph, ha, H(x[8]), msg, ctx, det ? null : H(x[10]));
                if (r.None != null) NoIface(r.None);
                else if (r.Err != null) { if (exp) { vr++; Note("valid rejected", com, r.Err); } else pass++; }
                else if (!exp)
                {
                    ia++;
                    Note("INVALID ACCEPTED", com, r.V.SequenceEqual(sig) ? "the signature is the one for (empty ctx, C‖M)" : "signature differs from the one for (empty ctx, C‖M)");
                }
                else if (sig.Length > 0)
                {
                    if (r.V.SequenceEqual(sig)) pass++; else { diff++; Note("SIGNATURE DIFFERS", com); }
                }
                else
                {
                    var v = Verify(x[2], itf, ph, ha, pk, msg, ctx, r.V);
                    if (v.Err == null && v.None == null && v.V)
                    {
                        pass++;
                        fingerprints.Add(tc + "=" + Hex.ToHexString(SHA256.HashData(r.V), 0, 8));
                    }
                    else { nv++; Note("SIGNATURE DOES NOT VERIFY", com, v.Err ?? v.None ?? ""); }
                }
            }
            else if (x[0] == "V")
            {
                string itf = x[3], ph = x[4], ha = x[5], com = x[11];
                bool exp = x[6] == "1";
                var r = Verify(x[2], itf, ph, ha, H(x[7]), H(x[8]), H(x[9]), H(x[10]));
                if (r.None != null) NoIface(r.None);
                else if (r.Err != null) { if (exp) { vr++; Note("valid rejected", com, r.Err); } else pass++; }
                else if (r.V == exp) pass++;
                else if (exp) { vr++; Note("valid rejected", com); }
                else { ia++; Note("INVALID ACCEPTED", com); }
            }
        }
        Console.WriteLine($"{Name} · {mode} · {pset}: {n} vectors | pass {pass} | valid rejected {vr} | INVALID ACCEPTED {ia} | different {diff} | signatures not verifying {nv} | no interface {ni} | {(DateTime.UtcNow - t0).TotalSeconds:F1} s");
        if (fingerprints.Count > 0) Console.WriteLine($"# fingerprints {Name} {pset}: {string.Join(" ", fingerprints)}");
    }

    static void Main(string[] args)
    {
        foreach (var f in args) Run(f);
    }
}
