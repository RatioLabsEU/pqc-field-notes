// Wycheproof ML-DSA signing vectors against NuGet packages (BouncyCastle.Cryptography and Waher.Security.PQC), through
// their public interface. Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the
// expected result (statuses: sig, random, error, nointerface; vector format in common/vectors_to_text.py).
//
// Usage:  dotnet <SignNuget.dll> <sign_NN.txt> <44|65|87> [bc|waher] [msg|mu]      (default: bc msg)
//
// Bouncy Castle C# (BouncyCastle.Cryptography; read in crypto/src/crypto/... at the commit named in the .nuspec):
//   MLDsaPrivateKeyParameters.FromSeed(p, seed) and .FromEncoding(p, expanded key); MLDsaSigner(p, deterministic).
//   Init(true, ParametersWithContext(ParametersWithRandom(key, random), ctx)): with deterministic=true the rnd is zero;
//   with false, the rnd comes from random.NextBytes (MLDsaEngine.MsgRepEndSign), and here the random source returns
//   the vector's rnd, so every signature is compared byte for byte.
//   No signing with external mu in the public interface: the "Internal" vectors are "no interface".
// Waher.Security.PQC (Security/Waher.Security.PQC/ML_DSA.cs at the commit named in the .nuspec):
//   ML_DSA.KeyGen_Internal(xi) (seed) and ML_DSA_Keys.FromPrivateKey(expanded key); Sign(keys, msg, ctx, Seed,
//   out rejections), where Seed is the 32-byte rnd (null = zeros); Sign_Internal(keys, mu, muPrecomputed=true, rnd,
//   out rejections) signs an external mu.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Waher.Security.PQC;

static class Program
{
    static byte[] Field(string s) => s == "-" ? null : Convert.FromHexString(s);
    static string Clean(string s) { s = (s ?? "").Replace('|', '/').Replace('\n', ' ').Replace('\r', ' '); return s.Length > 160 ? s[..160] : s; }
    static string Version(Assembly a) => a.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? a.GetName().Version?.ToString();

    // Bouncy Castle SecureRandom that delivers the vector's rnd every time 32 bytes are requested.
    sealed class FixedRandom : SecureRandom
    {
        readonly byte[] r;
        public FixedRandom(byte[] r) { this.r = r; }
        void Copy(Span<byte> b) { if (b.Length != r.Length) throw new InvalidOperationException($"{b.Length} bytes of randomness requested"); r.CopyTo(b); }
        public override void NextBytes(byte[] buf) => Copy(buf);
        public override void NextBytes(byte[] buf, int off, int len) => Copy(buf.AsSpan(off, len));
        public override void NextBytes(Span<byte> buf) => Copy(buf);
    }

    sealed class V { public string tc, type; public byte[] key, msg, ctx, mu, rnd; }

    static (string, string, string) SignBc(V v, int p, string mode)
    {
        var par = p == 44 ? MLDsaParameters.ml_dsa_44 : p == 65 ? MLDsaParameters.ml_dsa_65 : MLDsaParameters.ml_dsa_87;
        if (v.msg == null) return ("nointerface", "Bouncy Castle C# does not sign with external μ", "");
        string via = v.type == "seed" ? "seed" : "expanded";
        var priv = v.type == "seed" ? MLDsaPrivateKeyParameters.FromSeed(par, v.key) : MLDsaPrivateKeyParameters.FromEncoding(par, v.key);
        bool det = v.rnd == null;
        ICipherParameters cp = det ? priv : new ParametersWithRandom(priv, new FixedRandom(v.rnd));
        if (v.ctx != null) cp = new ParametersWithContext(cp, v.ctx);
        var s = new MLDsaSigner(par, det);
        s.Init(true, cp);
        s.BlockUpdate(v.msg, 0, v.msg.Length);
        return ("sig", Convert.ToHexStringLower(s.GenerateSignature()), via);
    }

    static (string, string, string) SignWaher(V v, int p, string mode)
    {
        var dsa = p == 44 ? ML_DSA.ML_DSA_44 : p == 65 ? ML_DSA.ML_DSA_65 : ML_DSA.ML_DSA_87;
        string via = v.type == "seed" ? "seed" : "expanded";
        var keys = v.type == "seed" ? dsa.KeyGen_Internal(v.key) : ML_DSA_Keys.FromPrivateKey(v.key);
        byte[] rnd = v.rnd ?? new byte[32];
        if (v.msg == null || (mode == "mu" && v.mu != null))
            return ("sig", Convert.ToHexStringLower(dsa.Sign_Internal(keys, v.mu, true, rnd, out _)), via + "+mu");
        return ("sig", Convert.ToHexStringLower(dsa.Sign(keys, v.msg, v.ctx ?? Array.Empty<byte>(), rnd, out _)), via);
    }

    static int Main(string[] a)
    {
        if (a.Length < 2) { Console.Error.WriteLine("Usage: SignNuget <sign_NN.txt> <44|65|87> [bc|waher] [msg|mu]"); return 2; }
        int p = int.Parse(a[1]);
        string pkg = a.Length > 2 ? a[2] : "bc", mode = a.Length > 3 ? a[3] : "msg";
        Func<V, int, string, (string, string, string)> f = pkg == "bc" ? SignBc : pkg == "waher" ? SignWaher : null;
        if (f == null) { Console.Error.WriteLine("unknown package: " + pkg); return 2; }
        Console.Error.WriteLine(pkg == "bc" ? "BouncyCastle.Cryptography " + Version(typeof(MLDsaSigner).Assembly)
                                            : "Waher.Security.PQC " + Version(typeof(ML_DSA).Assembly));
        var output = new List<string>();
        foreach (var line in File.ReadLines(a[0]))
        {
            var c = line.Split('|', 13);
            if (c.Length < 13) continue;
            var v = new V { tc = c[0], type = c[2], key = Convert.FromHexString(c[3]), msg = Field(c[6]), ctx = Field(c[7]), mu = Field(c[8]), rnd = Field(c[9]) };
            (string status, string data, string via) r;
            try { r = f(v, p, mode); }
            catch (Exception e) { r = ("error", Clean(e.GetType().Name + ": " + e.Message), ""); }
            if (r.status == "nointerface") r.data = Clean(r.data);
            output.Add($"{v.tc}|{r.status}|{r.data}|{r.via}");
        }
        Console.Out.Write(string.Join("\n", output) + "\n");
        return 0;
    }
}
