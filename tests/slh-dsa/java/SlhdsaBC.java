// SLH-DSA (FIPS 205): NIST ACVP vectors (keyGen, sigGen, sigVer) and our own edge cases against Bouncy Castle
// for Java (bcprov-jdk18on 1.87), through its lightweight API (org.bouncycastle.crypto.*).
//
// Usage:  java -cp bcprov-jdk18on-1.87.jar:classes SlhdsaBC [--protected] <file.txt>...
//   --protected: the "internal" groups go through internalGenerateSignature / internalVerifySignature, which are
//   protected methods of SLHDSASigner (reached with a subclass). Without the option they count as "no interface".
//
// Interface and conventions, read in bcprov-jdk18on-1.87-sources.jar:
//   SLHDSAKeyPairGenerator.generateKeyPair(): reads SK.seed, SK.prf and PK.seed, in that order, from the SecureRandom
//     of SLHDSAKeyGenerationParameters (sec_rand(n) three times): it is given a SecureRandom that returns the seeds
//     of the vector.
//   SLHDSASigner (pure): init(true, ParametersWithContext(ParametersWithRandom(key, random), ctx)); without
//     ParametersWithRandom it signs deterministically (opt_rand = PK.seed); with it, opt_rand comes from
//     random.nextBytes(n), so it is given a SecureRandom that returns addrnd. init throws IllegalArgumentException
//     ("context too long") if |ctx| > 255. generateSignature(msg) -> signature; verifySignature(msg, sig) -> boolean.
//   HashSLHDSASigner (pre-hash): only with the "*_with_sha256 / _with_sha512 / _with_shake128 / _with_shake256"
//     parameter sets; the hash function is fixed by the set (SHA2-256 for SHA2-128x, SHA2-512 for SHA2-192x and
//     SHA2-256x, SHAKE128 (32 bytes) for SHAKE-128x and SHAKE256 (64 bytes) for the rest). Vectors with another
//     function count as "no interface".
//   SLHDSAPublicKeyParameters(params, byte[]) and SLHDSAPrivateKeyParameters(params, byte[]) throw
//     IllegalArgumentException if the length is not 2n / 4n (they do not recompute the root).
//   An exception from the library counts as a rejection; its class and message are recorded.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.io.BufferedReader;
import java.io.FileReader;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.HashSLHDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.util.encoders.Hex;

public class SlhdsaBC
{
    static boolean useProtected = false;
    static final String NAME = "Bouncy Castle Java 1.87";

    // ---------- result of an operation: value, rejection (reason) or "no interface" (category) ----------
    static final class R<T>
    {
        final T v; final String err; final String noInterface;
        R(T v, String err, String noInterface) { this.v = v; this.err = err; this.noInterface = noInterface; }
        static <T> R<T> ok(T v) { return new R<>(v, null, null); }
        static <T> R<T> err(String e) { return new R<>(null, e, null); }
        static <T> R<T> none(String s) { return new R<>(null, null, s); }
    }

    /** SecureRandom that returns exactly the given bytes (the keyGen seeds or the addrnd of the signature). */
    static final class Fixed extends SecureRandom
    {
        private final byte[] data; private int pos = 0;
        Fixed(byte[] data) { this.data = data; }
        @Override public void nextBytes(byte[] b)
        {
            if (pos + b.length > data.length) throw new IllegalStateException("fixed randomness exhausted");
            System.arraycopy(data, pos, b, 0, b.length); pos += b.length;
        }
    }

    /** Subclass to reach the protected methods of the internal interface (only with --protected). */
    static final class Internal extends SLHDSASigner
    {
        byte[] sign(byte[] m, byte[] optRand) { return internalGenerateSignature(m, optRand); }
        boolean verify(byte[] m, byte[] sig) { return internalVerifySignature(m, sig); }
    }

    static SLHDSAParameters pure(String j)
    {
        switch (j)
        {
        case "SLH-DSA-SHA2-128s": return SLHDSAParameters.sha2_128s;
        case "SLH-DSA-SHA2-128f": return SLHDSAParameters.sha2_128f;
        case "SLH-DSA-SHA2-192s": return SLHDSAParameters.sha2_192s;
        case "SLH-DSA-SHA2-192f": return SLHDSAParameters.sha2_192f;
        case "SLH-DSA-SHA2-256s": return SLHDSAParameters.sha2_256s;
        case "SLH-DSA-SHA2-256f": return SLHDSAParameters.sha2_256f;
        case "SLH-DSA-SHAKE-128s": return SLHDSAParameters.shake_128s;
        case "SLH-DSA-SHAKE-128f": return SLHDSAParameters.shake_128f;
        case "SLH-DSA-SHAKE-192s": return SLHDSAParameters.shake_192s;
        case "SLH-DSA-SHAKE-192f": return SLHDSAParameters.shake_192f;
        case "SLH-DSA-SHAKE-256s": return SLHDSAParameters.shake_256s;
        case "SLH-DSA-SHAKE-256f": return SLHDSAParameters.shake_256f;
        default: return null;
        }
    }

    /** BC pre-hash parameter set and the hash function it has fixed (ACVP name). */
    static Object[] withHash(String j)
    {
        switch (j)
        {
        case "SLH-DSA-SHA2-128s": return new Object[]{SLHDSAParameters.sha2_128s_with_sha256, "SHA2-256"};
        case "SLH-DSA-SHA2-128f": return new Object[]{SLHDSAParameters.sha2_128f_with_sha256, "SHA2-256"};
        case "SLH-DSA-SHA2-192s": return new Object[]{SLHDSAParameters.sha2_192s_with_sha512, "SHA2-512"};
        case "SLH-DSA-SHA2-192f": return new Object[]{SLHDSAParameters.sha2_192f_with_sha512, "SHA2-512"};
        case "SLH-DSA-SHA2-256s": return new Object[]{SLHDSAParameters.sha2_256s_with_sha512, "SHA2-512"};
        case "SLH-DSA-SHA2-256f": return new Object[]{SLHDSAParameters.sha2_256f_with_sha512, "SHA2-512"};
        case "SLH-DSA-SHAKE-128s": return new Object[]{SLHDSAParameters.shake_128s_with_shake128, "SHAKE-128"};
        case "SLH-DSA-SHAKE-128f": return new Object[]{SLHDSAParameters.shake_128f_with_shake128, "SHAKE-128"};
        case "SLH-DSA-SHAKE-192s": return new Object[]{SLHDSAParameters.shake_192s_with_shake256, "SHAKE-256"};
        case "SLH-DSA-SHAKE-192f": return new Object[]{SLHDSAParameters.shake_192f_with_shake256, "SHAKE-256"};
        case "SLH-DSA-SHAKE-256s": return new Object[]{SLHDSAParameters.shake_256s_with_shake256, "SHAKE-256"};
        case "SLH-DSA-SHAKE-256f": return new Object[]{SLHDSAParameters.shake_256f_with_shake256, "SHAKE-256"};
        default: return null;
        }
    }

    static String exc(Throwable e) { return e.getClass().getSimpleName() + ": " + e.getMessage(); }

    // ---------- operations ----------
    static R<byte[][]> keygen(String j, byte[] a, byte[] b, byte[] c)
    {
        SLHDSAParameters p = pure(j);
        if (p == null) return R.none("parameter set " + j);
        try
        {
            SLHDSAKeyPairGenerator g = new SLHDSAKeyPairGenerator();
            byte[] seeds = new byte[a.length + b.length + c.length];
            System.arraycopy(a, 0, seeds, 0, a.length);
            System.arraycopy(b, 0, seeds, a.length, b.length);
            System.arraycopy(c, 0, seeds, a.length + b.length, c.length);
            g.init(new SLHDSAKeyGenerationParameters(new Fixed(seeds), p));
            AsymmetricCipherKeyPair kp = g.generateKeyPair();
            return R.ok(new byte[][]{((SLHDSAPrivateKeyParameters)kp.getPrivate()).getEncoded(),
                ((SLHDSAPublicKeyParameters)kp.getPublic()).getEncoded()});
        }
        catch (Exception e) { return R.err(exc(e)); }
    }

    static R<byte[]> sign(String j, String itf, String ph, String ha, byte[] sk, byte[] msg, byte[] ctx, byte[] addrnd)
    {
        try
        {
            if (itf.equals("internal"))
            {
                if (!useProtected) return R.none("internal (protected methods)");
                Internal s = new Internal();
                SLHDSAPrivateKeyParameters k = new SLHDSAPrivateKeyParameters(pure(j), sk);
                s.init(true, k);
                return R.ok(s.sign(msg, addrnd != null ? addrnd : k.getPublicSeed()));
            }
            if (ph.equals("preHash"))
            {
                Object[] wh = withHash(j);
                if (!wh[1].equals(ha)) return R.none("pre-hash " + ha);
                HashSLHDSASigner s = new HashSLHDSASigner();
                CipherParameters par = new SLHDSAPrivateKeyParameters((SLHDSAParameters)wh[0], sk);
                if (addrnd != null) par = new ParametersWithRandom(par, new Fixed(addrnd));
                s.init(true, new ParametersWithContext(par, ctx));
                s.update(msg, 0, msg.length);
                return R.ok(s.generateSignature());
            }
            SLHDSASigner s = new SLHDSASigner();
            CipherParameters par = new SLHDSAPrivateKeyParameters(pure(j), sk);
            if (addrnd != null) par = new ParametersWithRandom(par, new Fixed(addrnd));
            s.init(true, new ParametersWithContext(par, ctx));
            return R.ok(s.generateSignature(msg));
        }
        catch (Exception e) { return R.err(exc(e)); }
    }

    static R<Boolean> verify(String j, String itf, String ph, String ha, byte[] pk, byte[] msg, byte[] ctx, byte[] sig)
    {
        try
        {
            if (itf.equals("internal"))
            {
                if (!useProtected) return R.none("internal (protected methods)");
                Internal s = new Internal();
                s.init(false, new SLHDSAPublicKeyParameters(pure(j), pk));
                return R.ok(s.verify(msg, sig));
            }
            if (ph.equals("preHash"))
            {
                Object[] wh = withHash(j);
                if (!wh[1].equals(ha)) return R.none("pre-hash " + ha);
                HashSLHDSASigner s = new HashSLHDSASigner();
                s.init(false, new ParametersWithContext(new SLHDSAPublicKeyParameters((SLHDSAParameters)wh[0], pk), ctx));
                s.update(msg, 0, msg.length);
                return R.ok(s.verifySignature(sig));
            }
            SLHDSASigner s = new SLHDSASigner();
            s.init(false, new ParametersWithContext(new SLHDSAPublicKeyParameters(pure(j), pk), ctx));
            return R.ok(s.verifySignature(msg, sig));
        }
        catch (Exception e) { return R.err(exc(e)); }
    }

    // ---------- shared part: reading, counting and output (same format as the other languages) ----------
    static void run(String file) throws Exception
    {
        long t0 = System.nanoTime();
        String name = NAME + (useProtected ? " (protected methods)" : "");
        int n = 0, pass = 0, vr = 0, ia = 0, diff = 0, nv = 0, ni = 0;
        String mode = "", pset = "";
        List<String> fingerprints = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(file), 1 << 20))
        {
            String line;
            while ((line = br.readLine()) != null)
            {
                String[] x = line.split("\\|", -1);
                if (x.length < 9) continue;
                boolean own = x[1].startsWith("P");
                mode = x[0].equals("K") ? "keyGen" : own ? "own" : x[0].equals("G") ? "sigGen" : "sigVer";
                pset = x[2];
                String tc = x[1];
                String pre = " [" + name + " · " + mode + "] tcId=" + tc + " ";
                n++;
                if (x[0].equals("K"))
                {
                    R<byte[][]> r = keygen(x[2], Hex.decode(x[3]), Hex.decode(x[4]), Hex.decode(x[5]));
                    if (r.noInterface != null) { ni++; System.out.println("  no interface [" + name + " · " + mode + "] " + r.noInterface); }
                    else if (r.err != null) { vr++; System.out.println("  valid rejected" + pre + x[8] + " — " + r.err); }
                    else if (Arrays.equals(r.v[0], Hex.decode(x[6])) && Arrays.equals(r.v[1], Hex.decode(x[7]))) pass++;
                    else { diff++; System.out.println("  KEY DIFFERS" + pre + x[8]); }
                }
                else if (x[0].equals("G"))
                {
                    String itf = x[3], ph = x[4], ha = x[5], com = x[14];
                    boolean det = x[6].equals("1"), exp = x[7].equals("1");
                    byte[] sk = Hex.decode(x[8]), pk = Hex.decode(x[9]), ad = Hex.decode(x[10]), msg = Hex.decode(x[11]),
                        ctx = Hex.decode(x[12]), sig = Hex.decode(x[13]);
                    R<byte[]> r = sign(x[2], itf, ph, ha, sk, msg, ctx, det ? null : ad);
                    if (r.noInterface != null) { ni++; System.out.println("  no interface [" + name + " · " + mode + "] " + r.noInterface); }
                    else if (r.err != null)
                    {
                        if (exp) { vr++; System.out.println("  valid rejected" + pre + com + " — " + r.err); }
                        else pass++;
                    }
                    else if (!exp)
                    {
                        ia++;
                        System.out.println("  INVALID ACCEPTED" + pre + com + " — " + (Arrays.equals(r.v, sig)
                            ? "the signature is the one for (empty ctx, C‖M)" : "signature differs from the one for (empty ctx, C‖M)"));
                    }
                    else if (sig.length > 0)
                    {
                        if (Arrays.equals(r.v, sig)) pass++;
                        else { diff++; System.out.println("  SIGNATURE DIFFERS" + pre + com); }
                    }
                    else
                    {
                        R<Boolean> v = verify(x[2], itf, ph, ha, pk, msg, ctx, r.v);
                        if (v.v != null && v.v)
                        {
                            pass++;
                            byte[] d = MessageDigest.getInstance("SHA-256").digest(r.v);
                            fingerprints.add(tc + "=" + Hex.toHexString(Arrays.copyOf(d, 8)));
                        }
                        else { nv++; System.out.println("  SIGNATURE DOES NOT VERIFY" + pre + com + (v.err != null ? " — " + v.err : "")); }
                    }
                }
                else if (x[0].equals("V"))
                {
                    String itf = x[3], ph = x[4], ha = x[5], com = x[11];
                    boolean exp = x[6].equals("1");
                    R<Boolean> r = verify(x[2], itf, ph, ha, Hex.decode(x[7]), Hex.decode(x[8]), Hex.decode(x[9]), Hex.decode(x[10]));
                    if (r.noInterface != null) { ni++; System.out.println("  no interface [" + name + " · " + mode + "] " + r.noInterface); }
                    else if (r.err != null)
                    {
                        if (exp) { vr++; System.out.println("  valid rejected" + pre + com + " — " + r.err); }
                        else pass++;
                    }
                    else if (r.v == exp) pass++;
                    else if (exp) { vr++; System.out.println("  valid rejected" + pre + com); }
                    else { ia++; System.out.println("  INVALID ACCEPTED" + pre + com); }
                }
            }
        }
        System.out.printf("%s · %s · %s: %d vectors | pass %d | valid rejected %d | INVALID ACCEPTED %d | different %d | signatures not verifying %d | no interface %d | %.1f s%n",
            name, mode, pset, n, pass, vr, ia, diff, nv, ni, (System.nanoTime() - t0) / 1e9);
        if (!fingerprints.isEmpty()) System.out.println("# fingerprints " + name + " " + pset + ": " + String.join(" ", fingerprints));
    }

    public static void main(String[] args) throws Exception
    {
        for (String a : args)
        {
            if (a.equals("--protected")) { useProtected = true; continue; }
            run(a);
        }
    }
}
