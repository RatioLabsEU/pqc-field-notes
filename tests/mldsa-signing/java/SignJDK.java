// Wycheproof ML-DSA signing vectors against OpenJDK's own ML-DSA (SUN provider), through the public interface:
// KeyFactory("ML-DSA") with PKCS8EncodedKeySpec and Signature("ML-DSA").
// Single file:  java SignJDK.java <sign_NN.txt> <44|65|87> [rounds]
//
// Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result.
//
// Limits of the Java interface (read in ML_DSA_Impls.java of versions 24 and 27):
//   - No context: implSign always prepends {0, 0}. The vectors with a non-empty context (and the one with a context
//     that is too long) are "no interface". The one with an explicit empty context is signed without a context, which
//     is the same thing.
//   - No external mu: the "Internal" vectors are "no interface".
//   - The rnd comes from SecureRandom.nextBytes of the SecureRandom passed to initSign: here one that returns the
//     vector's rnd (or 32 zero bytes), so the signature is compared byte for byte, the "Randomized" vector's too.
//   - Private key: PKCS#8 with OID id-ml-dsa-NN. The forms used by the different versions are tried: seed [0]
//     (RFC 9881), expanded key in an OCTET STRING, and raw expanded key. If the version does not import seeds (checked
//     at the start with a valid seed), the seed vectors are signed with the expanded key derived from the seed
//     ("expanded-derived"), and those with a seed of the wrong length are "no interface".
// "rounds" repeats everything so that the just-in-time compiler reaches the accelerated paths; the last one is written.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.HexFormat;
import java.util.List;

public class SignJDK
{
    static byte[] field(String s) { return s.equals("-") ? null : HexFormat.of().parseHex(s); }
    static String clean(String s) { s = String.valueOf(s).replaceAll("[|\\r\\n]", " "); return s.length() > 160 ? s.substring(0, 160) : s; }

    static byte[] tlv(int tag, byte[]... parts)
    {
        ByteArrayOutputStream c = new ByteArrayOutputStream();
        for (byte[] x : parts) c.writeBytes(x);
        byte[] v = c.toByteArray();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        if (v.length < 128) o.write(v.length);
        else if (v.length < 256) { o.write(0x81); o.write(v.length); }
        else { o.write(0x82); o.write(v.length >> 8); o.write(v.length & 0xff); }
        o.writeBytes(v);
        return o.toByteArray();
    }

    // id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.17/18/19
    static byte[] alg(int n) { return tlv(0x30, tlv(0x06, new byte[] { 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte)n })); }

    static PrivateKey pkcs8(byte[] alg, byte[] content) throws Exception
    {
        return KeyFactory.getInstance("ML-DSA").generatePrivate(
            new PKCS8EncodedKeySpec(tlv(0x30, new byte[] { 0x02, 0x01, 0x00 }, alg, tlv(0x04, content))));
    }

    // Tries the forms in order; returns the first key the version accepts, or throws the last exception.
    static PrivateKey importKey(byte[] alg, byte[][] forms) throws Exception
    {
        Exception last = null;
        for (byte[] f : forms)
        {
            try { return pkcs8(alg, f); } catch (Exception e) { last = e; }
        }
        throw last;
    }

    // SecureRandom that delivers the vector's rnd; counts the requests to flag more than one.
    static final class Fixed extends SecureRandom
    {
        final byte[] r;
        int requests = 0;
        Fixed(byte[] r) { this.r = r; }
        @Override public void nextBytes(byte[] b)
        {
            requests++;
            if (b.length != r.length) throw new IllegalStateException(b.length + " bytes of randomness requested");
            System.arraycopy(r, 0, b, 0, r.length);
        }
    }

    public static void main(String[] a) throws Exception
    {
        int n = switch (a[1]) { case "44" -> 17; case "65" -> 18; case "87" -> 19; default -> throw new IllegalArgumentException(a[1]); };
        int rounds = a.length > 2 ? Integer.parseInt(a[2]) : 1;
        byte[] alg = alg(n);
        List<String> lines = Files.readAllLines(Paths.get(a[0]));

        // Does this version import a seed? Checked with the first valid 32-byte seed in the file.
        boolean withSeed = false;
        for (String l : lines)
        {
            String[] c = l.split("\\|", 13);
            if (c.length == 13 && c[1].equals("valid") && c[2].equals("seed") && c[3].length() == 64)
            {
                try { pkcs8(alg, tlv(0x80, field(c[3]))); withSeed = true; } catch (Exception e) { withSeed = false; }
                break;
            }
        }
        System.err.println("OpenJDK " + System.getProperty("java.runtime.version") + ": imports seed = " + withSeed);

        StringBuilder out = null;
        for (int round = 0; round < rounds; round++)
        {
            out = new StringBuilder();
            for (String line : lines)
            {
                String[] c = line.split("\\|", 13);
                if (c.length < 13) continue;
                String tc = c[0], type = c[2];
                byte[] key = field(c[3]), skexp = field(c[4]), msg = field(c[6]), ctx = field(c[7]), rnd = field(c[9]);
                String status, data, via = "";
                if (msg == null) { status = "nointerface"; data = "Java does not sign with external μ"; }
                else if (ctx != null && ctx.length > 0) { status = "nointerface"; data = "Java takes no context in ML-DSA"; }
                else if (type.equals("seed") && !withSeed && skexp == null) { status = "nointerface"; data = "this version does not import seeds"; }
                else
                {
                    try
                    {
                        PrivateKey priv;
                        if (type.equals("seed") && withSeed) { via = "seed"; priv = importKey(alg, new byte[][] { tlv(0x80, key) }); }
                        else if (type.equals("seed")) { via = "expanded-derived"; priv = importKey(alg, new byte[][] { tlv(0x04, skexp), skexp }); }
                        else { via = "expanded"; priv = importKey(alg, new byte[][] { tlv(0x04, key), key }); }
                        Fixed random = new Fixed(rnd != null ? rnd : new byte[32]);
                        Signature s = Signature.getInstance("ML-DSA");
                        s.initSign(priv, random);
                        s.update(msg);
                        byte[] sig = s.sign();
                        if (random.requests != 1) via += "+rnd-requested-" + random.requests + "-times";
                        status = "sig"; data = HexFormat.of().formatHex(sig);
                    }
                    catch (Throwable e)
                    {
                        status = "error"; data = clean(e.getClass().getSimpleName() + ": " + e.getMessage());
                    }
                }
                out.append(tc).append('|').append(status).append('|').append(data).append('|').append(via).append('\n');
            }
        }
        System.out.print(out);
    }
}
