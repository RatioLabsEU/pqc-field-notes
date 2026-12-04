// Wycheproof ML-DSA signing vectors against Bouncy Castle (Java, lightweight API).
// Usage:  java -cp bcprov-jdk18on-1.87.jar:<classes> SignBC <sign_NN.txt> <44|65|87> <msg|mu>
//
// Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result.
//
// Public interface of Bouncy Castle 1.87 (org.bouncycastle.crypto):
//   - new MLDSAPrivateKeyParameters(params, encoding): takes the seed (32 bytes) and the expanded key; any other length
//     throws IllegalArgumentException.
//   - MLDSASigner.init(true, p): p can be ParametersWithContext(..., ctx) and, inside it, ParametersWithRandom(key,
//     random). Without ParametersWithRandom the rnd is zero (deterministic signature); with it, rnd comes from
//     random.nextBytes. Here the random source is a SecureRandom that returns the vector's rnd, so the "Randomized"
//     vector is also compared byte for byte.
//   - generateSignature() signs what went in through update(); generateMuSignature(mu) signs an external mu.
// Mode "msg": message and context; the vectors without a message (Internal) are signed with their mu.
// Mode "mu": every vector that carries mu is signed with generateMuSignature.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.HexFormat;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

public class SignBC
{
    static byte[] field(String s) { return s.equals("-") ? null : HexFormat.of().parseHex(s); }
    static String clean(String s) { s = String.valueOf(s).replaceAll("[|\\r\\n]", " "); return s.length() > 160 ? s.substring(0, 160) : s; }

    // SecureRandom that delivers the vector's rnd (32 bytes) every time it is asked.
    static final class Fixed extends SecureRandom
    {
        final byte[] r;
        Fixed(byte[] r) { this.r = r; }
        @Override public void nextBytes(byte[] b)
        {
            if (b.length != r.length) throw new IllegalStateException(b.length + " bytes of randomness requested");
            System.arraycopy(r, 0, b, 0, r.length);
        }
    }

    public static void main(String[] a) throws Exception
    {
        MLDSAParameters p = switch (a[1]) {
            case "44" -> MLDSAParameters.ml_dsa_44;
            case "65" -> MLDSAParameters.ml_dsa_65;
            case "87" -> MLDSAParameters.ml_dsa_87;
            default -> throw new IllegalArgumentException(a[1]);
        };
        String mode = a[2];
        StringBuilder out = new StringBuilder();
        for (String line : Files.readAllLines(Paths.get(a[0])))
        {
            String[] c = line.split("\\|", 13);
            if (c.length < 13) continue;
            String tc = c[0], type = c[2];
            byte[] key = field(c[3]), msg = field(c[6]), ctx = field(c[7]), mu = field(c[8]), rnd = field(c[9]);
            String via = type.equals("seed") ? "seed" : "expanded";
            String status, data;
            try
            {
                MLDSAPrivateKeyParameters priv = new MLDSAPrivateKeyParameters(p, key);
                CipherParameters par = rnd != null ? new ParametersWithRandom(priv, new Fixed(rnd)) : priv;
                boolean withMu = msg == null || (mode.equals("mu") && mu != null);
                if (ctx != null && !withMu) par = new ParametersWithContext(par, ctx);
                MLDSASigner s = new MLDSASigner();
                s.init(true, par);
                byte[] sig;
                if (withMu) { sig = s.generateMuSignature(mu); via += "+mu"; }
                else { s.update(msg, 0, msg.length); sig = s.generateSignature(); }
                status = "sig"; data = HexFormat.of().formatHex(sig);
            }
            catch (Throwable e)
            {
                status = "error"; data = clean(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            out.append(tc).append('|').append(status).append('|').append(data).append('|').append(via).append('\n');
        }
        System.out.print(out);
    }
}
