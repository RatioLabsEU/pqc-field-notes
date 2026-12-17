// The test of ../seeds.h for Bouncy Castle (lightweight API): MLKEMPrivateKeyParameters takes the seed as an array.
// Usage:  java SeedsBC <directory with mlkem_512.txt, mlkem_768.txt, mlkem_1024.txt>      CONTROL=pad: see ../seeds.h
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;

import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.util.encoders.Hex;

public class SeedsBC
{
    public static void main(String[] a) throws Exception
    {
        boolean pad = "pad".equals(System.getenv("CONTROL"));
        String[] sets = {"512", "768", "1024"};
        MLKEMParameters[] params = {MLKEMParameters.ml_kem_512, MLKEMParameters.ml_kem_768, MLKEMParameters.ml_kem_1024};
        for (int i = 0; i < 3; i++)
        {
            int wrong = 0, refused = 0, accepted = 0, right = 0, made = 0;
            for (String line : Files.readAllLines(Paths.get(a[0], "mlkem_" + sets[i] + ".txt")))
            {
                String[] x = line.split("\\|", 8);      // D|tcId|result|seed|ek|c|K|comment
                if (!x[0].equals("D"))
                {
                    continue;
                }
                byte[] seed = Hex.decode(x[3]);
                int n = seed.length;
                if (n != 64 && pad)
                {
                    seed = Arrays.copyOf(seed, 64);
                }
                boolean ok;
                try
                {
                    new MLKEMPrivateKeyParameters(params[i], seed);
                    ok = true;
                }
                catch (IllegalArgumentException e)
                {
                    ok = false;
                }
                if (n == 64)
                {
                    right++;
                    made += ok ? 1 : 0;
                    continue;
                }
                wrong++;
                if (!ok)
                {
                    refused++;
                    continue;
                }
                accepted++;
                if (!pad)
                {
                    System.out.println("  WRONG LENGTH ACCEPTED  tcId=" + x[1] + "  " + n + " bytes");
                }
            }
            System.out.printf("%-18s ML-KEM-%-4s seeds of the wrong length: %d, refused %d, ACCEPTED=%d | of 64 bytes: %d, accepted %d%n",
                "Bouncy Castle", sets[i], wrong, refused, accepted, right, made);
        }
    }
}
