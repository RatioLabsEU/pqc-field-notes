// Wycheproof ML-DSA signing vectors against the Go standard library (crypto/mldsa), through its public interface only.
// Usage:  std <sign_NN.txt> <44|65|87> <msg|mu>
//
// Public interface of crypto/mldsa (go doc crypto/mldsa, Go 1.27.3):
//   - NewPrivateKey(params, seed): the private key can ONLY be imported from the 32-byte seed. There is no public way
//     to import an expanded key: the expanded-key vectors (the "noseed" file) are "no interface".
//   - SignDeterministic(message, opts): deterministic signature (rnd = 0). With opts = *Options{Context} it signs the
//     message with a context; with opts.HashFunc() == crypto.MLDSAMu, "message" is the external mu (RFC 9881).
//   - Sign(_ io.Reader, ...): signs with randomness; the io.Reader is ignored, so the vector's rnd cannot be set: the
//     "Randomized" vector is signed with randomness and it is only checked that it verifies.
//
// Mode "msg": the message is signed with its context; the vectors without a message (Internal) are signed with their mu.
// Mode "mu": every vector that carries mu is signed with mu (this tests the other public entry); the rest as in "msg".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"os"

	"mldsasigning/common"
)

func main() {
	file, set, mode := os.Args[1], os.Args[2], os.Args[3]
	p, ok := map[string]mldsa.Parameters{"44": mldsa.MLDSA44(), "65": mldsa.MLDSA65(), "87": mldsa.MLDSA87()}[set]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown parameter set", set)
		os.Exit(2)
	}
	common.Run(file, func(v *common.Vector) common.R {
		if v.Type != "seed" {
			return common.NoInterface("crypto/mldsa only imports the private key from the seed")
		}
		sk, err := mldsa.NewPrivateKey(p, v.Key)
		if err != nil {
			return common.Error(err, "seed")
		}
		if !v.HasMsg || (mode == "mu" && v.HasMu) {
			if v.HasRnd {
				// Sign ignores the io.Reader: with external mu the rnd cannot be set either.
				s, err := sk.Sign(rand.Reader, v.Mu, crypto.MLDSAMu)
				if err != nil {
					return common.Error(err, "mu")
				}
				return common.Random(s, "mu")
			}
			s, err := sk.SignDeterministic(v.Mu, crypto.MLDSAMu)
			if err != nil {
				return common.Error(err, "mu")
			}
			return common.Sig(s, "mu")
		}
		opts := &mldsa.Options{Context: string(v.Ctx)}
		if v.HasRnd {
			s, err := sk.Sign(rand.Reader, v.Msg, opts)
			if err != nil {
				return common.Error(err, "seed")
			}
			return common.Random(s, "seed")
		}
		s, err := sk.SignDeterministic(v.Msg, opts)
		if err != nil {
			return common.Error(err, "seed")
		}
		return common.Sig(s, "seed")
	})
}
