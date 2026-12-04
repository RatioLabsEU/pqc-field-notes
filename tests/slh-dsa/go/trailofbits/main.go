// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against go-slh-dsa by Trail of Bits
// (github.com/trailofbits/go-slh-dsa, package slh_dsa), through its public interface. Usage:  go-trailofbits <file.txt>...
//
// Interface and conventions, read in slh_dsa/slh_dsa.go and slh_dsa/params.go at the version pinned in go.mod:
//   Parameter sets: SlhDsaSha2_128s() ... SlhDsaShake_256f() return internal.ParamSet (a type from an internal
//     package: it cannot be named from outside, so the map of sets is built with a generic function).
//   SLHKeygen(params) only reads from crypto/rand: there is no generation from seeds => keyGen is "no interface".
//   LoadSecretKey / LoadPublicKey / LoadSignature(params, bytes) -> error if the length is not the set's.
//   SLHSignDeterministic(M, ctx, sk) (opt_rand = PK.seed); SLHSign(rand, M, ctx, sk) reads n bytes from rand as addrnd
//     (here, a bytes.Reader with the addrnd of the vector). Both: error if |ctx| > 255.
//   SLHVerify(M, signature, ctx, pk) -> bool (false if |ctx| > 255).
//   No public pre-hash (HashSLH-DSA) or internal interface (it lives in an internal package): "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bytes"

	"github.com/trailofbits/go-slh-dsa/slh_dsa"

	"slhdsa-tests/common"
)

// setMap builds name -> set function, letting Go infer the internal type T.
func setMap[T any](names []string, fs ...func() T) map[string]func() T {
	m := map[string]func() T{}
	for i, n := range names {
		m[n] = fs[i]
	}
	return m
}

var paramSets = setMap([]string{
	"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
	"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
},
	slh_dsa.SlhDsaSha2_128s, slh_dsa.SlhDsaSha2_128f, slh_dsa.SlhDsaSha2_192s, slh_dsa.SlhDsaSha2_192f, slh_dsa.SlhDsaSha2_256s, slh_dsa.SlhDsaSha2_256f,
	slh_dsa.SlhDsaShake_128s, slh_dsa.SlhDsaShake_128f, slh_dsa.SlhDsaShake_192s, slh_dsa.SlhDsaShake_192f, slh_dsa.SlhDsaShake_256s, slh_dsa.SlhDsaShake_256f,
)

func main() {
	common.Main(common.Lib{
		Name: "go-slh-dsa (Trail of Bits) " + common.VersionOf("github.com/trailofbits/go-slh-dsa"),
		Keygen: func(j string, a, b, c []byte) ([]byte, []byte, string, string) {
			return nil, nil, "", "keyGen from seeds"
		},
		Sign: func(j, itf, ph, ha string, sk, msg, ctx, addrnd []byte) ([]byte, bool, string, string) {
			if itf == "internal" {
				return nil, true, "", "internal"
			}
			if ph == "preHash" {
				return nil, true, "", "pre-hash " + ha
			}
			f, ok := paramSets[j]
			if !ok {
				return nil, true, "", "parameter set " + j
			}
			k, err := slh_dsa.LoadSecretKey(f(), sk)
			if err != nil {
				return nil, true, "private key rejected: " + err.Error(), ""
			}
			var s slh_dsa.Signature
			if addrnd == nil {
				s, err = slh_dsa.SLHSignDeterministic(msg, ctx, k)
			} else {
				s, err = slh_dsa.SLHSign(bytes.NewReader(addrnd), msg, ctx, k)
			}
			if err != nil {
				return nil, true, err.Error(), ""
			}
			return s.Bytes(), true, "", ""
		},
		Verify: func(j, itf, ph, ha string, pk, msg, ctx, sig []byte) (bool, string, string) {
			if itf == "internal" {
				return false, "", "internal"
			}
			if ph == "preHash" {
				return false, "", "pre-hash " + ha
			}
			f, ok := paramSets[j]
			if !ok {
				return false, "", "parameter set " + j
			}
			p, err := slh_dsa.LoadPublicKey(f(), pk)
			if err != nil {
				return false, "public key rejected on import: " + err.Error(), ""
			}
			s, err := slh_dsa.LoadSignature(f(), sig)
			if err != nil {
				return false, "signature rejected on decoding: " + err.Error(), ""
			}
			return slh_dsa.SLHVerify(msg, s, ctx, p), "", ""
		},
	})
}
