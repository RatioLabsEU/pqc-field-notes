// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against gmsm (github.com/emmansun/gmsm, package
// slhdsa), through its public interface. Usage:  go-gmsm <file.txt>...
//
// Interface and conventions, read in slhdsa/{dsa.go,key.go,parameterset.go} at the version pinned in go.mod:
//   GetParameterSet(name) -> (*params, bool), with the names "SLH-DSA-SHA2-128s" etc.
//   GenerateKey(rand, params) reads SK.seed, SK.prf and PK.seed from rand, in that order.
//   NewPrivateKey(sk, params) checks the length and recomputes the root (error "invalid key" if it differs);
//   NewPublicKey(pk, params) only checks the length.
//   (*PrivateKey).SignMessage(rand, msg, &Options{Context, AddRand}): AddRand nil = deterministic; with AddRand
//     (n bytes) = with that randomness. Error if |ctx| > 255, and also if the message is empty ("slhdsa: empty
//     message").
//   (*PublicKey).VerifyWithOptions(signature, msg, &Options{Context}) -> bool (false if the message is empty or
//     |ctx| > 255, or the signature does not have the right length).
//   No public pre-hash (HashSLH-DSA) or internal interface: those vectors count as "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bytes"

	"github.com/emmansun/gmsm/slhdsa"

	"slhdsa-tests/common"
)

func main() {
	common.Main(common.Lib{
		Name: "gmsm " + common.VersionOf("github.com/emmansun/gmsm"),
		Keygen: func(j string, a, b, c []byte) ([]byte, []byte, string, string) {
			p, ok := slhdsa.GetParameterSet(j)
			if !ok {
				return nil, nil, "", "parameter set " + j
			}
			seeds := append(append(append([]byte{}, a...), b...), c...)
			priv, err := slhdsa.GenerateKey(bytes.NewReader(seeds), p)
			if err != nil {
				return nil, nil, err.Error(), ""
			}
			return priv.Bytes(), priv.PublicKey.Bytes(), "", ""
		},
		Sign: func(j, itf, ph, ha string, sk, msg, ctx, addrnd []byte) ([]byte, bool, string, string) {
			if itf == "internal" {
				return nil, true, "", "internal"
			}
			if ph == "preHash" {
				return nil, true, "", "pre-hash " + ha
			}
			p, ok := slhdsa.GetParameterSet(j)
			if !ok {
				return nil, true, "", "parameter set " + j
			}
			priv, err := slhdsa.NewPrivateKey(sk, p)
			if err != nil {
				return nil, true, "private key rejected: " + err.Error(), ""
			}
			sig, err := priv.SignMessage(nil, msg, &slhdsa.Options{Context: ctx, AddRand: addrnd})
			if err != nil {
				return nil, true, err.Error(), ""
			}
			return sig, true, "", ""
		},
		Verify: func(j, itf, ph, ha string, pk, msg, ctx, sig []byte) (bool, string, string) {
			if itf == "internal" {
				return false, "", "internal"
			}
			if ph == "preHash" {
				return false, "", "pre-hash " + ha
			}
			p, ok := slhdsa.GetParameterSet(j)
			if !ok {
				return false, "", "parameter set " + j
			}
			pub, err := slhdsa.NewPublicKey(pk, p)
			if err != nil {
				return false, "public key rejected on import: " + err.Error(), ""
			}
			return pub.VerifyWithOptions(sig, msg, &slhdsa.Options{Context: ctx}), "", ""
		},
	})
}
