// Wycheproof ML-DSA signing vectors against github.com/emmansun/gmsm/mldsa (v0.45.4), through its public interface only.
// Usage:  gmsm <sign_NN.txt> <44|65|87>          (build with and without -tags purego)
//
// Public interface (go doc and mldsa/mldsa44.go of v0.45.4; the same in 65 and 87):
//   - NewKeyNN(seed): key from the seed; error if it is not 32 bytes long. KeyNN includes PrivateKeyNN.
//   - NewPrivateKeyNN(b): expanded private key (skDecode, with a range check of s1 and s2 in bitUnpackSigned2/4 of
//     mldsa/encoder.go).
//   - SignMessage(rand io.Reader, message, &Options{Context}): reads the 32-byte rnd from "rand" with io.ReadFull, so
//     with a reader that holds the vector's rnd (or 32 zero bytes) the signature is deterministic and can be compared
//     byte for byte. It refuses the empty message ("mldsa: empty message", github.com/emmansun/gmsm/issues/680) and
//     a context longer than 255 bytes.
//   - No signing with external mu: the "Internal" vectors are "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bytes"
	"crypto"
	"fmt"
	"io"
	"os"

	"github.com/emmansun/gmsm/mldsa"

	"mldsasigningsmall/common"
)

type signer interface {
	SignMessage(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error)
}

func run(file string, fromSeed, fromExpanded func([]byte) (signer, error)) {
	common.Run(file, func(v *common.Vector) common.R {
		if !v.HasMsg {
			return common.NoInterface("gmsm does not sign with external μ")
		}
		var sk signer
		var err error
		via := "seed"
		if v.Type == "seed" {
			sk, err = fromSeed(v.Key)
		} else {
			via = "expanded"
			sk, err = fromExpanded(v.Key)
		}
		if err != nil {
			return common.Error(err, via)
		}
		rnd := v.RndOrZero()
		s, err := sk.SignMessage(bytes.NewReader(rnd[:]), v.Msg, &mldsa.Options{Context: v.Ctx})
		if err != nil {
			return common.Error(err, via)
		}
		return common.Sig(s, via)
	})
}

// wrap: the gmsm functions return concrete types; here they are turned into the interface (without losing the nil).
func wrap[T signer](f func([]byte) (T, error)) func([]byte) (signer, error) {
	return func(b []byte) (signer, error) {
		k, err := f(b)
		if err != nil {
			return nil, err
		}
		return k, nil
	}
}

func main() {
	file, set := os.Args[1], os.Args[2]
	fmt.Fprintln(os.Stderr, "gmsm v0.45.4, variant", variant)
	switch set {
	case "44":
		run(file, wrap(mldsa.NewKey44), wrap(mldsa.NewPrivateKey44))
	case "65":
		run(file, wrap(mldsa.NewKey65), wrap(mldsa.NewPrivateKey65))
	case "87":
		run(file, wrap(mldsa.NewKey87), wrap(mldsa.NewPrivateKey87))
	default:
		fmt.Fprintln(os.Stderr, "unknown parameter set", set)
		os.Exit(2)
	}
}
