// Wycheproof ML-DSA signing vectors against CIRCL (github.com/cloudflare/circl/sign/mldsa/mldsaNN), public interface.
// Usage:  circl <sign_NN.txt> <44|65|87> <msg|mu>
//
// Public interface of CIRCL (go doc, commit 31be93db4772):
//   - NewKeyFromSeed(*[32]byte): key from the seed. The type *[32]byte takes no other length: a seed of 31, 33 or 0
//     bytes cannot even be passed, and it is counted as rejected (the error message says so).
//   - PrivateKey.UnmarshalBinary(b): imports the expanded private key (returns an error).
//   - SignTo(sk, msg, ctx, randomized=false, sig): deterministic signature with a context (returns an error).
//   - PrivateKey.ComputeMu(msg, ctx) and SignMuTo(sk, mu, rnd, sig): signature with external mu and a chosen rnd
//     (RFC 9881, appendix D). With them the "Randomized" vector is compared byte for byte too: mu is computed and
//     signed with its rnd.
//
// Mode "msg": message and context with SignTo; without a message (Internal), SignMuTo with the vector's mu; with rnd,
// ComputeMu + SignMuTo. Mode "mu": every vector that carries mu is signed with SignMuTo.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"mldsasigning/common"
)

// scheme gathers the public functions of one parameter set.
type scheme[SK any] struct {
	fromSeed     func(*[32]byte) *SK
	fromExpanded func([]byte) (*SK, error)
	sign         func(sk *SK, msg, ctx, sig []byte) error
	signMu       func(sk *SK, mu *[64]byte, rnd *[32]byte, sig []byte)
	mu           func(sk *SK, msg, ctx []byte) (*[64]byte, error)
	size         int
}

func run[SK any](e scheme[SK], file, mode string) {
	common.Run(file, func(v *common.Vector) common.R {
		var sk *SK
		via := "seed"
		if v.Type == "seed" {
			if len(v.Key) != 32 {
				return common.ErrorTxt(fmt.Sprintf("seed of %d bytes: NewKeyFromSeed only takes *[32]byte", len(v.Key)), via)
			}
			sk = e.fromSeed((*[32]byte)(v.Key))
		} else {
			via = "expanded"
			var err error
			if sk, err = e.fromExpanded(v.Key); err != nil {
				return common.Error(err, via)
			}
		}
		sig := make([]byte, e.size)
		rnd := v.RndOrZero()
		if !v.HasMsg || (mode == "mu" && v.HasMu) {
			e.signMu(sk, (*[64]byte)(v.Mu), &rnd, sig)
			return common.Sig(sig, via+"+mu")
		}
		if v.HasRnd {
			mu, err := e.mu(sk, v.Msg, v.Ctx)
			if err != nil {
				return common.Error(err, via+"+mu-computed")
			}
			e.signMu(sk, mu, &rnd, sig)
			return common.Sig(sig, via+"+mu-computed")
		}
		if err := e.sign(sk, v.Msg, v.Ctx, sig); err != nil {
			return common.Error(err, via)
		}
		return common.Sig(sig, via)
	})
}

func main() {
	file, set, mode := os.Args[1], os.Args[2], os.Args[3]
	switch set {
	case "44":
		run(scheme[mldsa44.PrivateKey]{
			fromSeed: func(s *[32]byte) *mldsa44.PrivateKey { _, sk := mldsa44.NewKeyFromSeed(s); return sk },
			fromExpanded: func(b []byte) (*mldsa44.PrivateKey, error) {
				var sk mldsa44.PrivateKey
				return &sk, sk.UnmarshalBinary(b)
			},
			sign:   func(sk *mldsa44.PrivateKey, m, c, s []byte) error { return mldsa44.SignTo(sk, m, c, false, s) },
			signMu: mldsa44.SignMuTo,
			mu:     func(sk *mldsa44.PrivateKey, m, c []byte) (*[64]byte, error) { return sk.ComputeMu(m, c) },
			size:   mldsa44.SignatureSize,
		}, file, mode)
	case "65":
		run(scheme[mldsa65.PrivateKey]{
			fromSeed: func(s *[32]byte) *mldsa65.PrivateKey { _, sk := mldsa65.NewKeyFromSeed(s); return sk },
			fromExpanded: func(b []byte) (*mldsa65.PrivateKey, error) {
				var sk mldsa65.PrivateKey
				return &sk, sk.UnmarshalBinary(b)
			},
			sign:   func(sk *mldsa65.PrivateKey, m, c, s []byte) error { return mldsa65.SignTo(sk, m, c, false, s) },
			signMu: mldsa65.SignMuTo,
			mu:     func(sk *mldsa65.PrivateKey, m, c []byte) (*[64]byte, error) { return sk.ComputeMu(m, c) },
			size:   mldsa65.SignatureSize,
		}, file, mode)
	case "87":
		run(scheme[mldsa87.PrivateKey]{
			fromSeed: func(s *[32]byte) *mldsa87.PrivateKey { _, sk := mldsa87.NewKeyFromSeed(s); return sk },
			fromExpanded: func(b []byte) (*mldsa87.PrivateKey, error) {
				var sk mldsa87.PrivateKey
				return &sk, sk.UnmarshalBinary(b)
			},
			sign:   func(sk *mldsa87.PrivateKey, m, c, s []byte) error { return mldsa87.SignTo(sk, m, c, false, s) },
			signMu: mldsa87.SignMuTo,
			mu:     func(sk *mldsa87.PrivateKey, m, c []byte) (*[64]byte, error) { return sk.ComputeMu(m, c) },
			size:   mldsa87.SignatureSize,
		}, file, mode)
	default:
		fmt.Fprintln(os.Stderr, "unknown parameter set", set)
		os.Exit(2)
	}
}
