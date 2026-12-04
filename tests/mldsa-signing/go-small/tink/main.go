// Wycheproof ML-DSA signing vectors against tink-go v2.9.0 (signature/mldsa), through its public interface only.
// Usage:  tink <sign_NN.txt> <44|65|87>
//
// Public interface (signature/mldsa/key.go and signer.go of v2.9.0):
//   - mldsa.NewPrivateKey(secretdata.Bytes, idRequirement, params): ONLY from the 32-byte seed (error for any other
//     length). The expanded key exists only in internal/signature/mldsa, which Go does not allow to import from outside
//     tink: the expanded-key vectors are "no interface".
//   - Signing is done as any Tink user does it: keyset.Manager.AddKey -> SetPrimary -> Handle ->
//     signature.NewSigner(handle) -> Sign(message). Sign calls SecretKey.Sign(data, nil): empty context and rnd from
//     crypto/rand. Neither the rnd nor a context can be passed: every signature is "random" (classify.py checks that it
//     verifies with the vector's public key) and the vectors with a non-empty context are "no interface".
//   - Variant without prefix (VariantNoPrefix): the signature is the FIPS 204 one, with no Tink bytes in front.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"fmt"
	"os"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"

	"mldsasigningsmall/common"
)

func main() {
	file, set := os.Args[1], os.Args[2]
	inst := map[string]mldsa.Instance{"44": mldsa.MLDSA44, "65": mldsa.MLDSA65, "87": mldsa.MLDSA87}[set]
	par, err := mldsa.NewParameters(inst, mldsa.VariantNoPrefix)
	if err != nil {
		panic(err) // a failure of this program, not of the library
	}
	common.Run(file, func(v *common.Vector) common.R {
		if !v.HasMsg {
			return common.NoInterface("tink does not sign with external μ")
		}
		if len(v.Ctx) > 0 {
			return common.NoInterface("tink takes no context")
		}
		if v.Type != "seed" {
			return common.NoInterface("tink only imports the private key from the seed")
		}
		sk, err := mldsa.NewPrivateKey(secretdata.NewBytesFromData(v.Key, insecuresecretdataaccess.Token{}), 0, par)
		if err != nil {
			return common.Error(err, "seed")
		}
		km := keyset.NewManager()
		id, err := km.AddKey(sk)
		if err != nil {
			return common.Error(fmt.Errorf("AddKey: %w", err), "seed")
		}
		if err := km.SetPrimary(id); err != nil {
			panic(err)
		}
		h, err := km.Handle()
		if err != nil {
			panic(err)
		}
		s, err := signature.NewSigner(h)
		if err != nil {
			return common.Error(fmt.Errorf("NewSigner: %w", err), "seed")
		}
		sig, err := s.Sign(v.Msg)
		if err != nil {
			return common.Error(err, "seed")
		}
		return common.Random(sig, "seed")
	})
}
