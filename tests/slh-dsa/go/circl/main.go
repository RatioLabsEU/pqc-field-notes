// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against CIRCL (github.com/cloudflare/circl,
// package sign/slhdsa), through its public interface. Usage:  go-circl <file.txt>...
//
// Interface and conventions, read in sign/slhdsa/{slhdsa.go,message.go,keys.go} at the version pinned in go.mod:
//   GenerateKey(random, id) reads SK.seed, SK.prf and PK.seed from random, in that order: it is given a bytes.Reader
//     with the three seeds of the vector. Returns (PublicKey, PrivateKey, error).
//   SignDeterministic(priv, *Message, ctx) uses opt_rand = PK.seed; SignRandomized(priv, random, *Message, ctx) reads
//     n bytes from random (here, the addrnd of the vector). Both return an error if |ctx| > 255 (ErrContext).
//   Verify(pub, *Message, signature, ctx) -> bool (also false if |ctx| > 255).
//   NewMessage(msg) = pure SLH-DSA; PreHash (NewPreHashWithHash(crypto.Hash) for SHA2-224/256/384/512,
//     SHA2-512/224, SHA2-512/256 and SHA3-224/256/384/512; NewPreHashWithXof(xof.SHAKE128 / SHAKE256)) +
//     Write(msg) + BuildMessage() = HashSLH-DSA.
//   PrivateKey{ID}.UnmarshalBinary / PublicKey{ID}.UnmarshalBinary: error if the length is not the set's.
//   There is no public function for the internal interface (slhSignInternal and slhVerifyInternal are not
//   exported): those vectors count as "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"

	"slhdsa-tests/common"
)

func message(ph, ha string, msg []byte) (*slhdsa.Message, string, string) {
	if ph != "preHash" {
		return slhdsa.NewMessage(msg), "", ""
	}
	hashes := map[string]crypto.Hash{
		"SHA2-224": crypto.SHA224, "SHA2-256": crypto.SHA256, "SHA2-384": crypto.SHA384, "SHA2-512": crypto.SHA512,
		"SHA2-512/224": crypto.SHA512_224, "SHA2-512/256": crypto.SHA512_256, "SHA3-224": crypto.SHA3_224,
		"SHA3-256": crypto.SHA3_256, "SHA3-384": crypto.SHA3_384, "SHA3-512": crypto.SHA3_512,
	}
	var p *slhdsa.PreHash
	var err error
	switch ha {
	case "SHAKE-128":
		p, err = slhdsa.NewPreHashWithXof(xof.SHAKE128)
	case "SHAKE-256":
		p, err = slhdsa.NewPreHashWithXof(xof.SHAKE256)
	default:
		hh, ok := hashes[ha]
		if !ok {
			return nil, "", "pre-hash " + ha
		}
		p, err = slhdsa.NewPreHashWithHash(hh)
	}
	if err != nil {
		return nil, "pre-hash " + ha + ": " + err.Error(), ""
	}
	p.Write(msg)
	m, err := p.BuildMessage()
	if err != nil {
		return nil, "pre-hash " + ha + ": " + err.Error(), ""
	}
	return m, "", ""
}

func main() {
	common.Main(common.Lib{
		Name: "CIRCL " + common.VersionOf("github.com/cloudflare/circl"),
		Keygen: func(j string, a, b, c []byte) ([]byte, []byte, string, string) {
			id, err := slhdsa.IDByName(j)
			if err != nil {
				return nil, nil, "", "parameter set " + j
			}
			seeds := append(append(append([]byte{}, a...), b...), c...)
			pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(seeds), id)
			if err != nil {
				return nil, nil, err.Error(), ""
			}
			sk, _ := priv.MarshalBinary()
			pk, _ := pub.MarshalBinary()
			return sk, pk, "", ""
		},
		Sign: func(j, itf, ph, ha string, sk, msg, ctx, addrnd []byte) ([]byte, bool, string, string) {
			if itf == "internal" {
				return nil, true, "", "internal"
			}
			id, err := slhdsa.IDByName(j)
			if err != nil {
				return nil, true, "", "parameter set " + j
			}
			priv := slhdsa.PrivateKey{ID: id}
			if err := priv.UnmarshalBinary(sk); err != nil {
				return nil, true, "private key rejected: " + err.Error(), ""
			}
			m, e, none := message(ph, ha, msg)
			if none != "" || e != "" {
				return nil, true, e, none
			}
			var sig []byte
			if addrnd == nil {
				sig, err = slhdsa.SignDeterministic(&priv, m, ctx)
			} else {
				sig, err = slhdsa.SignRandomized(&priv, bytes.NewReader(addrnd), m, ctx)
			}
			if err != nil {
				return nil, true, err.Error(), ""
			}
			return sig, true, "", ""
		},
		Verify: func(j, itf, ph, ha string, pk, msg, ctx, sig []byte) (bool, string, string) {
			if itf == "internal" {
				return false, "", "internal"
			}
			id, err := slhdsa.IDByName(j)
			if err != nil {
				return false, "", "parameter set " + j
			}
			pub := slhdsa.PublicKey{ID: id}
			if err := pub.UnmarshalBinary(pk); err != nil {
				return false, fmt.Sprintf("public key rejected on import: %v", err), ""
			}
			m, e, none := message(ph, ha, msg)
			if none != "" || e != "" {
				return false, e, none
			}
			return slhdsa.Verify(&pub, m, sig, ctx), "", ""
		},
	})
}
