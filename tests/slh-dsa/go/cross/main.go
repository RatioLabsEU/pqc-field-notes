// SLH-DSA: cross-check of the empty message (an edge case of our own, not a NIST vector).
// Signs an empty message with CIRCL (deterministic, with an empty context and with an 8-byte context) using the key
// of the own cases of each parameter set (the key of the NIST sigGen vector that common/acvp_to_text.py picks) and
// verifies that signature with gmsm ((*PublicKey).VerifyWithOptions). FIPS 205 (algorithms 22 and 24) sets no minimum
// length for the message M.
// It also checks what SLHSign of go-slh-dsa (Trail of Bits) does with rand = nil, which its documentation describes
// as deterministic signing.
// Usage:  go-cross <own/<set>.txt>...
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
	gmsm "github.com/emmansun/gmsm/slhdsa"
	tob "github.com/trailofbits/go-slh-dsa/slh_dsa"
)

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

// Fixed inputs: a 7-byte message for the SLHSign(rand = nil) check and an 8-byte context. Our run used other bytes of
// the same lengths; the content does not matter for either check.
var (
	testMessage = []byte("message")
	testContext = []byte{1, 2, 3, 4, 5, 6, 7, 8}
)

func main() {
	for _, file := range os.Args[1:] {
		f, err := os.Open(file)
		if err != nil {
			fmt.Println("could not open", file)
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<23)
		for sc.Scan() {
			x := strings.Split(sc.Text(), "|")
			if len(x) < 15 || x[0] != "G" || x[1] != "P1" { // the P1 line carries the sk and pk of the set
				continue
			}
			j, sk, pk := x[2], h(x[8]), h(x[9])
			id, _ := slhdsa.IDByName(j)
			priv := slhdsa.PrivateKey{ID: id}
			if err := priv.UnmarshalBinary(sk); err != nil {
				fmt.Println(j, "CIRCL does not load the key:", err)
				continue
			}
			p, _ := gmsm.GetParameterSet(j)
			pub, err := gmsm.NewPublicKey(pk, p)
			if err != nil {
				fmt.Println(j, "gmsm does not load the public key:", err)
				continue
			}
			// go-slh-dsa (Trail of Bits): the documentation of SLHSign says "If it [rand] is nil, deterministic
			// signing is used"; check what really happens with rand = nil (once, with SHA2-128f).
			if j == "SLH-DSA-SHA2-128f" {
				tk, err := tob.LoadSecretKey(tob.SlhDsaSha2_128f(), sk)
				if err == nil {
					func() {
						defer func() {
							if r := recover(); r != nil {
								fmt.Printf("go-slh-dsa · SLHSign(rand = nil): PANIC: %v\n", r)
							}
						}()
						s, err := tob.SLHSign(nil, testMessage, nil, tk)
						fmt.Printf("go-slh-dsa · SLHSign(rand = nil): returns without panic, error=%v\n", err)
						if err == nil {
							d, _ := tob.SLHSignDeterministic(testMessage, nil, tk)
							fmt.Printf("go-slh-dsa · SLHSign(rand = nil): same as SLHSignDeterministic: %v\n", bytes.Equal(s.Bytes(), d.Bytes()))
						}
					}()
				}
			}
			for _, ctx := range [][]byte{nil, testContext} {
				sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(nil), ctx)
				if err != nil {
					fmt.Println(j, "CIRCL does not sign the empty message:", err)
					continue
				}
				cpub := priv.PublicKey()
				okC := slhdsa.Verify(&cpub, slhdsa.NewMessage(nil), sig, ctx)
				okG := pub.VerifyWithOptions(sig, nil, &gmsm.Options{Context: ctx})
				okG2 := pub.VerifyWithOptions(sig, []byte{}, &gmsm.Options{Context: ctx})
				fmt.Printf("own · empty message · %s · |ctx|=%d: CIRCL verifies %v; gmsm verifies %v (nil) / %v ([]byte{})\n",
					j, len(ctx), okC, okG, okG2)
			}
		}
		f.Close()
	}
}
