// The test of ../seeds.h for Go (crypto/mlkem) and CIRCL, which take the seed as a slice.
// Usage:  go run . <directory with mlkem_512.txt, mlkem_768.txt, mlkem_1024.txt>      CONTROL=pad: see ../seeds.h
//
// CIRCL's DeriveKeyPair documents that it panics if the seed does not have the right length; that counts as a refusal.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/kem/schemes"
)

// keygen reports whether the library made a key from the seed.
type keygen func(seed []byte) bool

func call(f keygen, seed []byte) (ok, panicked bool) {
	defer func() {
		if recover() != nil {
			ok, panicked = false, true
		}
	}()
	return f(seed), false
}

func run(name, file string, f keygen) {
	in, err := os.Open(file)
	if err != nil {
		fmt.Println("cannot open", file)
		os.Exit(2)
	}
	defer in.Close()
	pad := os.Getenv("CONTROL") == "pad"
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	wrong, refused, panics, accepted, right, made := 0, 0, 0, 0, 0, 0
	for sc.Scan() {
		x := strings.SplitN(sc.Text(), "|", 8) // D|tcId|result|seed|ek|c|K|comment
		if x[0] != "D" {
			continue
		}
		seed, err := hex.DecodeString(x[3])
		if err != nil {
			panic(err)
		}
		n := len(seed)
		if n != 64 && pad {
			b := make([]byte, 64)
			copy(b, seed)
			seed = b
		}
		ok, p := call(f, seed)
		if n == 64 {
			right++
			if ok {
				made++
			}
			continue
		}
		wrong++
		if ok {
			accepted++
			if !pad {
				fmt.Printf("  WRONG LENGTH ACCEPTED  tcId=%s  %d bytes\n", x[1], n)
			}
		} else {
			refused++
			if p {
				panics++
			}
		}
	}
	fmt.Printf("%-30s seeds of the wrong length: %d, refused %d (%d with a panic), ACCEPTED=%d | of 64 bytes: %d, accepted %d\n",
		name, wrong, refused, panics, accepted, right, made)
}

func main() {
	d := os.Args[1]
	run("Go crypto/mlkem ML-KEM-768", d+"/mlkem_768.txt", func(s []byte) bool { _, err := mlkem.NewDecapsulationKey768(s); return err == nil })
	run("Go crypto/mlkem ML-KEM-1024", d+"/mlkem_1024.txt", func(s []byte) bool { _, err := mlkem.NewDecapsulationKey1024(s); return err == nil })
	for _, p := range []string{"512", "768", "1024"} {
		s := schemes.ByName("ML-KEM-" + p)
		run("CIRCL ML-KEM-"+p, d+"/mlkem_"+p+".txt", func(seed []byte) bool { s.DeriveKeyPair(seed); return true })
	}
}
