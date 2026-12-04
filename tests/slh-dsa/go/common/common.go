// Package common is the shared part of the Go test programs for SLH-DSA (FIPS 205) in go/*: it reads the vectors
// written by common/acvp_to_text.py, calls the library and counts, per file (mode and parameter set), how many vectors
// pass, how many valid ones are rejected, how many invalid ones are accepted, how many signatures or keys differ and
// how many have "no interface". The output format is the same in every language of this directory.
//
// Convention for each library's functions: they return (value, err, none). none != "" = the library has no public
// interface for that operation (with the category); err != "" = the library rejected the input (with the reason).
// A panic in the library counts as a rejection and is reported with the word PANIC.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package common

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

// Lib groups the three operations of an SLH-DSA implementation.
type Lib struct {
	Name string
	// Keygen: keys (sk, pk) from SK.seed, SK.prf and PK.seed.
	Keygen func(j string, skSeed, skPrf, pkSeed []byte) (sk, pk []byte, err, none string)
	// Sign: addrnd == nil = deterministic. comparable = false if the library does not let addrnd be set and signed
	// with its own randomness (then it can only be checked that the signature verifies).
	Sign func(j, itf, ph, ha string, sk, msg, ctx, addrnd []byte) (sig []byte, comparable bool, err, none string)
	// Verify: true = valid signature.
	Verify func(j, itf, ph, ha string, pk, msg, ctx, sig []byte) (ok bool, err, none string)
}

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

func guard(err *string) {
	if r := recover(); r != nil {
		*err = fmt.Sprintf("PANIC: %v", r)
	}
}

func (l Lib) keygen(j string, a, b, c []byte) (sk, pk []byte, err, none string) {
	defer guard(&err)
	return l.Keygen(j, a, b, c)
}

func (l Lib) sign(j, itf, ph, ha string, sk, msg, ctx, ad []byte) (sig []byte, comp bool, err, none string) {
	defer guard(&err)
	return l.Sign(j, itf, ph, ha, sk, msg, ctx, ad)
}

func (l Lib) verify(j, itf, ph, ha string, pk, msg, ctx, sig []byte) (ok bool, err, none string) {
	defer guard(&err)
	return l.Verify(j, itf, ph, ha, pk, msg, ctx, sig)
}

// Run passes one vector file through the library and writes the summary.
func Run(l Lib, file string) {
	f, e := os.Open(file)
	if e != nil {
		fmt.Println("could not open", file)
		return
	}
	defer f.Close()
	t0 := time.Now()
	var n, pass, vr, ia, diff, nv, ni int
	mode, pset := "", ""
	var fingerprints []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<23)
	for sc.Scan() {
		x := strings.Split(sc.Text(), "|")
		if len(x) < 9 {
			continue
		}
		own := strings.HasPrefix(x[1], "P")
		switch {
		case x[0] == "K":
			mode = "keyGen"
		case own:
			mode = "own"
		case x[0] == "G":
			mode = "sigGen"
		default:
			mode = "sigVer"
		}
		pset = x[2]
		tc := x[1]
		n++
		note := func(kind, com, extra string) {
			if extra != "" {
				extra = " — " + extra
			}
			fmt.Printf("  %s [%s · %s] tcId=%s %s%s\n", kind, l.Name, mode, tc, com, extra)
		}
		noIface := func(cat string) { ni++; fmt.Printf("  no interface [%s · %s] %s\n", l.Name, mode, cat) }
		switch x[0] {
		case "K":
			sk, pk, err, none := l.keygen(x[2], h(x[3]), h(x[4]), h(x[5]))
			switch {
			case none != "":
				noIface(none)
			case err != "":
				vr++
				note("valid rejected", x[8], err)
			case bytes.Equal(sk, h(x[6])) && bytes.Equal(pk, h(x[7])):
				pass++
			default:
				diff++
				note("KEY DIFFERS", x[8], "")
			}
		case "G":
			// G|tcId|set|interface|prehash|hashAlg|det|expected|sk|pk|addrnd|msg|ctx|sig|comment
			itf, ph, ha, det, exp, com := x[3], x[4], x[5], x[6] == "1", x[7] == "1", x[14]
			sk, pk, ad, msg, ctx, sigExp := h(x[8]), h(x[9]), h(x[10]), h(x[11]), h(x[12]), h(x[13])
			if det {
				ad = nil
			}
			sig, comp, err, none := l.sign(x[2], itf, ph, ha, sk, msg, ctx, ad)
			switch {
			case none != "":
				noIface(none)
			case err != "":
				if exp {
					vr++
					note("valid rejected", com, err)
				} else {
					pass++
				}
			case !exp:
				ia++
				if bytes.Equal(sig, sigExp) {
					note("INVALID ACCEPTED", com, "the signature is the one for (empty ctx, C‖M)")
				} else {
					note("INVALID ACCEPTED", com, "signature differs from the one for (empty ctx, C‖M)")
				}
			case len(sigExp) > 0 && comp:
				if bytes.Equal(sig, sigExp) {
					pass++
				} else {
					diff++
					note("SIGNATURE DIFFERS", com, "")
				}
			default:
				// no reference signature (own case) or signed with the library's own randomness: it must verify
				ok, verr, _ := l.verify(x[2], itf, ph, ha, pk, msg, ctx, sig)
				if ok {
					pass++
					if len(sigExp) == 0 && comp {
						d := sha256.Sum256(sig)
						fingerprints = append(fingerprints, tc+"="+hex.EncodeToString(d[:8]))
					}
					if !comp {
						note("only verified", com, "library's own randomness: cannot be compared with the vector's")
					}
				} else {
					nv++
					note("SIGNATURE DOES NOT VERIFY", com, verr)
				}
			}
		case "V":
			// V|tcId|set|interface|prehash|hashAlg|expected|pk|msg|ctx|sig|comment
			itf, ph, ha, exp, com := x[3], x[4], x[5], x[6] == "1", x[11]
			ok, err, none := l.verify(x[2], itf, ph, ha, h(x[7]), h(x[8]), h(x[9]), h(x[10]))
			switch {
			case none != "":
				noIface(none)
			case err != "":
				if exp {
					vr++
					note("valid rejected", com, err)
				} else {
					pass++
				}
			case ok == exp:
				pass++
			case exp:
				vr++
				note("valid rejected", com, "")
			default:
				ia++
				note("INVALID ACCEPTED", com, "")
			}
		}
	}
	fmt.Printf("%s · %s · %s: %d vectors | pass %d | valid rejected %d | INVALID ACCEPTED %d | different %d | signatures not verifying %d | no interface %d | %.1f s\n",
		l.Name, mode, pset, n, pass, vr, ia, diff, nv, ni, time.Since(t0).Seconds())
	if len(fingerprints) > 0 {
		fmt.Printf("# fingerprints %s %s: %s\n", l.Name, pset, strings.Join(fingerprints, " "))
	}
}

// VersionOf returns the version of the module the program was built with (from runtime/debug).
func VersionOf(module string) string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == module {
				return d.Version
			}
		}
	}
	return "?"
}

// Main processes the files given on the command line.
func Main(l Lib) {
	for _, f := range os.Args[1:] {
		Run(l, f)
	}
}
