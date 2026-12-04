// Package common is the shared part of the Go signing programs (a copy of ../../go/common/common.go for this module).
// It reads the ML-DSA signing vectors already converted to text by common/vectors_to_text.py (format described there)
// and writes one raw line per vector, "tcId|status|data|via", which common/classify.py then compares with the
// expected result.
//
// Statuses: sig (signature made with the vector's rnd, or a zero rnd), random (signature with the library's own
// randomness, not comparable), error (the library refused), nointerface (the public interface cannot express the
// vector). A panic in the library counts as "error", with the word PANIC in front of the message.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package common

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Vector is one line of sign_NN.txt. Has* says whether the field is in the vector (a present field may be empty).
type Vector struct {
	TcId, Result, Type                     string
	Key, SkExp, Pk, Msg, Ctx, Mu, Rnd, Sig []byte
	HasSkExp, HasMsg, HasCtx, HasMu, HasRnd bool
	Flags, Comment                         string
}

// R is the result of one attempt.
type R struct{ Status, Data, Via string }

func Sig(sig []byte, via string) R    { return R{"sig", hex.EncodeToString(sig), via} }
func Random(sig []byte, via string) R { return R{"random", hex.EncodeToString(sig), via} }
func Error(err error, via string) R   { return R{"error", clean(fmt.Sprint(err)), via} }
func ErrorTxt(m, via string) R        { return R{"error", clean(m), via} }
func NoInterface(reason string) R     { return R{"nointerface", clean(reason), ""} }

func clean(s string) string {
	s = strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func field(s string) ([]byte, bool) {
	if s == "-" {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("malformed hex in the vector file: " + s[:min(len(s), 20)])
	}
	return b, true
}

// Read returns the vectors of a sign_NN.txt file.
func Read(file string) []*Vector {
	f, err := os.Open(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not open", file)
		os.Exit(2)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var r []*Vector
	for sc.Scan() {
		c := strings.SplitN(sc.Text(), "|", 13)
		if len(c) < 13 {
			continue
		}
		v := &Vector{TcId: c[0], Result: c[1], Type: c[2], Flags: c[11], Comment: c[12]}
		v.Key, _ = field(c[3])
		v.SkExp, v.HasSkExp = field(c[4])
		v.Pk, _ = field(c[5])
		v.Msg, v.HasMsg = field(c[6])
		v.Ctx, v.HasCtx = field(c[7])
		v.Mu, v.HasMu = field(c[8])
		v.Rnd, v.HasRnd = field(c[9])
		v.Sig, _ = field(c[10])
		r = append(r, v)
	}
	return r
}

// RndOrZero returns the vector's rnd or 32 zero bytes (deterministic signature).
func (v *Vector) RndOrZero() [32]byte {
	var r [32]byte
	if v.HasRnd {
		copy(r[:], v.Rnd)
	}
	return r
}

// Run calls f with each vector of the file, turns panics into errors and writes the raw line.
func Run(file string, f func(v *Vector) R) {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, v := range Read(file) {
		r := func() (r R) {
			defer func() {
				if e := recover(); e != nil {
					r = ErrorTxt(fmt.Sprint("PANIC: ", e), "")
				}
			}()
			return f(v)
		}()
		fmt.Fprintf(w, "%s|%s|%s|%s\n", v.TcId, r.Status, r.Data, r.Via)
	}
}
