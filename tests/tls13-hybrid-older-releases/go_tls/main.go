// Minimal crypto/tls server and client for older Go releases; a copy of
// ../../tls13-mlkem-key-exchange/pure/go_tls. The groups that do not exist in every release go in files with a
// version constraint (groups_go126.go); here, those that exist since Go 1.24 (X25519MLKEM768).
// Only 127.0.0.1. Usage:
//   go_tls -mode server -addr 127.0.0.1:7201 -cert rsa.crt -key rsa.key [-groups ...]
//   go_tls -mode client -addr 127.0.0.1:7101 -groups X25519MLKEM768
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
)

var names = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P256":           tls.CurveP256,
	"P384":           tls.CurveP384,
}

func groups(s string) []tls.CurveID {
	var g []tls.CurveID
	for _, n := range strings.Split(s, ",") {
		id, ok := names[strings.TrimSpace(n)]
		if !ok {
			log.Fatalf("unknown group in %s: %q", runtime.Version(), n)
		}
		g = append(g, id)
	}
	return g
}

func main() {
	mode := flag.String("mode", "server", "server | client")
	addr := flag.String("addr", "127.0.0.1:7201", "address (127.0.0.1 only)")
	cert := flag.String("cert", "", "PEM certificate")
	key := flag.String("key", "", "PEM key")
	gr := flag.String("groups", "X25519MLKEM768,X25519,P256", "groups")
	flag.Parse()
	if !strings.HasPrefix(*addr, "127.0.0.1:") {
		log.Fatal("127.0.0.1 only")
	}
	fmt.Fprintf(os.Stderr, "go_tls %s, groups %v\n", runtime.Version(), groups(*gr))
	if *mode == "client" {
		cfg := &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups(*gr), MinVersion: tls.VersionTLS13}
		c, err := tls.Dial("tcp", *addr, cfg)
		if err != nil {
			fmt.Printf("CLIENT: error: %v\n", err)
			os.Exit(1)
		}
		// (ConnectionState().CurveID does not exist before Go 1.25)
		fmt.Printf("CLIENT: handshake complete, %s\n", runtime.Version())
		c.Close()
		return
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, CurvePreferences: groups(*gr), MinVersion: tls.VersionTLS12}
	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go func() {
			defer conn.Close()
			t := conn.(*tls.Conn)
			if err := t.Handshake(); err != nil {
				log.Printf("handshake: %v", err)
				return
			}
			r := bufio.NewReader(t)
			r.ReadString('\n')
			t.Write([]byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello\r\n"))
		}()
	}
}
