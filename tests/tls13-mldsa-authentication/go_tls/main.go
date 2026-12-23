// A copy of ../tls13-mlkem-key-exchange/pure/go_tls, changed for ML-DSA authentication (draft-ietf-tls-mldsa-06).
// Minimal server and client on Go crypto/tls. The client verifies the chain against -roots and the name localhost;
// the server can require a client certificate verified against -roots. 127.0.0.1 only. Usage:
//   go_tls -mode server -addr 127.0.0.1:P -cert leaf.pem -key leaf.key.pem [-roots roots.pem -require]
//   go_tls -mode client -addr 127.0.0.1:P -roots roots.pem
// Go has no option to limit the signature schemes it offers (Config has none): it always offers its default list.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
)

func loadRoots(path string) *x509.CertPool {
	p := x509.NewCertPool()
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	if !p.AppendCertsFromPEM(b) {
		log.Fatal("no root could be read from " + path)
	}
	return p
}

func main() {
	mode := flag.String("mode", "server", "server | client")
	addr := flag.String("addr", "127.0.0.1:4436", "address (127.0.0.1 only)")
	cert := flag.String("cert", "", "PEM certificate")
	key := flag.String("key", "", "PEM key (PKCS#8)")
	rootsPath := flag.String("roots", "", "PEM trust roots")
	require := flag.Bool("require", false, "server: require and verify a client certificate")
	flag.Parse()
	if !strings.HasPrefix(*addr, "127.0.0.1:") {
		log.Fatal("127.0.0.1 only")
	}
	fmt.Fprintf(os.Stderr, "go_tls %s, mode %s\n", runtime.Version(), *mode)
	if *mode == "client" {
		cfg := &tls.Config{RootCAs: loadRoots(*rootsPath), ServerName: "localhost", MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519}}
		c, err := tls.Dial("tcp", *addr, cfg)
		if err != nil {
			fmt.Printf("CLIENT: error: %v\n", err)
			os.Exit(1)
		}
		cs := c.ConnectionState()
		fmt.Printf("CLIENT: handshake complete, group %v, server certificate %v (%v)\n", cs.CurveID,
			cs.PeerCertificates[0].Subject, cs.PeerCertificates[0].PublicKeyAlgorithm)
		c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		r := bufio.NewReader(c)
		l, _ := r.ReadString('\n')
		fmt.Printf("CLIENT: received %q\n", l)
		c.Close()
		return
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}}
	if *require {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = loadRoots(*rootsPath)
	}
	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "READY go_tls server on %s (require client certificate: %v)\n", *addr, *require)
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
			cs := t.ConnectionState()
			if len(cs.PeerCertificates) > 0 {
				log.Printf("handshake complete; client certificate %v (%v)", cs.PeerCertificates[0].Subject,
					cs.PeerCertificates[0].PublicKeyAlgorithm)
			} else {
				log.Printf("handshake complete; no client certificate")
			}
			r := bufio.NewReader(t)
			r.ReadString('\n')
			t.Write([]byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello\r\n"))
		}()
	}
}
