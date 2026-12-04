// Minimal program on golang.org/x/crypto/ssh (v0.59.0) to act as the client or server under test.
//
//	go_ssh client <port> <method>
//	go_ssh server <port> <method> [<connections>]
//
// 127.0.0.1 only. Ed25519 host key generated at start-up. Prints "RESULT_GO ..." per connection.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	mode, port, method := os.Args[1], os.Args[2], os.Args[3]
	count := 1
	if len(os.Args) > 4 {
		count, _ = strconv.Atoi(os.Args[4])
	}
	if mode == "client" {
		cfg := &ssh.ClientConfig{
			User:              "nobody",
			Auth:              []ssh.AuthMethod{ssh.Password("x")},
			HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
			Timeout:           15 * time.Second,
		}
		cfg.KeyExchanges = []string{method}
		c, err := ssh.Dial("tcp", "127.0.0.1:"+port, cfg)
		if err != nil {
			fmt.Println("RESULT_GO client: error:", err)
			return
		}
		fmt.Println("RESULT_GO client: connected")
		c.Close()
		return
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("no") },
	}
	cfg.KeyExchanges = []string{method}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		panic(err)
	}
	fmt.Println("READY")
	for i := 1; i <= count; i++ {
		nc, err := l.Accept()
		if err != nil {
			panic(err)
		}
		nc.SetDeadline(time.Now().Add(20 * time.Second))
		_, _, _, err = ssh.NewServerConn(nc, cfg)
		fmt.Printf("RESULT_GO server: connection %d: error: %v\n", i, err)
		nc.Close()
	}
}
