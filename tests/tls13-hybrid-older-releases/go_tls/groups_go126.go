//go:build go1.26

// NIST-curve hybrid groups, which Go has since 1.26.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import "crypto/tls"

func init() {
	names["SecP256r1MLKEM768"] = tls.SecP256r1MLKEM768
	names["SecP384r1MLKEM1024"] = tls.SecP384r1MLKEM1024
}
