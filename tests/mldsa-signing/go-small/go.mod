// Go programs of the ML-DSA signing test: Wycheproof signing vectors against tink-go and gmsm, at the same versions
// as ../../rust-go. languages.sh generates go.sum with "go mod tidy" in a copy of this directory.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
module mldsasigningsmall

go 1.27.0

require (
	github.com/emmansun/gmsm v0.45.4
	github.com/tink-crypto/tink-go/v2 v2.9.0
)
