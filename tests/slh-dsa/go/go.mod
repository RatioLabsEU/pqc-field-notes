// Go test programs for SLH-DSA: NIST ACVP vectors and our own edge cases against CIRCL, gmsm and go-slh-dsa
// (Trail of Bits), plus the empty-message cross-check (cross/). Exact versions; go.sum has their checksums.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
module slhdsa-tests

go 1.27

require (
	github.com/cloudflare/circl v1.6.5
	github.com/emmansun/gmsm v0.45.4
	github.com/trailofbits/go-slh-dsa v0.1.0
)
