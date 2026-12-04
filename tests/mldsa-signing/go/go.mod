// Go programs of the ML-DSA signing test: Wycheproof signing vectors against the Go standard library (crypto/mldsa)
// and CIRCL, at the CIRCL commit pinned in ../../major-libraries/run.sh. languages.sh generates go.sum with
// "go mod tidy" in a copy of this directory.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
module mldsasigning

go 1.27.0

require github.com/cloudflare/circl v1.6.6-0.20261116231535-31be93db4772
