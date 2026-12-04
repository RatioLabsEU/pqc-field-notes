// Groups for older rustls 0.23 releases: the only hybrid is X25519MLKEM768.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
fn group(n: &str) -> &'static dyn SupportedKxGroup {
    match n {
        "X25519MLKEM768" => kx_group::X25519MLKEM768,
        "X25519" => kx_group::X25519,
        "P256" => kx_group::SECP256R1,
        "P384" => kx_group::SECP384R1,
        other => panic!("unknown group {other}"),
    }
}
