//! Wycheproof ML-DSA signing vectors against RustCrypto `ml-dsa` and libcrux `libcrux-ml-dsa` (automatic, portable
//! and AVX2 paths), through their public interface only.
//!
//! Usage:  sign-rust <sign_NN.txt> <44|65|87> <rustcrypto|libcrux-auto|libcrux-portable|libcrux-avx2> <msg|mu>
//!
//! Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result
//! (statuses: sig, random, error, nointerface; a panic counts as an error with the word PANIC).
//!
//! RustCrypto ml-dsa (commit 8d3230a, version 0.1.2):
//!   - SigningKey::from_seed(&Seed): 32-byte seed (Seed = Array<u8, U32>: another length does not fit the type).
//!   - ExpandedSigningKey::from_expanded(&ExpandedSigningKeyBytes): expanded key. Public but marked "deprecated" and
//!     documented as "does not validate expanded signing keys and can potentially panic".
//!   - sign_deterministic(M, ctx), sign_mu_deterministic(&mu) and sign_internal(&[M'...], &rnd) (public, "reflects
//!     ML-DSA.Sign_internal"): the "Randomized" vector is signed with this one and its rnd, building
//!     M' = 0 || |ctx| || ctx || M.
//! libcrux-ml-dsa (commit 2433086, version 0.0.12):
//!   - generate_key_pair(seed [u8; 32]) and MLDSASigningKey::new([u8; N]) (expanded key, nothing else).
//!   - sign(sk, M, ctx, rnd): the rnd is always passed, so everything can be compared byte for byte.
//!   - No signing with external mu in the public interface (sign_internal exists only with the "acvp" feature and
//!     takes M', not mu): the "Internal" vectors are "no interface".
//!
//! Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

use std::panic::{AssertUnwindSafe, catch_unwind};

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn field(s: &str) -> Option<Vec<u8>> {
    if s == "-" { None } else { Some(hex(s)) }
}

struct V {
    tc: String,
    kind: String,
    key: Vec<u8>,
    msg: Option<Vec<u8>>,
    ctx: Option<Vec<u8>>,
    mu: Option<Vec<u8>>,
    rnd: Option<Vec<u8>>,
}

enum R {
    Sig(Vec<u8>, String),
    Error(String, String),
    NoInterface(String),
}

fn clean(s: &str) -> String {
    s.replace(['|', '\n', '\r'], " ").chars().take(160).collect()
}

fn rnd_or_zero(v: &V) -> [u8; 32] {
    let mut r = [0u8; 32];
    if let Some(x) = &v.rnd {
        r.copy_from_slice(x);
    }
    r
}

// ---------------------------------------------------------------------------------------------------------------
fn rustcrypto<P: MlDsaParams>(v: &V, mode: &str) -> R {
    let (ek, via) = if v.kind == "seed" {
        let Ok(seed) = ml_dsa::Seed::try_from(v.key.as_slice()) else {
            return R::Error(format!("seed of {} bytes: Seed only takes 32", v.key.len()), "seed".into());
        };
        (ml_dsa::SigningKey::<P>::from_seed(&seed).expanded_key().clone(), "seed")
    } else {
        let Ok(b) = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(v.key.as_slice()) else {
            return R::Error(format!("expanded key of {} bytes: the type does not take it", v.key.len()), "expanded".into());
        };
        #[allow(deprecated)]
        let ek = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&b);
        (ek, "expanded")
    };
    // External mu: the vectors without a message and, in mode "mu", every vector that carries mu except the one with
    // a chosen rnd (sign_mu_* takes no fixed rnd: that one is signed by message with sign_internal, below).
    if v.msg.is_none() || (mode == "mu" && v.mu.is_some() && v.rnd.is_none()) {
        let mu = hybrid_array::Array::<u8, hybrid_array::sizes::U64>::try_from(v.mu.as_ref().unwrap().as_slice()).unwrap();
        let s = ek.sign_mu_deterministic(&mu);
        return R::Sig(s.encode().to_vec(), format!("{via}+mu"));
    }
    let msg = v.msg.as_ref().unwrap();
    let ctx: &[u8] = v.ctx.as_deref().unwrap_or(&[]);
    if v.rnd.is_some() {
        let pre = [0u8, ctx.len() as u8];
        let s = ek.sign_internal(&[&pre, ctx, msg], &ml_dsa::B32::from(rnd_or_zero(v)));
        return R::Sig(s.encode().to_vec(), format!("{via}+sign_internal"));
    }
    match ek.sign_deterministic(msg, ctx) {
        Ok(s) => R::Sig(s.encode().to_vec(), via.into()),
        Err(e) => R::Error(format!("{e:?}"), via.into()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
macro_rules! libcrux {
    ($($m:ident)::+) => {
        |v: &V, _mode: &str| -> R {
            use libcrux_ml_dsa::$($m)::+ as m;
            let (sk, via) = if v.kind == "seed" {
                let Ok(seed) = <[u8; 32]>::try_from(v.key.as_slice()) else {
                    return R::Error(format!("seed of {} bytes: generate_key_pair only takes [u8; 32]", v.key.len()), "seed".into());
                };
                (m::generate_key_pair(seed).signing_key, "seed")
            } else {
                let Ok(a) = v.key.as_slice().try_into() else {
                    return R::Error(format!("expanded key of {} bytes: the type does not take it", v.key.len()), "expanded".into());
                };
                (libcrux_ml_dsa::MLDSASigningKey::new(a), "expanded")
            };
            let Some(msg) = &v.msg else {
                return R::NoInterface("libcrux does not sign with external μ through its public interface".into());
            };
            let ctx: &[u8] = v.ctx.as_deref().unwrap_or(&[]);
            match m::sign(&sk, msg, ctx, rnd_or_zero(v)) {
                Ok(s) => R::Sig(s.as_slice().to_vec(), via.into()),
                Err(e) => R::Error(format!("{e:?}"), via.into()),
            }
        }
    };
}

type F<'a> = &'a dyn Fn(&V, &str) -> R;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let a: Vec<String> = std::env::args().collect();
    let (file, set, lib, mode) = (&a[1], a[2].as_str(), a[3].as_str(), a[4].as_str());
    let f: F = match (lib, set) {
        ("rustcrypto", "44") => &rustcrypto::<MlDsa44>,
        ("rustcrypto", "65") => &rustcrypto::<MlDsa65>,
        ("rustcrypto", "87") => &rustcrypto::<MlDsa87>,
        ("libcrux-auto", "44") => &libcrux!(ml_dsa_44),
        ("libcrux-auto", "65") => &libcrux!(ml_dsa_65),
        ("libcrux-auto", "87") => &libcrux!(ml_dsa_87),
        ("libcrux-portable", "44") => &libcrux!(ml_dsa_44::portable),
        ("libcrux-portable", "65") => &libcrux!(ml_dsa_65::portable),
        ("libcrux-portable", "87") => &libcrux!(ml_dsa_87::portable),
        ("libcrux-avx2", "44") => &libcrux!(ml_dsa_44::avx2),
        ("libcrux-avx2", "65") => &libcrux!(ml_dsa_65::avx2),
        ("libcrux-avx2", "87") => &libcrux!(ml_dsa_87::avx2),
        _ => {
            eprintln!("unknown combination: {lib} {set}");
            std::process::exit(2)
        }
    };
    let text = std::fs::read_to_string(file).expect("vector file");
    for line in text.lines() {
        let c: Vec<&str> = line.splitn(13, '|').collect();
        if c.len() < 13 {
            continue;
        }
        let v = V {
            tc: c[0].into(),
            kind: c[2].into(),
            key: hex(c[3]),
            msg: field(c[6]),
            ctx: field(c[7]),
            mu: field(c[8]),
            rnd: field(c[9]),
        };
        let r = catch_unwind(AssertUnwindSafe(|| f(&v, mode))).unwrap_or_else(|e| {
            let m = e.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| e.downcast_ref::<String>().cloned());
            R::Error(format!("PANIC: {}", m.unwrap_or_default()), String::new())
        });
        match r {
            R::Sig(s, via) => println!("{}|sig|{}|{}", v.tc, to_hex(&s), via),
            R::Error(m, via) => println!("{}|error|{}|{}", v.tc, clean(&m), via),
            R::NoInterface(m) => println!("{}|nointerface|{}|", v.tc, clean(&m)),
        }
    }
}
