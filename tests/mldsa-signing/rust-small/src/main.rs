//! Wycheproof ML-DSA signing vectors against `cryptoxide` 0.6.7, `purecrypto` 0.10.6 and `macula-mldsa` 0.3.0
//! (crates.io), through their public interface.
//!
//! Usage:  sign-rust-small <sign_NN.txt> <44|65|87> <cryptoxide|purecrypto|macula|macula-internal> <msg|mu>
//!
//! Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result
//! (statuses: sig, random, error, nointerface; a panic counts as an error with the word PANIC).
//!
//! cryptoxide 0.6.7 (src/mldsa/mod.rs):
//!   - keypairNN(&[u8; 32]) and SigningKeyNN::from_bytes([u8; LEN]) -> Result (checks the range of s1 and s2).
//!   - sign(message, context, &rnd): the rnd is always passed, so everything can be compared byte for byte.
//!   - No external mu: the "Internal" vectors are "no interface".
//! purecrypto 0.10.6 (src/mldsa/mod.rs):
//!   - MlDsaNNPrivateKey::from_seed(&[u8; 32]) and from_bytes(&[u8]) -> Result (length, and range of s1 and s2).
//!   - sign_deterministic(message, context) and sign(&mut rng, message, context): the rng is any
//!     purecrypto::rng::RngCore; here one that delivers the vector's rnd ("fixed-rng"), so the "Randomized" vector is
//!     compared byte for byte.
//!   - No external mu (the hazmat module only has separate pieces): "Internal" is "no interface".
//! macula-mldsa 0.3.0 (src/lib.rs, src/internal.rs):
//!   - Public interface: sign(p, PrivateKey::Seed(&[u8; 32]) | PrivateKey::Expanded(&[u8]), message, context), always
//!     with system randomness: "random" signatures, which classify.py can only verify. No external mu.
//!   - "macula-internal": internal::sign_message(p, key, message, context, &rnd) and internal::sign_mu(..., &mu, &rnd),
//!     visible only with the "internal" feature, which the crate documents as "FOR TESTING ONLY". It is run
//!     separately, under another name, only to compare byte for byte what the public interface signs at random.
//!
//! Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

use std::panic::{AssertUnwindSafe, catch_unwind};

use cryptoxide::mldsa as cx;
use macula_mldsa as mac;
use purecrypto::mldsa as pc;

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
    Random(Vec<u8>, String),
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

fn via(v: &V) -> &'static str {
    if v.kind == "seed" { "seed" } else { "expanded" }
}

// ---------------------------------------------------------------------------------------------------------------
macro_rules! cryptoxide {
    ($keypair:ident, $sk:ident) => {
        |v: &V, _mode: &str| -> R {
            let Some(msg) = &v.msg else { return R::NoInterface("cryptoxide does not sign with external μ".into()) };
            let sk = if v.kind == "seed" {
                let Ok(seed) = <[u8; 32]>::try_from(v.key.as_slice()) else {
                    return R::Error(format!("seed of {} bytes: keypair only takes [u8; 32]", v.key.len()), via(v).into());
                };
                cx::$keypair(&seed).1
            } else {
                let Ok(b) = <[u8; cx::$sk::LENGTH]>::try_from(v.key.as_slice()) else {
                    return R::Error(format!("expanded key of {} bytes: the type does not take it", v.key.len()), via(v).into());
                };
                match cx::$sk::from_bytes(b) {
                    Ok(k) => k,
                    Err(e) => return R::Error(format!("from_bytes: {e:?}"), via(v).into()),
                }
            };
            let ctx: &[u8] = v.ctx.as_deref().unwrap_or(&[]);
            match sk.sign(msg, ctx, &rnd_or_zero(v)) {
                Ok(s) => R::Sig(s.bytes().to_vec(), via(v).into()),
                Err(e) => R::Error(format!("{e:?}"), via(v).into()),
            }
        }
    };
}

// ---------------------------------------------------------------------------------------------------------------
/// Generator that delivers the vector's rnd (for purecrypto::mldsa::...::sign, which asks for an RngCore).
struct Fixed([u8; 32], usize);
impl purecrypto::rng::RngCore for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(dest.len() == 32 && self.1 == 0, "unexpected request for randomness: {} bytes", dest.len());
        self.1 += 1;
        dest.copy_from_slice(&self.0);
    }
}

macro_rules! purecrypto {
    ($sk:ident) => {
        |v: &V, _mode: &str| -> R {
            let Some(msg) = &v.msg else { return R::NoInterface("purecrypto does not sign with external μ".into()) };
            let sk = if v.kind == "seed" {
                let Ok(seed) = <[u8; 32]>::try_from(v.key.as_slice()) else {
                    return R::Error(format!("seed of {} bytes: from_seed only takes [u8; 32]", v.key.len()), via(v).into());
                };
                pc::$sk::from_seed(&seed).0
            } else {
                match pc::$sk::from_bytes(&v.key) {
                    Ok(k) => k,
                    Err(e) => return R::Error(format!("from_bytes: {e:?}"), via(v).into()),
                }
            };
            let ctx: &[u8] = v.ctx.as_deref().unwrap_or(&[]);
            let (r, how) = if v.rnd.is_some() {
                (sk.sign(&mut Fixed(rnd_or_zero(v), 0), msg, ctx), format!("{}+fixed-rng", via(v)))
            } else {
                (sk.sign_deterministic(msg, ctx), via(v).to_string())
            };
            match r {
                Ok(s) => R::Sig(s.to_vec(), how),
                Err(e) => R::Error(format!("{e:?}"), how),
            }
        }
    };
}

// ---------------------------------------------------------------------------------------------------------------
fn macula(p: mac::ParameterSet, v: &V, mode: &str, internal: bool) -> R {
    let seed;
    let sk = if v.kind == "seed" {
        let Ok(s) = <[u8; 32]>::try_from(v.key.as_slice()) else {
            return R::Error(format!("seed of {} bytes: PrivateKey::Seed only takes &[u8; 32]", v.key.len()), via(v).into());
        };
        seed = s;
        mac::PrivateKey::Seed(&seed)
    } else {
        mac::PrivateKey::Expanded(&v.key)
    };
    let ctx: &[u8] = v.ctx.as_deref().unwrap_or(&[]);
    if !internal {
        let Some(msg) = &v.msg else { return R::NoInterface("macula does not sign with external μ through its public interface".into()) };
        return match mac::sign(p, sk, msg, ctx) {
            Ok(s) => R::Random(s, via(v).into()),
            Err(e) => R::Error(format!("{e:?}"), via(v).into()),
        };
    }
    let rnd = rnd_or_zero(v);
    if v.msg.is_none() || (mode == "mu" && v.mu.is_some()) {
        let Ok(mu) = <[u8; 64]>::try_from(v.mu.as_deref().unwrap_or(&[])) else {
            return R::Error("mu is not 64 bytes long".into(), format!("{}+internal-mu", via(v)));
        };
        return match mac::internal::sign_mu(p, sk, &mu, &rnd) {
            Ok(s) => R::Sig(s, format!("{}+internal-mu", via(v))),
            Err(e) => R::Error(format!("{e:?}"), format!("{}+internal-mu", via(v))),
        };
    }
    match mac::internal::sign_message(p, sk, v.msg.as_ref().unwrap(), ctx, &rnd) {
        Ok(s) => R::Sig(s, format!("{}+internal", via(v))),
        Err(e) => R::Error(format!("{e:?}"), format!("{}+internal", via(v))),
    }
}

type F<'a> = &'a dyn Fn(&V, &str) -> R;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let a: Vec<String> = std::env::args().collect();
    let (file, set, lib, mode) = (&a[1], a[2].as_str(), a[3].as_str(), a[4].as_str());
    let p = match set {
        "44" => mac::ML_DSA_44,
        "65" => mac::ML_DSA_65,
        "87" => mac::ML_DSA_87,
        _ => panic!("unknown parameter set"),
    };
    let mac_pub = |v: &V, m: &str| macula(p, v, m, false);
    let mac_int = |v: &V, m: &str| macula(p, v, m, true);
    let f: F = match (lib, set) {
        ("cryptoxide", "44") => &cryptoxide!(keypair44, SigningKey44),
        ("cryptoxide", "65") => &cryptoxide!(keypair65, SigningKey65),
        ("cryptoxide", "87") => &cryptoxide!(keypair87, SigningKey87),
        ("purecrypto", "44") => &purecrypto!(MlDsa44PrivateKey),
        ("purecrypto", "65") => &purecrypto!(MlDsa65PrivateKey),
        ("purecrypto", "87") => &purecrypto!(MlDsa87PrivateKey),
        ("macula", _) => &mac_pub,
        ("macula-internal", _) => &mac_int,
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
            R::Random(s, via) => println!("{}|random|{}|{}", v.tc, to_hex(&s), via),
            R::Error(m, via) => println!("{}|error|{}|{}", v.tc, clean(&m), via),
            R::NoInterface(m) => println!("{}|nointerface|{}|", v.tc, clean(&m)),
        }
    }
}
