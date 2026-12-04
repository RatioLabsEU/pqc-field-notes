// SLH-DSA (FIPS 205): NIST ACVP vectors (keyGen, sigGen, sigVer) and our own edge cases against three Rust
// implementations, through their public interface.
//
// Usage:  slhdsa-rust <slh01|slh02|fips205|purecrypto> <file.txt>...
//   (files from common/acvp_to_text.py: keygen/<set>.txt, sign/<set>.txt, verify/<set>.txt, own/<set>.txt)
//
// Interfaces and return conventions, read in the code of each crate:
//   slh-dsa 0.1.0 and 0.2.0-rc.5 (RustCrypto, src/signing_key.rs and src/verifying_key.rs):
//     SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed) -> SigningKey  (public; "for KAT")
//     SigningKey::try_from(&[u8]) -> Result (checks the length; does not recompute the root)
//     try_sign_with_context(msg, ctx, opt_rand) -> Result<Signature, Error>; opt_rand None = deterministic
//       (opt_rand = PK.seed), Some(addrnd) = with the given randomness; Err if |ctx| > 255.
//     try_verify_with_context(msg, ctx, &Signature) -> Result<(), Error>: Ok(()) = valid.
//     Signature::try_from(&[u8]) and VerifyingKey::try_from(&[u8]) -> Err if the length is not the set's.
//     slh_sign_internal / slh_verify_internal: public but hidden from the documentation (#[doc(hidden)],
//       "Published for KAT validation purposes"). They are used for the "internal" groups, and the README says so.
//     No pre-hash interface (HashSLH-DSA): those vectors count as "no interface".
//   fips205 0.5.0 (integritychain, src/lib.rs and src/traits.rs):
//     KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed) -> (PublicKey, PrivateKey)
//     PrivateKey::try_from_bytes([u8; SK_LEN]) recomputes the root and returns Err("Corrupted key") if it differs.
//     try_sign_with_rng(rng, m, ctx, hedged) -> Result<[u8; SIG_LEN], &str>: hedged = false is deterministic;
//       with hedged = true the randomness (n bytes) is read from rng, so it is given an rng that returns addrnd.
//     try_hash_sign_with_rng(rng, PH(M), ctx, OID, hedged): the caller computes PH(M) and gives the DER OID
//       (fips205::pre_hash::*); here it is computed with the sha2 / sha3 crates.
//     verify(m, &[u8; SIG_LEN], ctx) -> bool and hash_verify(PH(M), &sig, ctx, OID) -> bool.
//     The signature and the public key are fixed-size arrays in the interface: a different length cannot even be
//     passed (it is counted as a rejection "by the type").
//     sign_internal / verify_internal only exist with the "acvp-internal" feature (off by default, marked
//     #[deprecated] and #[doc(hidden)]): the "internal" groups count as "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use std::io::{BufRead, BufReader};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use sha2::Digest;

// ---------------------------------------------------------------------------------------------------------------
// Shared part: reading the vectors, counting and output (same format in every language of this directory).
// ---------------------------------------------------------------------------------------------------------------

/// Result of a library operation: Ok, rejection (with the reason) or "no interface" (with the category).
pub enum R<T> {
    Ok(T),
    Err(String),
    NoInterface(String),
}

pub trait Lib {
    fn name(&self) -> String;
    fn keygen(&self, j: &str, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> R<(Vec<u8>, Vec<u8>)>;
    /// addrnd: None = deterministic; Some(x) = with the randomness x.
    #[allow(clippy::too_many_arguments)]
    fn sign(&self, j: &str, itf: &str, ph: &str, h: &str, sk: &[u8], msg: &[u8], ctx: &[u8], addrnd: Option<&[u8]>) -> R<Vec<u8>>;
    #[allow(clippy::too_many_arguments)]
    fn verify(&self, j: &str, itf: &str, ph: &str, h: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool>;
}

/// A panic in the library counts as a rejection and is reported with the word PANIC.
fn guarded<T>(f: impl FnOnce() -> R<T>) -> R<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(e) => {
            let m = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
            R::Err(format!("PANIC: {}", m.unwrap_or_default()))
        }
    }
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hexadecimal")
}

#[derive(Default)]
struct Count {
    n: u32,
    pass: u32,
    valid_rejected: u32,
    invalid_accepted: u32,
    different: u32,
    not_verifying: u32,
    no_interface: u32,
}

fn run(lib: &dyn Lib, file: &str) {
    let f = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(_) => {
            println!("could not open {file}");
            return;
        }
    };
    let t0 = Instant::now();
    let name = lib.name();
    let mut c = Count::default();
    let (mut mode, mut pset) = (String::new(), String::new());
    let mut fingerprints: Vec<String> = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line.unwrap();
        let x: Vec<&str> = line.split('|').collect();
        if x.len() < 9 {
            continue;
        }
        let own = x[1].starts_with('P');
        mode = match (x[0], own) {
            ("K", _) => "keyGen",
            (_, true) => "own",
            ("G", _) => "sigGen",
            _ => "sigVer",
        }
        .to_string();
        pset = x[2].to_string();
        let tc = x[1];
        c.n += 1;
        let note = |kind: &str, com: &str, extra: &str| {
            println!("  {kind} [{name} · {mode}] tcId={tc} {com}{}{extra}", if extra.is_empty() { "" } else { " — " });
        };
        match x[0] {
            "K" => {
                let (sk_exp, pk_exp, com) = (h(x[6]), h(x[7]), x[8]);
                match guarded(|| lib.keygen(x[2], &h(x[3]), &h(x[4]), &h(x[5]))) {
                    R::NoInterface(cat) => {
                        c.no_interface += 1;
                        println!("  no interface [{name} · {mode}] {cat}");
                    }
                    R::Err(e) => {
                        c.valid_rejected += 1;
                        note("valid rejected", com, &e);
                    }
                    R::Ok((sk, pk)) => {
                        if sk == sk_exp && pk == pk_exp {
                            c.pass += 1
                        } else {
                            c.different += 1;
                            note("KEY DIFFERS", com, "");
                        }
                    }
                }
            }
            "G" => {
                // G|tcId|set|interface|prehash|hashAlg|det|expected|sk|pk|addrnd|msg|ctx|sig|comment
                let (itf, ph, ha, det, exp) = (x[3], x[4], x[5], x[6] == "1", x[7] == "1");
                let (sk, pk, ad, msg, ctx, sig, com) = (h(x[8]), h(x[9]), h(x[10]), h(x[11]), h(x[12]), h(x[13]), x[14]);
                let a = if det { None } else { Some(ad.as_slice()) };
                match guarded(|| lib.sign(x[2], itf, ph, ha, &sk, &msg, &ctx, a)) {
                    R::NoInterface(cat) => {
                        c.no_interface += 1;
                        println!("  no interface [{name} · {mode}] {cat}");
                    }
                    R::Err(e) => {
                        if exp {
                            c.valid_rejected += 1;
                            note("valid rejected", com, &e);
                        } else {
                            c.pass += 1
                        }
                    }
                    R::Ok(s) => {
                        if !exp {
                            c.invalid_accepted += 1;
                            let same = if s == sig { "the signature is the one for (empty ctx, C‖M)" } else { "signature differs from the one for (empty ctx, C‖M)" };
                            note("INVALID ACCEPTED", com, same);
                        } else if !sig.is_empty() {
                            if s == sig {
                                c.pass += 1
                            } else {
                                c.different += 1;
                                note("SIGNATURE DIFFERS", com, "");
                            }
                        } else {
                            // own case without a reference signature: the signature produced must verify
                            match guarded(|| lib.verify(x[2], itf, ph, ha, &pk, &msg, &ctx, &s)) {
                                R::Ok(true) => {
                                    c.pass += 1;
                                    let d = sha2::Sha256::digest(&s);
                                    fingerprints.push(format!("{}={}", tc, hex::encode(&d[..8])));
                                }
                                R::Ok(false) => {
                                    c.not_verifying += 1;
                                    note("SIGNATURE DOES NOT VERIFY", com, "")
                                }
                                R::Err(e) | R::NoInterface(e) => {
                                    c.not_verifying += 1;
                                    note("SIGNATURE DOES NOT VERIFY", com, &e)
                                }
                            }
                        }
                    }
                }
            }
            "V" => {
                // V|tcId|set|interface|prehash|hashAlg|expected|pk|msg|ctx|sig|comment
                let (itf, ph, ha, exp) = (x[3], x[4], x[5], x[6] == "1");
                let (pk, msg, ctx, sig, com) = (h(x[7]), h(x[8]), h(x[9]), h(x[10]), x[11]);
                match guarded(|| lib.verify(x[2], itf, ph, ha, &pk, &msg, &ctx, &sig)) {
                    R::NoInterface(cat) => {
                        c.no_interface += 1;
                        println!("  no interface [{name} · {mode}] {cat}");
                    }
                    R::Err(e) => {
                        if exp {
                            c.valid_rejected += 1;
                            note("valid rejected", com, &e);
                        } else {
                            c.pass += 1
                        }
                    }
                    R::Ok(b) => {
                        if b == exp {
                            c.pass += 1
                        } else if exp {
                            c.valid_rejected += 1;
                            note("valid rejected", com, "");
                        } else {
                            c.invalid_accepted += 1;
                            note("INVALID ACCEPTED", com, "");
                        }
                    }
                }
            }
            _ => {}
        }
    }
    println!(
        "{name} · {mode} · {pset}: {} vectors | pass {} | valid rejected {} | INVALID ACCEPTED {} | different {} | signatures not verifying {} | no interface {} | {:.1} s",
        c.n, c.pass, c.valid_rejected, c.invalid_accepted, c.different, c.not_verifying, c.no_interface, t0.elapsed().as_secs_f64()
    );
    if !fingerprints.is_empty() {
        println!("# fingerprints {name} {pset}: {}", fingerprints.join(" "));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// RustCrypto slh-dsa: both versions have the same shape; a macro generates the adapter for each.
// per_set! picks the type of the parameter set (the names are resolved in the module where it is expanded).
// ---------------------------------------------------------------------------------------------------------------
macro_rules! per_set {
    ($j:expr, $f:ident ( $($arg:expr),* )) => {
        match $j {
            "SLH-DSA-SHA2-128s" => $f::<Sha2_128s>($($arg),*),
            "SLH-DSA-SHA2-128f" => $f::<Sha2_128f>($($arg),*),
            "SLH-DSA-SHA2-192s" => $f::<Sha2_192s>($($arg),*),
            "SLH-DSA-SHA2-192f" => $f::<Sha2_192f>($($arg),*),
            "SLH-DSA-SHA2-256s" => $f::<Sha2_256s>($($arg),*),
            "SLH-DSA-SHA2-256f" => $f::<Sha2_256f>($($arg),*),
            "SLH-DSA-SHAKE-128s" => $f::<Shake128s>($($arg),*),
            "SLH-DSA-SHAKE-128f" => $f::<Shake128f>($($arg),*),
            "SLH-DSA-SHAKE-192s" => $f::<Shake192s>($($arg),*),
            "SLH-DSA-SHAKE-192f" => $f::<Shake192f>($($arg),*),
            "SLH-DSA-SHAKE-256s" => $f::<Shake256s>($($arg),*),
            "SLH-DSA-SHAKE-256f" => $f::<Shake256f>($($arg),*),
            _ => R::NoInterface(format!("parameter set {}", $j)),
        }
    };
}

macro_rules! rustcrypto_adapter {
    ($module:ident, $krate:ident, $label:expr, $internal_sign:expr, $internal_verify:expr) => {
        mod $module {
            use super::R;
            pub use $krate::{ParameterSet, Signature, SigningKey, VerifyingKey};
            pub use $krate::{Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s};
            pub use $krate::{Shake128f, Shake128s, Shake192f, Shake192s, Shake256f, Shake256s};

            fn keygen<P: ParameterSet>(a: &[u8], b: &[u8], c: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
                let sk = SigningKey::<P>::slh_keygen_internal(a, b, c);
                let vk: &VerifyingKey<P> = sk.as_ref();
                R::Ok((sk.to_bytes().to_vec(), vk.to_bytes().to_vec()))
            }
            fn sign<P: ParameterSet>(itf: &str, sk: &[u8], msg: &[u8], ctx: &[u8], a: Option<&[u8]>) -> R<Vec<u8>> {
                let k = match SigningKey::<P>::try_from(sk) {
                    Ok(k) => k,
                    Err(_) => return R::Err("private key rejected".into()),
                };
                if itf == "internal" {
                    let f: fn(&SigningKey<P>, &[u8], Option<&[u8]>) -> Signature<P> = $internal_sign;
                    return R::Ok(f(&k, msg, a).to_bytes().to_vec());
                }
                match k.try_sign_with_context(msg, ctx, a) {
                    Ok(s) => R::Ok(s.to_bytes().to_vec()),
                    Err(e) => R::Err(format!("signing error: {e}")),
                }
            }
            fn verify<P: ParameterSet>(itf: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool> {
                let k = match VerifyingKey::<P>::try_from(pk) {
                    Ok(k) => k,
                    Err(_) => return R::Err("public key rejected on import".into()),
                };
                let s = match Signature::<P>::try_from(sig) {
                    Ok(s) => s,
                    Err(_) => return R::Err("signature rejected on decoding".into()),
                };
                if itf == "internal" {
                    let f: fn(&VerifyingKey<P>, &[u8], &Signature<P>) -> bool = $internal_verify;
                    return R::Ok(f(&k, msg, &s));
                }
                R::Ok(k.try_verify_with_context(msg, ctx, &s).is_ok())
            }
            pub struct L;
            impl super::Lib for L {
                fn name(&self) -> String {
                    $label.into()
                }
                fn keygen(&self, j: &str, a: &[u8], b: &[u8], c: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
                    per_set!(j, keygen(a, b, c))
                }
                fn sign(&self, j: &str, itf: &str, ph: &str, h: &str, sk: &[u8], msg: &[u8], ctx: &[u8], a: Option<&[u8]>) -> R<Vec<u8>> {
                    if ph == "preHash" {
                        return R::NoInterface(format!("pre-hash {h}"));
                    }
                    per_set!(j, sign(itf, sk, msg, ctx, a))
                }
                fn verify(&self, j: &str, itf: &str, ph: &str, h: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool> {
                    if ph == "preHash" {
                        return R::NoInterface(format!("pre-hash {h}"));
                    }
                    per_set!(j, verify(itf, pk, msg, ctx, sig))
                }
            }
        }
    };
}

// 0.1.0: slh_sign_internal(&[u8], Option<&[u8]>), slh_verify_internal(&[u8], &Signature) -> Result<(), Error>
rustcrypto_adapter!(
    rc01,
    slh01,
    "slh-dsa 0.1.0",
    |k, m, a| k.slh_sign_internal(m, a),
    |k, m, s| k.slh_verify_internal(m, s).is_ok()
);
// 0.2.0-rc.5: the internal message is passed in pieces (&[&[u8]])
rustcrypto_adapter!(
    rc02,
    slh02,
    "slh-dsa 0.2.0-rc.5",
    |k, m, a| k.slh_sign_internal(&[m], a),
    |k, m, s| k.slh_verify_internal(&[m], s).is_ok()
);

// ---------------------------------------------------------------------------------------------------------------
// fips205 0.5.0
// ---------------------------------------------------------------------------------------------------------------
mod f205 {
    use super::R;
    use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
    use rand_core::{CryptoRng, RngCore};
    use sha2::Digest;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    /// "Generator" that returns exactly addrnd (the vector's randomness) and nothing else.
    pub struct Fixed(pub Vec<u8>, pub usize);
    impl RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            self.try_fill_bytes(out).expect("fixed randomness exhausted")
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
            if self.1 + out.len() > self.0.len() {
                return Err(rand_core::Error::new("fixed randomness exhausted"));
            }
            out.copy_from_slice(&self.0[self.1..self.1 + out.len()]);
            self.1 += out.len();
            Ok(())
        }
    }
    impl CryptoRng for Fixed {}

    /// PH(M) and DER OID for HashSLH-DSA (FIPS 205, section 10.2.2). SHAKE128 gives 32 bytes and SHAKE256 64.
    fn pre_hash(h: &str, m: &[u8]) -> Option<(Vec<u8>, &'static [u8])> {
        use fips205::pre_hash as o;
        fn xof<X: Default + Update + ExtendableOutput>(m: &[u8], n: usize) -> Vec<u8> {
            let mut x = X::default();
            x.update(m);
            let mut out = vec![0u8; n];
            x.finalize_xof().read(&mut out);
            out
        }
        Some(match h {
            "SHA2-224" => (sha2::Sha224::digest(m).to_vec(), &o::SHA2_224[..]),
            "SHA2-256" => (sha2::Sha256::digest(m).to_vec(), &o::SHA2_256[..]),
            "SHA2-384" => (sha2::Sha384::digest(m).to_vec(), &o::SHA2_384[..]),
            "SHA2-512" => (sha2::Sha512::digest(m).to_vec(), &o::SHA2_512[..]),
            "SHA2-512/224" => (sha2::Sha512_224::digest(m).to_vec(), &o::SHA2_512_224[..]),
            "SHA2-512/256" => (sha2::Sha512_256::digest(m).to_vec(), &o::SHA2_512_256[..]),
            "SHA3-224" => (sha3::Sha3_224::digest(m).to_vec(), &o::SHA3_224[..]),
            "SHA3-256" => (sha3::Sha3_256::digest(m).to_vec(), &o::SHA3_256[..]),
            "SHA3-384" => (sha3::Sha3_384::digest(m).to_vec(), &o::SHA3_384[..]),
            "SHA3-512" => (sha3::Sha3_512::digest(m).to_vec(), &o::SHA3_512[..]),
            "SHAKE-128" => (xof::<sha3::Shake128>(m, 32), &o::SHAKE_128[..]),
            "SHAKE-256" => (xof::<sha3::Shake256>(m, 64), &o::SHAKE_256[..]),
            _ => return None,
        })
    }

    macro_rules! param_sets {
        ($($name:literal => $m:ident),*) => {
            fn keygen(j: &str, a: &[u8], b: &[u8], c: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
                match j {
                    $($name => {
                        use fips205::$m as m;
                        let (Ok(a), Ok(b), Ok(c)) = (<[u8; m::N]>::try_from(a), <[u8; m::N]>::try_from(b), <[u8; m::N]>::try_from(c))
                            else { return R::Err("seed of wrong length".into()) };
                        let (pk, sk) = m::KG::keygen_from_seed(&a, &b, &c);
                        R::Ok((sk.into_bytes().to_vec(), pk.into_bytes().to_vec()))
                    })*
                    _ => R::NoInterface(format!("parameter set {j}")),
                }
            }
            #[allow(clippy::too_many_arguments)]
            fn sign(j: &str, itf: &str, ph: &str, h: &str, sk: &[u8], msg: &[u8], ctx: &[u8], a: Option<&[u8]>) -> R<Vec<u8>> {
                match j {
                    $($name => {
                        use fips205::$m as m;
                        if itf == "internal" { return R::NoInterface("internal (only with the acvp-internal feature)".into()); }
                        let Ok(arr) = <[u8; m::SK_LEN]>::try_from(sk) else { return R::Err("private key of wrong length".into()) };
                        let k = match m::PrivateKey::try_from_bytes(arr) { Ok(k) => k, Err(e) => return R::Err(format!("private key rejected: {e}")) };
                        let mut rng = Fixed(a.map(|x| x.to_vec()).unwrap_or_default(), 0);
                        let hedged = a.is_some();
                        let r = if ph == "preHash" {
                            let Some((d, oid)) = pre_hash(h, msg) else { return R::NoInterface(format!("pre-hash {h}")) };
                            k.try_hash_sign_with_rng(&mut rng, &d, ctx, oid, hedged)
                        } else {
                            k.try_sign_with_rng(&mut rng, msg, ctx, hedged)
                        };
                        match r { Ok(s) => R::Ok(s.to_vec()), Err(e) => R::Err(format!("signing error: {e}")) }
                    })*
                    _ => R::NoInterface(format!("parameter set {j}")),
                }
            }
            #[allow(clippy::too_many_arguments)]
            fn verify(j: &str, itf: &str, ph: &str, h: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool> {
                match j {
                    $($name => {
                        use fips205::$m as m;
                        if itf == "internal" { return R::NoInterface("internal (only with the acvp-internal feature)".into()); }
                        let Ok(pa) = <[u8; m::PK_LEN]>::try_from(pk) else { return R::Err("public key of wrong length (the interface type does not take it)".into()) };
                        let Ok(sa) = <[u8; m::SIG_LEN]>::try_from(sig) else { return R::Err("signature of wrong length (the interface type does not take it)".into()) };
                        let k = match m::PublicKey::try_from_bytes(pa) { Ok(k) => k, Err(e) => return R::Err(format!("public key rejected: {e}")) };
                        if ph == "preHash" {
                            let Some((d, oid)) = pre_hash(h, msg) else { return R::NoInterface(format!("pre-hash {h}")) };
                            R::Ok(k.hash_verify(&d, &sa, ctx, oid))
                        } else {
                            R::Ok(k.verify(msg, &sa, ctx))
                        }
                    })*
                    _ => R::NoInterface(format!("parameter set {j}")),
                }
            }
        };
    }
    param_sets!(
        "SLH-DSA-SHA2-128s" => slh_dsa_sha2_128s, "SLH-DSA-SHA2-128f" => slh_dsa_sha2_128f,
        "SLH-DSA-SHA2-192s" => slh_dsa_sha2_192s, "SLH-DSA-SHA2-192f" => slh_dsa_sha2_192f,
        "SLH-DSA-SHA2-256s" => slh_dsa_sha2_256s, "SLH-DSA-SHA2-256f" => slh_dsa_sha2_256f,
        "SLH-DSA-SHAKE-128s" => slh_dsa_shake_128s, "SLH-DSA-SHAKE-128f" => slh_dsa_shake_128f,
        "SLH-DSA-SHAKE-192s" => slh_dsa_shake_192s, "SLH-DSA-SHAKE-192f" => slh_dsa_shake_192f,
        "SLH-DSA-SHAKE-256s" => slh_dsa_shake_256s, "SLH-DSA-SHAKE-256f" => slh_dsa_shake_256f
    );

    pub struct L;
    impl super::Lib for L {
        fn name(&self) -> String {
            "fips205 0.5.0".into()
        }
        fn keygen(&self, j: &str, a: &[u8], b: &[u8], c: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
            keygen(j, a, b, c)
        }
        fn sign(&self, j: &str, itf: &str, ph: &str, h: &str, sk: &[u8], msg: &[u8], ctx: &[u8], a: Option<&[u8]>) -> R<Vec<u8>> {
            sign(j, itf, ph, h, sk, msg, ctx, a)
        }
        fn verify(&self, j: &str, itf: &str, ph: &str, h: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool> {
            verify(j, itf, ph, h, pk, msg, ctx, sig)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// purecrypto 0.10.6 (KarpelesLab), slhdsa module (src/slhdsa/mod.rs):
//   PrivateKey::from_seeds(set, SK.seed, SK.prf, PK.seed) -> (PrivateKey, PublicKey)
//   PrivateKey::from_bytes(set, sk): checks the length and recomputes the root (Error::InvalidKey if it differs).
//   sign_deterministic(msg, ctx) -> Result<Vec<u8>, Error>; sign(rng, msg, ctx) reads n bytes from rng (its own trait
//     purecrypto::rng::RngCore) as opt_rand: it is given one that returns addrnd. Error::ContextTooLong if
//     |ctx| > 255.
//   PublicKey::from_bytes(set, pk) (InvalidKey if the length is not 2n); verify(signature, msg, ctx) -> bool (false
//     if |ctx| > 255 or the signature does not have the right length).
//   No public pre-hash or internal interface: "no interface".
// ---------------------------------------------------------------------------------------------------------------
mod pc {
    use super::R;
    use purecrypto::slhdsa::{ParamSet, PrivateKey, PublicKey};

    struct Fixed(Vec<u8>, usize);
    impl purecrypto::rng::RngCore for Fixed {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            assert!(self.1 + out.len() <= self.0.len(), "fixed randomness exhausted");
            out.copy_from_slice(&self.0[self.1..self.1 + out.len()]);
            self.1 += out.len();
        }
    }

    fn param_set(j: &str) -> Option<ParamSet> {
        Some(match j {
            "SLH-DSA-SHA2-128s" => ParamSet::Sha2_128s,
            "SLH-DSA-SHA2-128f" => ParamSet::Sha2_128f,
            "SLH-DSA-SHA2-192s" => ParamSet::Sha2_192s,
            "SLH-DSA-SHA2-192f" => ParamSet::Sha2_192f,
            "SLH-DSA-SHA2-256s" => ParamSet::Sha2_256s,
            "SLH-DSA-SHA2-256f" => ParamSet::Sha2_256f,
            "SLH-DSA-SHAKE-128s" => ParamSet::Shake_128s,
            "SLH-DSA-SHAKE-128f" => ParamSet::Shake_128f,
            "SLH-DSA-SHAKE-192s" => ParamSet::Shake_192s,
            "SLH-DSA-SHAKE-192f" => ParamSet::Shake_192f,
            "SLH-DSA-SHAKE-256s" => ParamSet::Shake_256s,
            "SLH-DSA-SHAKE-256f" => ParamSet::Shake_256f,
            _ => return None,
        })
    }

    pub struct L;
    impl super::Lib for L {
        fn name(&self) -> String {
            "purecrypto 0.10.6".into()
        }
        fn keygen(&self, j: &str, a: &[u8], b: &[u8], c: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
            let Some(p) = param_set(j) else { return R::NoInterface(format!("parameter set {j}")) };
            let (sk, pk) = PrivateKey::from_seeds(p, a, b, c);
            R::Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        fn sign(&self, j: &str, itf: &str, ph: &str, h: &str, sk: &[u8], msg: &[u8], ctx: &[u8], a: Option<&[u8]>) -> R<Vec<u8>> {
            if itf == "internal" {
                return R::NoInterface("internal".into());
            }
            if ph == "preHash" {
                return R::NoInterface(format!("pre-hash {h}"));
            }
            let Some(p) = param_set(j) else { return R::NoInterface(format!("parameter set {j}")) };
            let k = match PrivateKey::from_bytes(p, sk) {
                Ok(k) => k,
                Err(e) => return R::Err(format!("private key rejected: {e:?}")),
            };
            let r = match a {
                None => k.sign_deterministic(msg, ctx),
                Some(x) => k.sign(&mut Fixed(x.to_vec(), 0), msg, ctx),
            };
            match r {
                Ok(s) => R::Ok(s),
                Err(e) => R::Err(format!("signing error: {e:?}")),
            }
        }
        fn verify(&self, j: &str, itf: &str, ph: &str, h: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> R<bool> {
            if itf == "internal" {
                return R::NoInterface("internal".into());
            }
            if ph == "preHash" {
                return R::NoInterface(format!("pre-hash {h}"));
            }
            let Some(p) = param_set(j) else { return R::NoInterface(format!("parameter set {j}")) };
            match PublicKey::from_bytes(p, pk) {
                Ok(k) => R::Ok(k.verify(sig, msg, ctx)),
                Err(e) => R::Err(format!("public key rejected on import: {e:?}")),
            }
        }
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {})); // panics are caught and reported in guarded()
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: slhdsa-rust <slh01|slh02|fips205|purecrypto> <file.txt>...");
        std::process::exit(2);
    }
    let lib: Box<dyn Lib> = match args[1].as_str() {
        "slh01" => Box::new(rc01::L),
        "slh02" => Box::new(rc02::L),
        "fips205" => Box::new(f205::L),
        "purecrypto" => Box::new(pc::L),
        o => {
            eprintln!("unknown library: {o}");
            std::process::exit(2);
        }
    };
    for f in &args[2..] {
        run(lib.as_ref(), f);
    }
}
