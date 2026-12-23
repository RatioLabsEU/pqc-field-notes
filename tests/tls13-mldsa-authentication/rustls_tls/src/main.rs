// A copy of ../tls13-mlkem-key-exchange/pure/rustls_tls, changed for ML-DSA authentication.
// Minimal rustls server and client (aws-lc-rs provider) that DO verify: the client checks the server chain against
// the roots and the name localhost (WebPkiServerVerifier); the server requires a client certificate
// (WebPkiClientVerifier). <sigalgs>: "all" (what the provider has) or a comma-separated list (mldsa44, mldsa65,
// mldsa87, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ed25519, rsa_pss_rsae_sha256) to limit what is offered or
// accepted. 127.0.0.1 only. Usage:
//   rustls_tls server 127.0.0.1:P cert.pem key.pem roots.pem <sigalgs>
//   rustls_tls client 127.0.0.1:P roots.pem <sigalgs>
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs as prov;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, SignatureScheme};

fn scheme(n: &str) -> SignatureScheme {
    match n.trim() {
        "mldsa44" => SignatureScheme::ML_DSA_44,
        "mldsa65" => SignatureScheme::ML_DSA_65,
        "mldsa87" => SignatureScheme::ML_DSA_87,
        "ecdsa_secp256r1_sha256" => SignatureScheme::ECDSA_NISTP256_SHA256,
        "ecdsa_secp384r1_sha384" => SignatureScheme::ECDSA_NISTP384_SHA384,
        "ed25519" => SignatureScheme::ED25519,
        "rsa_pss_rsae_sha256" => SignatureScheme::RSA_PSS_SHA256,
        other => panic!("unknown signature scheme {other}"),
    }
}

fn algorithms(list: &str) -> WebPkiSupportedAlgorithms {
    let base = prov::default_provider().signature_verification_algorithms;
    if list == "all" {
        return base;
    }
    let wanted: Vec<SignatureScheme> = list.split(',').map(scheme).collect();
    let mapping: Vec<_> = base.mapping.iter().filter(|(s, _)| wanted.contains(s)).cloned().collect();
    WebPkiSupportedAlgorithms { all: base.all, mapping: Box::leak(mapping.into_boxed_slice()) }
}

fn roots(path: &str) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(path).unwrap() {
        r.add(c.unwrap()).unwrap();
    }
    Arc::new(r)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = a[1].as_str();
    let addr = a[2].as_str();
    assert!(addr.starts_with("127.0.0.1:"), "127.0.0.1 only");
    let mut p = prov::default_provider();
    if mode == "server" {
        p.signature_verification_algorithms = algorithms(&a[6]);
        let p = Arc::new(p);
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&a[3]).unwrap().map(|c| c.unwrap()).collect();
        let key = PrivateKeyDer::from_pem_file(&a[4]).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(roots(&a[5]), p.clone()).build().unwrap();
        eprintln!("rustls server: signature schemes accepted from the client {:?}", verifier.supported_verify_schemes());
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(p)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let ln = TcpListener::bind(addr).unwrap();
        eprintln!("READY rustls server on {addr}");
        for s in ln.incoming() {
            let mut s = match s {
                Ok(s) => s,
                Err(_) => continue,
            };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let mut c = rustls::ServerConnection::new(cfg).unwrap();
                while c.is_handshaking() {
                    if let Err(e) = c.complete_io(&mut s) {
                        eprintln!("handshake: error: {e}");
                        return;
                    }
                }
                eprintln!("handshake complete; client certificates: {}", c.peer_certificates().map(|v| v.len()).unwrap_or(0));
                let mut t = rustls::Stream::new(&mut c, &mut s);
                let mut buf = [0u8; 4096];
                let _ = t.read(&mut buf);
                let _ = t.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
                t.conn.send_close_notify();
                let _ = t.flush();
            });
        }
    } else {
        p.signature_verification_algorithms = algorithms(&a[4]);
        let schemes = p.signature_verification_algorithms.supported_schemes();
        eprintln!("rustls client: signature schemes offered {:?}", schemes);
        let p = Arc::new(p);
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(&a[3]), p.clone()).build().unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        while c.is_handshaking() {
            if let Err(e) = c.complete_io(&mut s) {
                println!("CLIENT: error: {e}");
                std::process::exit(1)
            }
        }
        println!("CLIENT: handshake complete (server signature verified by rustls)");
        let mut t = rustls::Stream::new(&mut c, &mut s);
        let _ = t.write_all(b"GET / HTTP/1.0\r\n\r\n");
        let mut buf = [0u8; 256];
        if let Ok(n) = t.read(&mut buf) {
            println!("CLIENT: received {:?}", String::from_utf8_lossy(&buf[..n]));
        }
    }
}
