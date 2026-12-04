// Minimal rustls server and client (aws-lc-rs provider) for the TLS 1.3 key-exchange tests: the hybrid groups
// (as in ../../hybrid/rustls_tls) plus the pure ML-KEM groups MLKEM768 and MLKEM1024.
// 127.0.0.1 only. Usage:
//   rustls_tls server 127.0.0.1:4437 cert.pem key.pem X25519MLKEM768,SecP256r1MLKEM768,X25519,P256,P384
//   rustls_tls client 127.0.0.1:5443 X25519MLKEM768
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self as prov, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

fn groups(s: &str) -> Vec<&'static dyn SupportedKxGroup> {
    s.split(',')
        .map(|n| match n.trim() {
            "X25519MLKEM768" => kx_group::X25519MLKEM768,
            "SecP256r1MLKEM768" => kx_group::SECP256R1MLKEM768,
            "MLKEM768" => kx_group::MLKEM768,
            "MLKEM1024" => kx_group::MLKEM1024,
            "X25519" => kx_group::X25519,
            "P256" => kx_group::SECP256R1,
            "P384" => kx_group::SECP384R1,
            other => panic!("unknown group {other}"),
        })
        .collect()
}

#[derive(Debug)]
struct NoVerification(Vec<SignatureScheme>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _e: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _s: &ServerName<'_>,
        _o: &[u8],
        _n: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = a[1].as_str();
    let addr = a[2].as_str();
    assert!(addr.starts_with("127.0.0.1:"), "127.0.0.1 only");
    let mut p = prov::default_provider();
    if mode == "server" {
        p.kx_groups = groups(&a[5]);
        let p = Arc::new(p);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&a[3])
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_file(&a[4]).unwrap();
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(p)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let ln = TcpListener::bind(addr).unwrap();
        eprintln!("rustls server on {addr}");
        for s in ln.incoming() {
            let mut s = match s {
                Ok(s) => s,
                Err(_) => continue,
            };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let mut c = rustls::ServerConnection::new(cfg).unwrap();
                let mut t = rustls::Stream::new(&mut c, &mut s);
                let mut buf = [0u8; 4096];
                match t.read(&mut buf) {
                    Ok(_) => {
                        let _ = t.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
                        t.conn.send_close_notify();
                        let _ = t.flush();
                    }
                    Err(e) => eprintln!("handshake: {e}"),
                }
            });
        }
    } else {
        p.kx_groups = groups(&a[3]);
        let schemes = p.signature_verification_algorithms.supported_schemes();
        let p = Arc::new(p);
        let cfg = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification(schemes)))
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        let mut t = rustls::Stream::new(&mut c, &mut s);
        match t.write_all(b"GET / HTTP/1.0\r\n\r\n") {
            Ok(_) => println!("CLIENT: data sent (handshake complete)"),
            Err(e) => {
                println!("CLIENT: error: {e}");
                std::process::exit(1)
            }
        }
    }
}
