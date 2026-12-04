// Minimal program on russh 0.65.4 to act as the client or server under test.
//   russh_ssh client <port> <method>
//   russh_ssh server <port> <method> [<connections>]
// 127.0.0.1 only. Ed25519 host key generated at start-up. Prints "RESULT_RUSSH ..." per connection.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::*;
use russh::*;

struct Cli;
impl client::Handler for Cli {
    type Error = russh::Error;
    async fn check_server_key(&mut self, _k: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Clone)]
struct Srv;
impl server::Handler for Srv {
    type Error = russh::Error;
}

#[tokio::main]
async fn main() {
    env_logger::builder().filter_level(log::LevelFilter::Debug).init();
    let a: Vec<String> = std::env::args().collect();
    let (mode, port, method) = (a[1].as_str(), a[2].parse::<u16>().unwrap(), a[3].as_str());
    let count: usize = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(1);
    let kex = vec![kex::Name::try_from(method).expect("method that russh does not know")];
    if mode == "client" {
        let config = client::Config {
            inactivity_timeout: Some(Duration::from_secs(15)),
            preferred: Preferred { kex: Cow::Owned(kex), ..Default::default() },
            ..Default::default()
        };
        match client::connect(Arc::new(config), ("127.0.0.1", port), Cli).await {
            Err(e) => println!("RESULT_RUSSH client: error in connect: {e:?}"),
            Ok(mut h) => {
                let r = h.authenticate_password("nobody", "x").await;
                println!("RESULT_RUSSH client: connect succeeded; authentication: {r:?}");
            }
        }
    } else {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let config = Arc::new(server::Config {
            keys: vec![key],
            preferred: Preferred { kex: Cow::Owned(kex), ..Default::default() },
            inactivity_timeout: Some(Duration::from_secs(20)),
            auth_rejection_time: Duration::from_secs(0),
            ..Default::default()
        });
        let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        println!("READY");
        for i in 0..count {
            let (s, _) = l.accept().await.unwrap();
            let r = match server::run_stream(config.clone(), s, Srv).await {
                Ok(session) => session.await,
                Err(e) => Err(e),
            };
            println!("RESULT_RUSSH server: connection {}: {r:?}", i + 1);
        }
    }
}
