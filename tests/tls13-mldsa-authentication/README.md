# TLS 1.3 authentication with ML-DSA: defined cases

Tests how TLS 1.3 clients and servers handle ML-DSA authentication: the CertificateVerify signature (draft-ietf-tls-mldsa-06 §3.2, RFC 9846 §4.5.2, FIPS 204) and a few X.509 encodings of ML-DSA certificates (RFC 9881). A hand-written TLS 1.3 peer, `tls13_mldsa_peer.py`, plays the other side and sends a certificate and a CertificateVerify with one defined defect at a time. Each case comes with the response the standard requires, or with the note that the standard does not fix one. This is not fuzzing and not a search for crashes.

The ML-DSA verification itself is not repeated here with the Wycheproof vectors; only what TLS and X.509 add.

## Standards

| Document | Status (26 November 2026) |
|---|---|
| `draft-ietf-tls-mldsa-06` (11 September 2026) | Internet-Draft, intended status Informational, in the RFC Editor queue |
| RFC 9881 (October 2025) | Standards Track (ML-DSA in X.509) |
| RFC 9846 (July 2026) | Standards Track (revision of TLS 1.3) |
| FIPS 204 (13 August 2024) | Standard |

What the tests rely on:

- draft-ietf-tls-mldsa-06 §3.2: "the signature MUST be computed and verified as specified in Section 4.5.2 of [RFC9846], using Algorithm 2 (ML-DSA.Sign) and Algorithm 3 (ML-DSA.Verify) of [FIPS204] respectively. The context (ctx) parameter MUST be the empty string." A signature made with a non-empty context or with HashML-DSA does not verify with ML-DSA.Verify and an empty context.
- RFC 9846 §4.5.2: "The receiver of a CertificateVerify message MUST verify the signature field. [...] If the verification fails, the receiver MUST terminate the handshake with a "decrypt_error" alert."
- FIPS 204 §3.6.2: "If an implementation of ML-DSA can accept inputs for σ or pk of any other length, it shall return false whenever the lengths of either of these inputs differ from their lengths specified in this standard."
- The scheme names the ML-DSA level: a signature under `mldsa65` is verified with ML-DSA.Verify of ML-DSA-65 (draft §3.2 and Table 1), and a key of another level has another length, so by FIPS 204 §3.6.2 the verification "shall return false". A CertificateVerify whose scheme names another level than the key of the certificate must not be accepted. The strict reading gives `decrypt_error`; `illegal_parameter` (RFC 9846 §6, a semantically invalid message) is also defensible. `table.py` counts only acceptance as not conforming.
- RFC 9846 §4.5.1.2: if the receiver cannot build an acceptable chain and aborts, it "MUST abort the handshake with an appropriate certificate-related alert (by default, "unsupported_certificate"; see Section 6.2 for more information)". RFC 9846 does not list them; `table.py` counts `bad_certificate`, `unsupported_certificate`, `certificate_unknown`, `unknown_ca`, `certificate_expired`, `certificate_revoked` and `access_denied`.
- RFC 9846 §6.2: "The phrases "terminate the connection with an X alert" and "abort the handshake with an X alert" mean that the implementation MUST send alert X if it sends any alert." Closing without an alert therefore conforms; sending another alert does not.

Not fixed for the receiver, so recorded but not counted: a scheme the receiver did not offer in `signature_algorithms` (RFC 9846 §4.5.2 puts the MUST on the sender), parameters in the AlgorithmIdentifier (RFC 9881 §2: "The contents of the parameters component for each algorithm MUST be absent", an obligation on whoever encodes the certificate), and a keyUsage without `digitalSignature` (RFC 9846 §4.5.1.2, a MUST on the sender; RFC 9846 appendix F.10 notes that "many clients do not enforce this restriction").

Signature schemes (draft Table 1): `mldsa44(0x0904)`, `mldsa65(0x0905)`, `mldsa87(0x0906)`. Sizes (FIPS 204 Table 2): public key 1312 / 1952 / 2592 B, signature 2420 / 3309 / 4627 B.

## Cases

Each case is run twice (`REPS=2`) against each stack, as client and as server.

| Case | ML-DSA-44 / 65 / 87 | ECDSA P-256 control | Requires |
|---|---|---|---|
| `normal` | yes | yes | complete handshake |
| `sig_short`, `sig_long`, `sig_long16` (signature 1 B short, +`00`, +16 random bytes; the length of the signature vector is consistent) | yes | yes | `decrypt_error` |
| `ctx` (context "TLS 1.3, server CertificateVerify" or "TLS 1.3, client CertificateVerify") | yes | — | `decrypt_error` |
| `hash` (HashML-DSA with SHA-512) | yes | — | `decrypt_error` |
| scheme of another level (`--scheme`: `leaf44` as `mldsa65`, `leaf65` as `mldsa44`, `leaf87` as `mldsa65`, `leaf65` as `mldsa87`; the certificate and the signature are normal) | yes | `leafec` (P-256) as `ecdsa_secp384r1_sha384` | not accepted |
| scheme not offered (the stack under test limits its list to `mldsa65` and `ecdsa_secp256r1_sha256`; `leaf44` signs with `mldsa44`; control: `leaf65`) | where the list can be limited | — | not fixed |
| `_null_spki`, `_null_sig`, `_ku` certificates | yes | `_null_sig`, `_ku` | not fixed; if the stack aborts, a certificate-related alert |

Client side (`cli:<impl>`): the stack under test is the client and verifies the chain against the four roots and the name `localhost`. Server side (`srv:<impl>`): the stack under test requires a client certificate verified against the same roots; its own certificate is `leaf65`. The key exchange is always X25519 and the cipher suite TLS_AES_128_GCM_SHA256.

## Certificates

`tls13_mldsa_peer.py certs` builds them byte by byte (DER): per level, a self-signed root (`root44`, `root65`, `root87`) and a leaf (`leaf44`, `leaf65`, `leaf87`; CN and SAN `localhost`, IP 127.0.0.1, keyUsage `digitalSignature`, extendedKeyUsage server and client), and three altered leaves signed by the same root:

- `_null_spki`: `NULL` parameters in the AlgorithmIdentifier of the public key;
- `_null_sig`: `NULL` parameters in the AlgorithmIdentifier of the signature, outside and inside the TBS;
- `_ku`: keyUsage `nonRepudiation` only (valid under RFC 9881 §5, but not usable for TLS).

The same for ECDSA P-256 (`rootec`, `leafec`), without `_null_spki` (in EC the parameters are the curve). ML-DSA private keys are written in the three PKCS#8 forms of RFC 9881 §6 (seed: `leafNN.key.pem`; expanded: `.exp`; both: `.both`), and `build.sh certs` adds PKCS#12 files for NSS. `build.sh certs` also checks every leaf with `openssl verify`, shows the `NULL` with `openssl asn1parse`, and the peer checks with pyca/cryptography that it reads the normal leaves and that their signature verifies with the root (pyca rejects the `NULL` ones with "ExtraData").

CertificateVerify signatures are made with pyca/cryptography 51.0.1 (`MLDSAxxPrivateKey.sign(data, context)`). HashML-DSA with SHA-512 (FIPS 204 Algorithm 4) is made on top of the core of dilithium-py 1.5.1, because pyca does not provide it. Before each signature is sent, the peer checks with pyca that the normal one verifies, that the one with a context verifies with that context and not with the empty one, and that the HashML-DSA one verifies as HashML-DSA and not as pure ML-DSA.

## Captures

Every case records what `tls13_mldsa_peer.py` receives (the alert of a server under test is decrypted with its application key, RFC 9846 §4.5.3, and failing that with its handshake key; the log says which) and, separately, the bytes the process under test writes, from `strace -f -e write,writev,sendto,sendmsg -xx`: the record `17 03 03 00 13` of an encrypted alert, or `15 03 03 00 02 ...` in plaintext. When a case is accepted there is no alert: the evidence is the verified Finished and the exchange of application data.

## Stacks

Checked in the code and confirmed with a complete handshake in both directions (control), with the three levels and with ECDSA P-256.

| Argument | Stack | Version tested | ML-DSA in TLS 1.3 | Programs |
|---|---|---|---|---|
| `openssl-master`, `openssl-3.6`, `openssl-3.5` | OpenSSL | development branch at `6b9aebe84ae0`; 3.6.5 (`c8bd5a571085`); 3.5.10 (`938b2b47eb2a`) | 44, 65, 87 | `s_client`, `s_server` |
| `boringssl` | BoringSSL | main at `887a56d68bde` | 44, 65, 87; ML-DSA is not in the default verification list (`ssl/extensions.cc:283-299`) and is enabled with `-sigalgs` | `bssl client`; as server, `bssl_server` (`boringssl_server.c`), because `bssl server` cannot set the schemes it accepts from the client |
| `gnutls` | GnuTLS | 3.8.14 (release tarball) with leancrypto 1.9.1 and nettle 3.10.2 | 44, 65, 87 (priority `+SIGN-ML-DSA-44/65/87`) | `gnutls-cli`, `gnutls-serv` |
| `go` | Go `crypto/tls` | 1.27.4 | 44, 65, 87, by default (`crypto/tls/defaults.go:51-53`) | `go_tls/` |
| `rustls` | rustls | 0.23.46 with aws-lc-rs 1.20.0 (rustls-webpki 0.103.17) | 44, 65, 87, by default | `rustls_tls/` (it verifies: `WebPkiServerVerifier`, `WebPkiClientVerifier`) |
| `nss` | NSS | development branch at `06c1c667b3ef` (3.136) with NSPR 4.41 | 44, 65, 87 (no extra policy) | `tstclnt`, `selfserv` |
| `wolfssl`, `wolfssl-5.9.4` | wolfSSL | `v5.9.6-stable` (`e45c9bb894c6`); `v5.9.4-stable` (`3c5eead44904`), the release before the fix of the scheme case | 44, 65, 87; ML-DSA is off by default and is enabled with `--enable-mldsa` | `examples/client/client`, `examples/server/server` |

Botan had no ML-DSA in TLS at our first run (development branch at `7b9671d4a13e`); PR 4723 ("Add support for ML-DSA in TLS") was merged on 4 December 2026. It is not tested.

The versions are those of the published logs ([`results/`](results/)), from the run of 23 December 2026. The file and line references in this README were read in November 2026, at the commits of the first run (BoringSSL `6808336722d5`, Go 1.27.3), and may have moved since.

sha256 of the tarballs we used: `7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a` (gnutls-3.8.14.tar.xz), `c3fe73e0e164d69e8c88c64b1649513f8e4f41c2f541614a9c4298f6368aa194` (leancrypto-1.9.1.tar.gz, GitHub tag archive), `fe9ff51cb1f2abb5e65a6b8c10a92da0ab5ab6eaf26e7fc2b675c45f1fb519b5` (nettle-3.10.2.tar.gz). `build.sh` downloads GnuTLS from a mirror of the official GnuTLS release area (`GNUTLS_MIRROR` chooses another one) and writes the sha256 of what it downloaded to `downloads/sha256_gnutls.txt`; compare it with the value above.

## Files

| File | What it does |
|---|---|
| `build.sh` | Steps `venv certs gnutls go rustls boringssl-srv wolfssl wolfssl-5.9.4`. Builds in `/tmp/tls13-mldsa`; clones wolfSSL at its release tags; reuses read-only the OpenSSL, BoringSSL and NSS builds, and the rustls crate registry and `Cargo.lock`, that [`../tls13-mlkem-key-exchange/pure/build.sh`](../tls13-mlkem-key-exchange/pure/) leaves in `/tmp/tls13-pure` |
| `run.sh` | Steps `prepare` (NSS databases), `smoke` (the peer against itself), `cli:<impl>`, `srv:<impl>`. Runs inside `unshare -rn`, a network namespace with only `lo` |
| `tls13_mldsa_peer.py` | The hand-written TLS 1.3 peer: certificates, server and client modes, the CertificateVerify defects, and `--scheme` to name another scheme than the one of the key. An extended copy of `../tls13-mlkem-key-exchange/pure/tls13_peer.py` |
| `table.py` | Case-by-case table of the logs (`table.py <logs>`), and one line per log by group of cases (`table.py --summary <logs>`) |
| `boringssl_server.c` | TLS 1.3 server on the BoringSSL API that requires an ML-DSA client certificate |
| `go_tls/main.go` | Minimal Go `crypto/tls` server and client that verify the chain |
| `rustls_tls/` | Minimal rustls server and client that verify the chain; `<sigalgs>` limits the schemes |

`CASES="cert defect sigalgs scheme;..."` (scheme `-` for the one of the key) replaces the case list of `run.sh` and `SUFFIX=_x` is appended to the log names; we used them for build probes, and `table.py` skips logs with a suffix.

## Requirements

Linux x86_64 with `unshare` (util-linux), `ip` (iproute2), `strace`, python3 with venv, gcc, g++, make, curl, tar and xz; git, autoconf, automake and libtool for wolfSSL; Go 1.27.4 on the PATH (`GOTOOLCHAIN=local`); cargo (the rustls program is built offline from the registry copied from the pure ML-KEM build). The OpenSSL (development branch, 3.6 and 3.5), BoringSSL, NSS and rustls builds of [`../tls13-mlkem-key-exchange/pure/build.sh`](../tls13-mlkem-key-exchange/pure/) must exist in `/tmp/tls13-pure`. Servers and clients listen and connect on 127.0.0.1 only, inside the namespace; ports 6101 to 6150 (test server), 6201 to 6400 (server under test) and from 6401 (smoke test).

## Run

```sh
# after ../tls13-mlkem-key-exchange/pure/build.sh has built OpenSSL, BoringSSL, NSS and rustls
bash build.sh venv certs gnutls go rustls boringssl-srv wolfssl wolfssl-5.9.4
bash run.sh prepare smoke
for i in openssl-master openssl-3.6 openssl-3.5 boringssl gnutls go rustls nss wolfssl wolfssl-5.9.4; do
  bash run.sh cli:$i srv:$i
done
/tmp/tls13-mldsa/venv/bin/python -I table.py /tmp/tls13-mldsa/logs > /tmp/tls13-mldsa/logs/table.md
/tmp/tls13-mldsa/venv/bin/python -I table.py --summary /tmp/tls13-mldsa/logs > /tmp/tls13-mldsa/logs/summary.md
```

## Expected output

`smoke.log`: the peer's own client verifies the server signature in `normal` and does not verify it in the other defects, at the three levels and with ECDSA. Every control (`normal`, and `leaf65` with the limited list) completes the handshake with the same script that then sends the defect. Both repetitions of each case give the same response.

We first ran these tests on 26 November 2026. The logs in [`results/`](results/) are from a complete run on 23 December 2026, with the scripts as published here: 1,576 handshakes. Every case that both runs share gave the same response. In that run four implementations ran at the same time, and in four client logs (Go, NSS, rustls, wolfSSL 5.9.4) one handshake did not start ("no client in 20 s"); those four logs, and `smoke.log` for the same reason, were run again on their own, and the published ones are the complete ones.

What our run showed, by group of cases (`table.py --summary`; OpenSSL is the same in the three versions and on both sides, and so are BoringSSL, GnuTLS, rustls and each wolfSSL version; `—` = could not be configured):

| Stack and side | Signature −1/+1/+16 B, ctx, HashML-DSA | Scheme of another level · ECDSA: P-256 under the P-384 scheme | Not offered | NULL in SPKI | NULL in signature | KU without `digitalSignature` | ECDSA: signature −1/+1/+16 B · NULL in signature · KU |
|---|---|---|---|---|---|---|---|
| OpenSSL | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | `handshake_failure` | `bad_certificate` | accepts | `unsupported_certificate` | `decrypt_error` · accepts · `unsupported_certificate` |
| BoringSSL | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | `illegal_parameter` | `decode_error` | `decrypt_error` | `illegal_parameter` | `decrypt_error` · accepts · `illegal_parameter` |
| GnuTLS | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | `illegal_parameter` | accepts | accepts | `internal_error` | `decrypt_error` · accepts · `internal_error` |
| Go, client | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | — | `decode_error` | `bad_certificate` | accepts | `decrypt_error` · accepts · accepts |
| Go, server | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | — | `decode_error` | `unknown_ca` | accepts | `decrypt_error` · accepts · accepts |
| rustls | `decrypt_error` | `decrypt_error` · `decrypt_error` | `illegal_parameter` | `decrypt_error` | `decrypt_error` | accepts | `decrypt_error` · `decrypt_error` · accepts |
| NSS, client | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | `illegal_parameter` | `bad_certificate` | `bad_certificate` | `certificate_unknown` | `decrypt_error` · accepts · `certificate_unknown` |
| NSS, server | `decrypt_error` | `illegal_parameter` · `illegal_parameter` | `illegal_parameter` | closed without alert | `bad_certificate` | `certificate_unknown` | `decrypt_error` · accepts · `certificate_unknown` |
| wolfSSL 5.9.6 | `decrypt_error` | `decrypt_error` · `decrypt_error` | — | accepts | closed without alert | `bad_certificate` | `decrypt_error` · closed without alert · `bad_certificate` |
| wolfSSL 5.9.4 | `decrypt_error` | **accepts** · **accepts** | — | accepts | closed without alert | `bad_certificate` | `decrypt_error` · closed without alert · `bad_certificate` |

The first two columns are what the standards require. wolfSSL 5.9.4 does not conform in the second: it accepts a scheme of another ML-DSA level than the key; wolfSSL fixed it in 5.9.6 (PR 12381, reported by us; the ECDSA control is their PR 11494). The others are not fixed for the receiver; where a stack rejects a certificate with an alert that is not certificate-related, `table.py` says so.

## Limits

- The ML-DSA requirements for TLS come from an Internet-Draft (-06, Informational). If its §3.2 changes, so does the reading.
- Programs: the example programs of each project and our own minimal programs (Go, rustls and a server on the BoringSSL API). No real applications.
- "Scheme not offered" could not be tested with Go (`tls.Config` has no way to limit the signature schemes) nor with the wolfSSL example programs.
- wolfSSL was built with `--enable-mldsa`; ML-DSA is off in a default build.
- The server side of BoringSSL was tested only with our own program, because `bssl server` cannot enable ML-DSA for the client.
- GnuTLS was run with an explicit priority string.
- `tls13_mldsa_peer.py` uses only X25519 and TLS_AES_128_GCM_SHA256.
- Out of scope: chains with an intermediate CA, root signatures with schemes that were not announced, and `signature_algorithms_cert` on its own; certificates with HashML-DSA OIDs (RFC 9881 §8.3); composite or hybrid signatures, DTLS and QUIC.
- Two build pitfalls we hit, both handled by the scripts: GnuTLS needs `meson` and `ninja` for leancrypto (`build.sh venv` installs them in the virtual environment); NSS gives the same nickname to every certificate with the same subject, so `run.sh prepare` keeps two databases, `nssdb` with the roots only and `nssdb_srv` with the roots and `leaf65`.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
