# ML-DSA authentication in TLS 1.3: seven implementations

## Summary

We tested how seven TLS 1.3 implementations, as clients and as servers, handle ML-DSA authentication. The tests cover the signature in the CertificateVerify message and a few X.509 encodings of ML-DSA certificates. Every case is defined in advance, with the response that the standards require, or with the note that they do not fix one. This is not fuzzing and not a search for crashes; nothing crashed.

None of the seven accepts an ML-DSA signature that is altered in any of these ways:

- one byte short;
- one byte long, or sixteen bytes long;
- made with a non-empty context;
- made with HashML-DSA.

All seven reject each of them with `decrypt_error`, as RFC 9846 requires, at the three ML-DSA levels and on both sides.

One case gave a finding. wolfSSL 5.9.4 accepted a CertificateVerify whose signature scheme named another ML-DSA level than the key of the certificate, as client and as server. We reported it to wolfSSL on 26 November 2026. wolfSSL 5.9.6, released on 20 December 2026, rejects it with `decrypt_error`. The other six implementations reject it.

The standards leave the receiver free in three other cases: a signature scheme it did not offer, `NULL` parameters in an AlgorithmIdentifier, and a keyUsage without `digitalSignature`. There the implementations differ. We record what each one does, as observations.

Botan is not tested here: its support for ML-DSA in TLS was merged after our first run.

## What was tested

### The standards

| Document | Status (26 November 2026) |
|---|---|
| `draft-ietf-tls-mldsa-06` (11 September 2026) | Internet-Draft, intended status Informational, in the RFC Editor queue |
| RFC 9881 (October 2025), ML-DSA in X.509 | Standards Track |
| RFC 9846 (July 2026), the revision of TLS 1.3 | Standards Track |
| FIPS 204 (13 August 2024) | Standard |

The ML-DSA requirements specific to TLS come from an Internet-Draft. "Does not conform" there means "does not meet a MUST of draft -06". In RFC 9846 the CertificateVerify is §4.5.2; RFC 8446 numbered it §4.4.3.

What a receiver must do, as far as it can be tested from outside:

- **The CertificateVerify is verified with ML-DSA and an empty context.** Draft §3.2: "the signature MUST be computed and verified as specified in Section 4.5.2 of [RFC9846], using Algorithm 2 (ML-DSA.Sign) and Algorithm 3 (ML-DSA.Verify) of [FIPS204] respectively. The context (ctx) parameter MUST be the empty string." So a signature made with a non-empty context, or with HashML-DSA, does not verify.
- **A failed verification ends the handshake with `decrypt_error`.** RFC 9846 §4.5.2: "The receiver of a CertificateVerify message MUST verify the signature field. […] If the verification fails, the receiver MUST terminate the handshake with a "decrypt_error" alert."
- **The scheme names the ML-DSA level.** A signature under `mldsa65` is verified with ML-DSA.Verify of ML-DSA-65 (draft §3.2 and Table 1). If the certificate carries an ML-DSA-44 key, that key is 1,312 bytes long and not 1,952, and FIPS 204 §3.6.2 (quoted below) says the verification "shall return false". So a CertificateVerify whose scheme names another level than the key of the certificate must not be accepted. The alert is less clear: the strict reading gives `decrypt_error`; `illegal_parameter`, the general alert of RFC 9846 §6 for a semantically invalid message, is also defensible. We count only acceptance as not conforming.
- **A signature of the wrong length is invalid.** FIPS 204 §3.6.2: "If an implementation of ML-DSA can accept inputs for σ or pk of any other length, it shall return false whenever the lengths of either of these inputs differ from their lengths specified in this standard." §6.3 says the same of ML-DSA.Verify_internal.
- **A rejected certificate gets a certificate-related alert.** RFC 9846 §4.5.1.2: "If the receiver cannot construct an acceptable chain using the provided certificates and decides to abort the handshake, then it MUST abort the handshake with an appropriate certificate-related alert (by default, "unsupported_certificate"; see Section 6.2 for more information)." Aborting is the receiver's choice. If it aborts because of the certificate, the alert must be a certificate alert. RFC 9846 gives no list; we count `bad_certificate`, `unsupported_certificate`, `certificate_unknown`, `unknown_ca`, `certificate_expired`, `certificate_revoked` and `access_denied`.
- **What "abort with an X alert" means.** RFC 9846 §6.2: "The phrases "terminate the connection with an X alert" and "abort the handshake with an X alert" mean that the implementation MUST send alert X if it sends any alert." Closing without an alert conforms; sending another alert does not.

The signature schemes (draft, Table 1) are `mldsa44` (0x0904), `mldsa65` (0x0905) and `mldsa87` (0x0906), bound to id-ML-DSA-44/65/87. The sizes (FIPS 204, Table 2) are 1,312 / 1,952 / 2,592 bytes for the public key and 2,420 / 3,309 / 4,627 bytes for the signature.

### What the standards do not fix for the receiver

| Matter | Text | Why it does not bind the receiver |
|---|---|---|
| A scheme the receiver did not offer in `signature_algorithms` | RFC 9846 §4.5.2: "If the CertificateVerify message is sent by a server, the signature algorithm MUST be one offered in the client's "signature_algorithms" extension unless no valid certificate chain can be produced without unsupported algorithms" | A MUST on the sender, with an exception. It says nothing about what the receiver does, or with which alert |
| Parameters in the AlgorithmIdentifier | RFC 9881 §2: "The contents of the parameters component for each algorithm MUST be absent." §3: "the AlgorithmIdentifier SHALL be a SEQUENCE of one component" | These bind whoever encodes the certificate. Of the verifier, the RFC only says that it "MUST recognize the corresponding OIDs" (§3). Accepting or rejecting `NULL` is free; a rejection falls under the certificate-alert rule |
| keyUsage without `digitalSignature` | RFC 9846 §4.5.1.2: "the digitalSignature bit MUST be set if the Key Usage extension is present"; RFC 9881 §5 lists the bits allowed and forbidden | A MUST on the sender when it chooses its certificate, and on the CA. RFC 9846, appendix F.10, notes that "many clients do not enforce this restriction". A rejection falls under the certificate-alert rule |
| HashML-DSA in certificates | RFC 9881 §8.3: "The HashML-DSA mode defined in Section 5.4 of [FIPS204] MUST NOT be used" | It is about certificates. In the CertificateVerify the prohibition comes from the draft: Algorithm 3, not Algorithm 5 |
| Sending an alert | RFC 9846 §6.2: "it SHOULD send an appropriate fatal alert and MUST close the connection" | Closing without an alert conforms |

### Implementations

We checked each one in the code, and confirmed it with a complete handshake in both directions at the three levels and with ECDSA P-256.

| Implementation | Version tested | ML-DSA in TLS 1.3 | Programs |
|---|---|---|---|
| OpenSSL | development branch `6b9aebe84ae0`; 3.6.5 (`c8bd5a571085`); 3.5.10 (`938b2b47eb2a`) | 44, 65, 87 | `s_client`, `s_server` |
| BoringSSL | main `887a56d68bde` | 44, 65, 87. ML-DSA is not in the default verification list (`ssl/extensions.cc:283-299`) and is enabled with `-sigalgs` | `bssl client`; as a server, a minimal program of ours on its API, because `bssl server` cannot set the schemes it accepts from the client |
| GnuTLS | 3.8.14 release tarball, with leancrypto 1.9.1 and nettle 3.10.2 | 44, 65, 87 (priority `+SIGN-ML-DSA-44/65/87`) | `gnutls-cli`, `gnutls-serv` |
| Go | 1.27.4, `crypto/tls` | 44, 65, 87, by default (`crypto/tls/defaults.go:51-53`) | a minimal program of ours |
| rustls | 0.23.46 with aws-lc-rs 1.20.0 and rustls-webpki 0.103.17 | 44, 65, 87, by default | a minimal program of ours that verifies the chain (`WebPkiServerVerifier`, `WebPkiClientVerifier`) |
| NSS | development branch `06c1c667b3ef` (3.136), NSPR 4.41 | 44, 65, 87, with no extra policy | `tstclnt`, `selfserv` |
| wolfSSL | 5.9.6 (`v5.9.6-stable`, `e45c9bb894c6`); 5.9.4 (`v5.9.4-stable`, `3c5eead44904`), the release before the fix | 44, 65, 87. ML-DSA is off by default and is enabled with `--enable-mldsa` | the `client` and `server` examples |

Botan had no ML-DSA in TLS when we first ran these tests: its development branch at `7b9671d4a13e` had no codes 0x0904 to 0x0906 in `src/lib/tls/tls_signature_scheme.h`. PR 4723 ("Add support for ML-DSA in TLS") was merged on 4 December 2026. It is not tested here.

The table gives the commits of the published logs, from the run of 23 December 2026. The file and line references in this note were read in November 2026, at the commits of the first run (OpenSSL `bcec9790eb3c`, BoringSSL `6808336722d5`, NSS `5eae8b16c663`, Go 1.27.3, wolfSSL `a1c56138d9d0`), and may have moved since.

### Cases

A hand-written TLS 1.3 peer plays the other side. It sends a certificate and a CertificateVerify with one defined defect at a time.

| Case | ML-DSA-44 / 65 / 87 | ECDSA P-256 control | Requires |
|---|---|---|---|
| normal | yes | yes | a complete handshake |
| signature one byte short, one byte long (`00`), sixteen bytes long; the length of the signature vector is consistent | yes | yes | `decrypt_error` |
| context "TLS 1.3, server CertificateVerify" (or "client") | yes | — | `decrypt_error` |
| HashML-DSA with SHA-512 | yes | — | `decrypt_error` |
| the scheme of another ML-DSA level: the certificate and the signature are normal, and the CertificateVerify names another level (44 as `mldsa65`, 65 as `mldsa44`, 87 as `mldsa65`, 65 as `mldsa87`) | yes | a P-256 key under `ecdsa_secp384r1_sha384` | not accepted |
| a scheme not offered: the implementation's list is limited to `mldsa65` and `ecdsa_secp256r1_sha256`, and the peer signs with an ML-DSA-44 certificate (control: ML-DSA-65) | where the list can be limited | — | not fixed |
| `NULL` parameters in the AlgorithmIdentifier of the public key | yes | — | not fixed; a certificate alert if it aborts |
| `NULL` parameters in the AlgorithmIdentifier of the signature, outside and inside the TBS | yes | yes | not fixed; a certificate alert if it aborts |
| keyUsage `nonRepudiation` only (valid under RFC 9881 §5, but not usable for TLS) | yes | yes | not fixed; a certificate alert if it aborts |

**Certificates.** The peer builds the X.509 certificates byte by byte (DER):

- per level, a self-signed root and a leaf, with CN and SAN `localhost`, IP 127.0.0.1, keyUsage `digitalSignature`, and extendedKeyUsage server and client;
- the altered leaves, signed by the same root;
- the same for ECDSA P-256.

`openssl asn1parse` confirms the `NULL`. pyca/cryptography reads the normal leaves and verifies their signature with the root; it rejects the `NULL` ones ("ExtraData").

**Signatures.** The CertificateVerify signatures are made with pyca/cryptography 51.0.1. HashML-DSA is made on top of the core of dilithium-py 1.5.1, because pyca does not provide it. Before sending each signature, the peer checks with pyca:

- that the normal one verifies;
- that the one with a context verifies with that context and not with the empty one;
- that the HashML-DSA one verifies as HashML-DSA and not as pure ML-DSA.

**Client side.** The implementation under test is the client. It verifies the chain against the four roots and the name `localhost`.

**Server side.** The implementation under test requires a client certificate and verifies it against the same roots.

The key exchange is always X25519 and the cipher suite TLS_AES_128_GCM_SHA256.

Every alert was captured twice. First, what the peer receives, decrypted: a server's alert with its application key (RFC 9846 §4.5.3) and, failing that, with its handshake key. Second, what the process under test writes (`strace`). When a case is accepted there is no alert; the evidence is the verified Finished and the exchange of application data.

In all: **1,576 handshakes**, 1,296 with ML-DSA certificates and 280 ECDSA controls. They come from 788 cases, each run twice, in 20 configurations: OpenSSL in three versions, wolfSSL in two and the other five implementations, each as client and as server. The two repetitions of every case gave the same response. Every control completed the handshake with the same script that then sent the defect. The peer also checked itself, against itself: its own verifier accepts the normal signature and rejects every defective one, at the three levels and with ECDSA.

We first ran these tests on 26 November 2026. The logs in [`tests/tls13-mldsa-authentication/results`](../../tests/tls13-mldsa-authentication/results/) are from a complete run on 23 December 2026, with the scripts as published here and the versions of the table above. Every case that both runs share gave the same response.

## Result

**The altered signatures are rejected by all seven implementations, on both sides.** For an ML-DSA signature that is one byte short, one byte long or sixteen bytes long, made with a context, or made with HashML-DSA:

- OpenSSL (master, 3.6.5, 3.5.10), BoringSSL, GnuTLS, Go, rustls, NSS and wolfSSL (5.9.6 and 5.9.4) all abort with `decrypt_error`;
- this holds at the three levels, as client and as server;
- the ECDSA controls with the same signature lengths give the same result.

**The scheme of another ML-DSA level** is rejected by every implementation in its current version:

| Implementation, client and server | ML-DSA: scheme of another level | ECDSA control: P-256 key under `ecdsa_secp384r1_sha384` |
|---|---|---|
| OpenSSL (three versions), BoringSSL, GnuTLS, Go, NSS | `illegal_parameter` | `illegal_parameter` |
| rustls | `decrypt_error` | `decrypt_error` |
| wolfSSL 5.9.6 | `decrypt_error` | `decrypt_error` |
| wolfSSL 5.9.4 | **accepts** | **accepts** |

**Where the receiver is free**, by group of cases:

| Implementation and side | Scheme not offered | `NULL` in the key's AlgorithmIdentifier | `NULL` in the signature's AlgorithmIdentifier | keyUsage without `digitalSignature` | ECDSA: `NULL` in signature · keyUsage |
|---|---|---|---|---|---|
| OpenSSL, three versions, client and server | `handshake_failure` | `bad_certificate` | accepts | `unsupported_certificate` | accepts · `unsupported_certificate` |
| BoringSSL, client and server | `illegal_parameter` | `decode_error` | `decrypt_error` | `illegal_parameter` | accepts · `illegal_parameter` |
| GnuTLS, client and server | `illegal_parameter` | accepts | accepts | `internal_error` | accepts · `internal_error` |
| Go, client | — | `decode_error` | `bad_certificate` | accepts | accepts · accepts |
| Go, server | — | `decode_error` | `unknown_ca` | accepts | accepts · accepts |
| rustls, client and server | `illegal_parameter` | `decrypt_error` | `decrypt_error` | accepts | `decrypt_error` · accepts |
| NSS, client | `illegal_parameter` | `bad_certificate` | `bad_certificate` | `certificate_unknown` | accepts · `certificate_unknown` |
| NSS, server | `illegal_parameter` | closes without an alert | `bad_certificate` | `certificate_unknown` | accepts · `certificate_unknown` |
| wolfSSL, 5.9.6 and 5.9.4, client and server | — | accepts | closes without an alert | `bad_certificate` | closes without an alert · `bad_certificate` |

`—`: Go's `tls.Config` cannot limit the signature schemes, and the wolfSSL example programs have no option for it, so that case could not be set up.

## wolfSSL: the scheme was not bound to the level of the key

**What happened.** With an ML-DSA-44 certificate, a correct 2,420-byte signature made with its key, and a CertificateVerify that named `mldsa65`, a wolfSSL 5.9.4 client completed the handshake: it verified our Finished, we verified its own, and application data passed. The same happened with 65 named as `mldsa44`, 87 as `mldsa65` and 65 as `mldsa87`, and on the server side with client authentication. No error alert was sent in any of these; the only alert is the `close_notify` that ends the connection.

**Where.** In November 2026 we read the code at `a1c56138d9d0`, in `DoTls13CertificateVerify` (`src/tls13.c`). For the ML-DSA schemes it checked that the peer had an ML-DSA key, not which level that key had. The signature was then verified with the key of the certificate, at the level of that key and not at the level of the scheme. The signature is valid for the key the certificate carries; what was missing is the link between the scheme and the key.

**Report and fix.** We reported it to wolfSSL on 26 November 2026. wolfSSL fixed it in PR 12381 ("Bind ML-DSA and Falcon TLS 1.3 signature schemes to the key level"), released in [5.9.6](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.6-stable) on 20 December 2026. Its release notes say: "ML-DSA and Falcon TLS 1.3 signature schemes bound at the peer key level, identified by RatioLabs (ZD 22901) (PR 12381)".

**Checked on 5.9.6.** The four pairs of levels are rejected with `decrypt_error`, as client and as server, and the normal handshake with the same script completes.

**The ECDSA control.** wolfSSL 5.9.4 also accepted a P-256 key under `ecdsa_secp384r1_sha384`. That is a separate fix by wolfSSL, PR 11494, which its 5.9.6 release notes credit to another reporter; 5.9.6 rejects it with `decrypt_error`.

We did not test Falcon, and we tested only the example programs.

## Observations

None of these is fixed by the standards. They are recorded so that the table can be read.

- **The alert for the scheme of another level.** Five implementations answer `illegal_parameter`; rustls and wolfSSL 5.9.6 answer `decrypt_error`. Both readings are given above.
- **The alert chosen when a certificate is rejected.** RFC 9846 §4.5.1.2 asks for a certificate-related alert when the chain is rejected. Four implementations use another alert in some cases. Where they also reject the ECDSA certificate with the same defect, they send the same alert:
  - **GnuTLS** answers a keyUsage without `digitalSignature` with `internal_error` (`02 50`), with ML-DSA and with ECDSA, as client and as server. `lib/tls-sig.c:61-69` returns `GNUTLS_E_KEY_USAGE_VIOLATION`, and `gnutls_error_to_alert` (`lib/alert.c:198-345`) has no case for it, so it falls into `default: GNUTLS_A_INTERNAL_ERROR` (lines 341-343). Here it is the key that is refused for signing, not the chain. RFC 9846 §6.2 defines `internal_error` as an error "unrelated to the peer".
  - **Go** answers a certificate that `crypto/x509` cannot parse with `decode_error`. That covers `NULL` in the ML-DSA key: "ML-DSA key encoded with illegal parameters". It does so at `crypto/tls/handshake_client.go:1108-1111` and `handshake_server.go:947-950`: `sendAlert(alertDecodeError)` on any parse error. It is a choice between the certificate rule and the general rule of RFC 9846 §6, for data that is opaque to TLS (`cert_data`).
  - **rustls** answers `NULL` in the key or in the signature with `decrypt_error`. The mapping is deliberate and documented in `src/error.rs:625-651` (`UnsupportedSignatureAlgorithm*` → `DecryptError`); its comment says it follows OpenSSL and BoringSSL.
  - **BoringSSL** answers `NULL` in the key with `decode_error`, `NULL` in the signature with `decrypt_error`, and the keyUsage case with `illegal_parameter`.
- **`NULL` parameters.**
  - OpenSSL accepts them in the signature's AlgorithmIdentifier, but not in the key's.
  - GnuTLS accepts them in both.
  - wolfSSL accepts them in the key's, and closes the connection without an alert when they are in the signature's.
  - With ECDSA, `NULL` in the signature is accepted by every implementation here except rustls and wolfSSL.
  - BoringSSL, Go and NSS reject `NULL` in an ML-DSA signature but accept it in an ECDSA one.
- **keyUsage without `digitalSignature`.** Go and rustls accept it, with ECDSA as well. RFC 9846 appendix F.10 already notes that many clients do not enforce it.
- **A scheme not offered.** Every implementation that lets the list be limited rejects it: OpenSSL with `handshake_failure`; BoringSSL, GnuTLS, rustls and NSS with `illegal_parameter`.
- **Plaintext or encrypted alerts.** As a client, OpenSSL sends its alert in plaintext after the ServerHello, before changing its write key. BoringSSL, Go, NSS, GnuTLS, rustls and wolfSSL encrypt it with the client handshake key. RFC 9846 does not fix when the client changes its write key. All the servers sent their alert under the application key, as RFC 9846 §4.5.3 asks.
- **An erratum in RFC 9881** that we saw while reading it; it does not affect the tests. The ASN.1 module in appendix A says `ML-DSA-87-PublicKey ::= OCTET STRING (SIZE (2602))`, while §4 and FIPS 204 say 2,592. Errata citing "2602" are already filed (eid 8699 and 8700 on errata.rfc-editor.org).

## How to reproduce

[`tests/tls13-mldsa-authentication`](../../tests/tls13-mldsa-authentication/) contains:

- the peer;
- `build.sh`, which builds GnuTLS, wolfSSL, the Go and rustls programs and the BoringSSL server program under `/tmp`, reusing the OpenSSL, BoringSSL and NSS builds of [`tests/tls13-mlkem-key-exchange/pure`](../../tests/tls13-mlkem-key-exchange/pure/);
- `run.sh`, which runs the cases inside a network namespace that contains only 127.0.0.1;
- `table.py`, which prints the case-by-case table and the summary above.

Its README lists the commands, the versions and the sha256 of the tarballs.

## Limits

- **The draft.** The TLS requirements for ML-DSA come from an Internet-Draft (-06, Informational). If its §3.2 changes, so does the reading.
- **The programs.** We used the example programs of each project and minimal programs of our own: for Go, for rustls, and a server on the BoringSSL API. We tested no real applications.
- **Go and wolfSSL.** "Scheme not offered" could not be tested with Go, whose `tls.Config` cannot limit the signature schemes, nor with the wolfSSL example programs.
- **wolfSSL** was built with `--enable-mldsa`; ML-DSA is off in a default build.
- **Botan** is not tested.
- **The BoringSSL server** was tested only with our own program, because `bssl server` cannot enable ML-DSA for the client.
- **GnuTLS** was run with an explicit priority string.
- **The key exchange.** The peer uses only X25519 and TLS_AES_128_GCM_SHA256.
- **Out of scope:**
  - chains with an intermediate CA;
  - root signatures with schemes that were not announced;
  - `signature_algorithms_cert` on its own;
  - certificates with HashML-DSA OIDs (RFC 9881 §8.3);
  - composite or hybrid signatures, DTLS and QUIC.
- **Wycheproof.** The ML-DSA verification itself is not repeated here with the Wycheproof vectors; our earlier notes cover it.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.

Maintainers of any of these projects are welcome to write to us at info@ratiolabs.eu.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
