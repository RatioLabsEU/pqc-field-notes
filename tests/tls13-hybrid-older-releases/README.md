# TLS 1.3 hybrid key exchange in older and distribution releases

[`../tls13-mlkem-key-exchange`](../tls13-mlkem-key-exchange/) tested the current versions of each TLS library. This directory tests the versions that are installed: the first releases that shipped `X25519MLKEM768`, and those packaged by the distributions in support in November 2026. The cases are those of [`../tls13-mlkem-key-exchange/hybrid`](../tls13-mlkem-key-exchange/hybrid/) for the three hybrid groups of RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`). They are defined cases, each with the response the standard requires (RFC 10024 §4.2 and §4.3, with RFC 9846 §6.2 for the alerts). This is not fuzzing and not a search for crashes.

The TLS peer is [`../tls13-mlkem-key-exchange/pure/tls13_peer.py`](../tls13-mlkem-key-exchange/pure/tls13_peer.py), a hand-written TLS 1.3 client and server that sends one defect at a time. It is shared with that directory and used here unchanged. Each older release is compared case by case with the current version of the same library, built by [`../tls13-mlkem-key-exchange/pure/build.sh`](../tls13-mlkem-key-exchange/pure/) (the `ref-…` implementations), with the same script and the same cases.

## Cases

Each case is run twice (`REPS=2`).

| Side under test | Cases per hybrid group | Required |
|---|---|---|
| Server (tls13_peer.py as client) | `normal` (control); client share 1 byte short (`short`); 1 byte long (`extra_end`); coefficient 0 = 3329 (`coef`); X25519 all zeros (`ecdhe_zero`, `X25519MLKEM768`) or point off the curve (`ecdhe_off_curve`, NIST-curve hybrids); point in 0x06/0x07 form (`ecdhe_06`, informational) | `illegal_parameter` |
| Client (tls13_peer.py as server) | `normal` (control); ciphertext 1 byte short (`ct_short`); 1 byte long (`ct_long`); correct share + 1 byte at the end (`extra_end`); X25519 all zeros (`ecdhe_zero`) or point off the curve (`ecdhe_off_curve`); point in 0x06/0x07 form (`ecdhe_06`, informational) | `illegal_parameter` |
| Classical controls (both sides) | X25519: `normal`, ±1 byte, all zeros; P-256: `normal` and off the curve (also ±1 byte on the client side) | none: they show whether a behaviour belongs to the hybrid path |

The 0x06/0x07 point is reported as data only: RFC 10024 has no unambiguous MUST against it (see the note on the key exchange).

Two captures per case: what `tls13_peer.py` receives, and, separately, `strace -f -e write,writev,sendto,sendmsg -xx` of the process under test. Every `normal` case completes the handshake with the same script that then sends the defect (except what is noted for wolfSSL 5.8.0 under "Expected output").

## Versions tested

Built here from the tag or the release tarball; Go is the official binary, with its sha256 checked against `go.dev/dl`.

| Library | Version (date) | Commit or file | Why |
|---|---|---|---|
| OpenSSL | 3.5.0 (08-04-2025) | `636dfadc70ce` | first with ML-KEM; LTS |
| OpenSSL | 3.5.1 (01-07-2025) | `aea7aaf2abb0` | first after the May 2025 fixes; Debian 13 at release, RHEL 10.1 |
| OpenSSL | 3.5.5 (27-01-2026) | `67b5686b4419` | Ubuntu 26.04, RHEL 10.2 |
| OpenSSL | 4.0.3 (29-09-2026) | `af1775b60dfa` | Fedora 45 |
| OpenSSL | 3.5.10, 4.0.4, 4.1.1 (01-12-2026) | `938b2b47eb2a`, `17b1bb350226`, `e6d19b7ea820` | released after our runs; added on 3 December 2026 |
| Go | 1.24.0, 1.24.4, 1.24.13, 1.25.3, 1.26.0 | official binaries (sha256 below) | 1.24.0 first with `X25519MLKEM768`; 1.24.4 Debian 13 and RHEL 10.0; 1.24.13 Ubuntu (universe); 1.25.3 RHEL 10.1; 1.26.0 Ubuntu 26.04 and first with the NIST-curve hybrids |
| GnuTLS | 3.8.9 + leancrypto 1.3.0 + nettle 3.10.1 | tarball (sha256 below) | first with leancrypto and with `SecP384r1MLKEM1024`; RHEL 10.0 |
| GnuTLS | 3.8.10 + leancrypto 1.5.0 + nettle 3.10.1 | tarball | RHEL 10.1 to 10.3 |
| GnuTLS | 3.8.13 + leancrypto 1.6.0 + nettle 3.10.1 | tarball | Fedora 43 |
| NSS | 3.105 (NSPR 4.35), 3.110 and 3.112 (NSPR 4.36), 3.120 (NSPR 4.38.2) | `fe50129c71e0`, `e0109c37c9ce`, `1e1bcffeb9e0`, `cea810c3cabd` | 3.105 first with `mlkem768x25519`; 3.110 Debian 13; 3.112 RHEL 10.0/10.1; 3.120 Ubuntu 26.04 and first with the three hybrids |
| rustls | 0.23.22 + aws-lc-rs 1.12.2 | crates.io; aws-lc-rs pinned to the last release of that date (21-01-2025) | first with `X25519MLKEM768` in the core and supported by default (30-01-2025); preferred by default since 0.23.27 |
| wolfSSL | 5.8.0, 5.9.0, 5.9.1, 5.9.4 | `b077c81eb635`, `922d04b3568c`, `1d363f3adceb`, `3c5eead44904` | 5.8.0 first with code point 0x11EC (24-04-2025); 5.9.0 and 5.9.1 to date fixes; 5.9.1 Ubuntu 26.04; 5.9.4 last release |

Groups tested in each: the three hybrids where they exist (OpenSSL, GnuTLS, NSS from 3.120, Go from 1.26, wolfSSL); only `X25519MLKEM768` in NSS up to 3.112 (`lib/ssl/sslt.h`), Go 1.24 and 1.25, and rustls 0.23.22.

References (current versions, same script): OpenSSL 3.5.9 (`45e844fa2a14`), Go 1.27.3, NSS 3.135 (development branch at `5eae8b16c663`), wolfSSL development branch at `8d2d1d57fa46` (its `version.h` says 5.9.4, but it is later than the tag; first run: `a1c56138d9d0`), rustls 0.23.46 with aws-lc-rs 1.19.0. GnuTLS has no reference built here: 3.8.9 already conforms in every case, as 3.8.14 did in [`../tls13-mlkem-key-exchange/hybrid`](../tls13-mlkem-key-exchange/hybrid/).

sha256 recorded in our run:

| File | sha256 |
|---|---|
| `gnutls-3.8.9.tar.xz` | `69e113d802d1670c4d5ac1b99040b1f2d5c7c05daec5003813c049b5184820ed` |
| `gnutls-3.8.10.tar.xz` | `db7fab7cce791e7727ebbef2334301c821d79a550ec55c9ef096b610b03eb6b7` |
| `gnutls-3.8.13.tar.xz` | `ffed8ec1bf09c2426d4f14aae377de4753b53e537d685e604e99a8b16ca9c97e` |
| `leancrypto-1.3.0.tar.gz` | `53b51936d77304e82cc6aa34a0a65eec3327ca1165342180694c5aa6a7d745c8` |
| `leancrypto-1.5.0.tar.gz` | `186252a6251c653e9550387e80e066e9002b59657b224d38a7abd63679ea0d52` |
| `leancrypto-1.6.0.tar.gz` | `b5057cfb990108c4a9f21832f1f35f3d98115012d1628e00650558e6b49e8285` |
| `nettle-3.10.1.tar.gz` | `b0fcdd7fc0cdea6e80dcf1dd85ba794af0d5b4a57e26397eee3bc193272d9132` |
| `go1.24.0.linux-amd64.tar.gz` | `dea9ca38a0b852a74e81c26134671af7c0fbe65d81b0dc1c5bfe22cf7d4c8858` |
| `go1.24.4.linux-amd64.tar.gz` | `77e5da33bb72aeaef1ba4418b6fe511bc4d041873cbf82e5aa6318740df98717` |
| `go1.24.13.linux-amd64.tar.gz` | `1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730` |
| `go1.25.3.linux-amd64.tar.gz` | `0335f314b6e7bfe08c3d0cfaa7c19db961b7b99fb20be62b0a826c992ad14e0f` |
| `go1.26.0.linux-amd64.tar.gz` | `aac1b08a0fb0c4e0a7c1555beb7b59180b05dfc5a3d62e40e9de90cd42f88235` |

The GnuTLS tarballs are fetched from `GNUTLS_MIRROR` (by default the official GnuTLS release area). `build.sh` writes the sha256 of every tarball it uses to `/tmp/tls13-older/downloads/sha256_gnutls-<version>.txt`; compare them with the table above.

## Files

| File | What it does |
|---|---|
| `build.sh` | Downloads and builds each version under `/tmp/tls13-older`, and writes `inst/<name>/VERSION` with the exact version and commit. Steps: `venv`, `certs`, `history:<project>` (a clone without blobs, only to date fixes with `git log` / `git tag --contains`), `openssl:<version>`, `go:<version>`, `gnutls:<version>:<leancrypto>`, `nss:<version>`, `rustls:<version>[:<aws-lc-rs>]`, `wolfssl:<tag>` |
| `run.sh` | Runs the cases. Steps: `smoke` (tls13_peer.py against itself), `srv:<impl>` (the server of `<impl>` against the tls13_peer.py client), `cli:<impl>` (the client of `<impl>` against the tls13_peer.py server) |
| `table.py` | Summarises the logs, one row per case (side, implementation, group, defect); `--compare <dir> <a> <b>` lists the cases in which two implementations behave differently |
| `go_tls/` | Minimal `crypto/tls` server and client; `groups_go126.go` adds the NIST-curve hybrids, only when built with Go 1.26 or later |
| `rustls_tls/` | Minimal rustls server and client; `build.sh` writes `Cargo.toml` with the exact rustls version and copies `groups_min.rs` (default) or, with `RUSTLS_GROUPS=groups_secp.rs`, `groups_secp.rs` as `src/groups.rs` |

Programs under test: `s_server`/`s_client` (OpenSSL), `gnutls-serv`/`gnutls-cli`, `selfserv`/`tstclnt` (NSS), the `server`/`client` examples of wolfSSL, and the minimal programs above for Go and rustls.

## Requirements

Linux x86_64 with unprivileged user namespaces (`unshare -rn`), `ip`, `strace`, git, curl, python3 with venv, gcc, make, perl, autoconf, automake, libtool and the `openssl` command (only to make the RSA test certificate); cargo for rustls. meson, ninja and gyp-next are installed in the virtual environment. Everything is downloaded and built under `/tmp/tls13-older`; nothing is installed system-wide. Only the builds use the network (clones, tarballs, the official Go binaries, crates, pip). The tests run inside a network namespace of their own in which only `127.0.0.1` exists: ports 7101 (test server) and 7201-7400 (server under test).

The references (`ref-…`) are the builds of [`../tls13-mlkem-key-exchange/pure`](../tls13-mlkem-key-exchange/pure/), which must exist first in `/tmp/tls13-pure`. They are only read and run.

## Run

```sh
bash build.sh venv certs history:openssl history:wolfssl \
     openssl:3.5.0 openssl:3.5.1 openssl:3.5.5 openssl:4.0.3 \
     go:1.24.0 go:1.24.4 go:1.24.13 go:1.25.3 go:1.26.0 \
     gnutls:3.8.9:1.3.0 gnutls:3.8.10:1.5.0 gnutls:3.8.13:1.6.0 \
     nss:3.105 nss:3.110 nss:3.112 nss:3.120 rustls:0.23.22:1.12.2 \
     wolfssl:v5.8.0-stable wolfssl:v5.9.0-stable wolfssl:v5.9.1-stable wolfssl:v5.9.4-stable
bash run.sh smoke
bash run.sh srv:<impl> cli:<impl> ...    # e.g. srv:openssl-3.5.0 cli:openssl-3.5.0 srv:ref-openssl-3.5.9 cli:ref-openssl-3.5.9
SUFFIX=_round2 bash run.sh srv:openssl-3.5.0 cli:openssl-3.5.0   # a second round of the differences
/tmp/tls13-older/venv/bin/python -I table.py /tmp/tls13-older/logs > /tmp/tls13-older/logs/table.md
/tmp/tls13-older/venv/bin/python -I table.py --compare /tmp/tls13-older/logs openssl-3.5.0 ref-openssl-3.5.9
```

The `<impl>` names are those of `inst/`: `openssl-3.5.0`, `go-1.24.0`, `gnutls-3.8.9`, `nss-3.105`, `rustls-0.23.22`, `wolfssl-v5.8.0-stable` and so on, and the references `ref-openssl-3.5.9`, `ref-go-1.27.3`, `ref-nss-3.135`, `ref-rustls-0.23.46`, `ref-wolfssl-master`. Logs go to `/tmp/tls13-older/logs/{srv,cli}_<impl>${SUFFIX}.log`. `HYBRIDS="..."` restricts the hybrid groups; `REPS` changes the number of repetitions.

In both our runs, the differences were repeated with a second full round (`_round2`): OpenSSL 3.5.0 on both sides, wolfSSL 5.8.0 on both sides and the wolfSSL 5.9.4 server.

We first ran these tests on 26 November 2026; the logs in [`results/`](results/) are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same, except where the random key error of the wolfSSL 5.8.0 client fell (see "Expected output").

## Build pitfalls we hit

1. **Go 1.24.0 did not build** the program in its first version: `ConnectionState().CurveID` does not exist before Go 1.25. That line was removed from `go_tls/main.go`.
2. **Go 1.26.0, first attempt.** `go mod init` of Go 1.26 writes `go 1.25.0` into `go.mod`, and with it the GODEBUG settings of 1.25 apply (`tlssecpmlkem=0`): the NIST-curve hybrids disappear even when they are requested explicitly, and the controls fail (`handshake_failure`, "no supported elliptic curves"). `build.sh` therefore sets `go mod edit -go=<version>`. Beware if you build with Go 1.26: a module created that way does not offer `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`.
3. **A race in the script.** `cli_case` did not remove the output of the test server, and `wait_ready` could see the `READY` of the previous case. It happened once (Go 1.26.0, client side, `SecP384r1MLKEM1024 ct_short`, repetition 2: "no client in 15 s" on our side and "connection refused" on the client). Fixed in `run.sh`; in the first run, Go 1.26.0 was run again in full (`_round2`), with no difference from the reference. The published logs, made with the fixed `run.sh`, have a single round of Go 1.26.0.

## Expected output

Every `normal` case completes the handshake, except the one noted for wolfSSL 5.8.0 below. Compared with the current version of the same library:

| Library and version | Server | Client | Same as current? |
|---|---|---|---|
| OpenSSL 3.5.0 | X25519 all zeros in `X25519MLKEM768`: `internal_error`; the rest conforms | `internal_error` in the 12 hybrid cases (as today) | No: the server with X25519 all zeros (and the classical X25519 all-zero control, on both sides) |
| OpenSSL 3.5.1, 3.5.5, 4.0.3 | conforms | `internal_error` (as today) | Yes, in all 48 cases |
| OpenSSL 3.5.10, 4.0.4, 4.1.1 (run on 3 December 2026: `bash build.sh openssl:3.5.10 openssl:4.0.4 openssl:4.1.1`, then `run.sh srv:` and `cli:` for each) | conforms | `internal_error` (as today) | Yes, in all 48 cases |
| Go 1.24.0, 1.24.4, 1.24.13, 1.25.3 | conforms (`X25519MLKEM768`) | conforms | Yes |
| Go 1.26.0 | conforms (the three hybrids) | conforms | Yes |
| GnuTLS 3.8.9, 3.8.10, 3.8.13 | conforms | conforms | Yes (as 3.8.14) |
| NSS 3.105, 3.110, 3.112 | conforms | conforms | Yes |
| NSS 3.120 | conforms (the three hybrids) | conforms | Yes |
| rustls 0.23.22 | conforms | conforms | Yes |
| wolfSSL 5.8.0 | does not abort with a coefficient ≥ 3329 or with a point off the curve (it sends its whole flight); with ±1 byte it closes without an alert | does not abort with a point off the curve (it derives another secret and continues) | No |
| wolfSSL 5.9.0 | coefficient and ±1 byte: closes without an alert; point off the curve: does not abort | point off the curve: does not abort | No |
| wolfSSL 5.9.1, 5.9.4 | coefficient and ±1 byte: closes without an alert; the rest conforms | conforms | No, only the alert |

`table.py` marks these as `wrong alert (MUST)`, `DOES NOT ABORT (MUST)`, `DOES NOT ABORT: continued with another secret (MUST)` and `aborts without alert / no answer (SHOULD)`. The 0x06/0x07 point is `informational (not fixed by the standard)`: OpenSSL accepts it on both sides in every version tested, as the current one does; the others reject it with `illegal_parameter`.

The only `CONTROL FAILED` row is the wolfSSL 5.8.0 client: in 4 of 68 hybrid handshakes over the two rounds (5 of 68 in the first run), `tls13_peer.py` could not load the encapsulation key that client sent, although it had the right length (`ValueError('An ML-KEM-768 public key is 1184 bytes long')`; in the first run, also the equivalent for 1568 bytes). One of them was a control case. In 5.9.0, 5.9.1, 5.9.4 and the development branch it happened in 0 of 34 handshakes each. We did not explore it (the key was not captured). It matches wolfSSL commit `b272f784e` ("ML-KEM to bytes C: not reducing all values", 13-11-2025, first released in 5.8.4): without that reduction an encoded coefficient can be ≥ 3329, and a server that performs the FIPS 203 §7.2 check must reject the key. This is a hypothesis from the history, not checked with bytes.

## Limits

- **Distribution configuration.** We tested the upstream source with a minimal configuration. The patches of RHEL, Fedora and Ubuntu were not applied, and the distributions' build options were not used (wolfSSL `--enable-distro`, OpenSSL with the RHEL policies, FIPS mode). Here wolfSSL is built with `--enable-tls13 --enable-curve25519 --enable-ecc --enable-mlkem`. The configuration matters: the wolfSSL commit that adds the on-curve check says that the check only existed in builds with other options, so with other build options it may have been present before 5.9.1.
- **Intermediate versions not tested** (dated only from the history): OpenSSL 3.5.2 to 3.5.4 and 3.5.6 to 3.5.8; wolfSSL 5.8.2 and 5.8.4; NSS 3.124; Go 1.25.x other than 1.25.3 and 1.26.x other than 1.26.0; GnuTLS 3.8.11 and 3.8.12.
- **GnuTLS 3.8.8** already had `X25519MLKEM768` and `SecP256r1MLKEM768` as experimental groups, but with liboqs; not tested.
- **rustls**: only 0.23.22. 0.23.27, the first that prefers the hybrid by default, was not tested (the key-exchange code is the same module). `SecP256r1MLKEM768` (from 0.23.28) was not tested in older releases.
- **Go 1.24 and 1.25 have no NIST-curve hybrids**; nor does NSS up to 3.112.
- BoringSSL has no releases and was not tested here. Ubuntu 24.04 has nothing with hybrids in its default packages (except Go from universe).
- `tls13_peer.py` does not verify the CertificateVerify or the certificate of the other end (it does verify the Finished).
- Only TLS 1.3 over TCP; no DTLS.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
