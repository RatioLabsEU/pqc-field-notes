# Pure ML-KEM key exchange in TLS 1.3 (draft-ietf-tls-mlkem-11)

Defined cases for the pure ML-KEM groups `MLKEM512`, `MLKEM768` and `MLKEM1024`, each with the response that the draft requires, against servers and clients built from source. It fills the gap left by [`../hybrid`](../hybrid/), which covers only the hybrid groups. No fuzzing and no crash hunting; nothing crashed.

## The standard

`draft-ietf-tls-mlkem-11` (Connolly, 17-09-2026, expires 21-03-2027), from `https://www.ietf.org/archive/id/draft-ietf-tls-mlkem-11.txt`, read in full; sha256 `4c4882d49acb16e3a997c83e5845f51c2211c39b80f3d44c803825031e1bf5cc`.

- It is a **draft** ("work in progress") and its intended status is **Informational**. Its MUSTs are those of the draft: below, "does not conform" means "does not meet a MUST of draft -11".
- Groups (§4.1): `mlkem512(0x0200)`, `mlkem768(0x0201)`, `mlkem1024(0x0202)`. Sizes (§3): encapsulation key 800/1184/1568 B, ciphertext 768/1088/1568 B.

The three MUSTs that can be tested from outside (§4.2):

| | Who | Text | Alert |
|---|---|---|---|
| R1 | Server | "For all parameter sets, the server MUST perform the encapsulation key check described in Section 7.2 of [FIPS203] on the client's encapsulation key, and abort with an illegal_parameter alert if it fails." | `illegal_parameter` (47, `02 2f`) |
| R2 | Client | "For all parameter sets, the client MUST check if the ciphertext length matches the selected parameter set, and abort with an illegal_parameter alert if it fails." | `illegal_parameter` |
| R3 | Both | "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted with an internal_error alert." | `internal_error` (80, `02 50`) |

FIPS 203 §7.2 has two checks: type (exact length `384k+32`) and modulus (`ek` = `ByteEncode12(ByteDecode12(ek))`, that is, no coefficient ≥ 3329). So an encapsulation key one byte short or long falls under R1, as does one with a coefficient of 3329 or 4095. No case here falls under R3: ML-KEM has implicit rejection, and a ciphertext of the right length always yields a (different) secret, which then fails at the Finished. RFC 9846 §6.2: "abort with an X alert" means "MUST send alert X if it sends any alert". The other MUST of §4.2 ("MUST NOT reuse randomness…") cannot be seen from outside with defined cases and was not tested.

## What each stack supports

Checked in the code and confirmed with a complete handshake (the control case). The commits are those of the published logs ([`../results/pure/`](../results/pure/)), with the commit of the first run where a branch has moved. The file and line references in this README were read at the commits of the first run.

| Stack | Version tested (commit) | Pure groups | How they are enabled |
|---|---|---|---|
| OpenSSL | master `2c112b259312` (first run: `bcec9790eb3c`); 3.6.5 `c8bd5a571085`; 3.5.9 `45e844fa2a14` | 512, 768, 1024 | `-groups MLKEM512:MLKEM768:MLKEM1024` |
| BoringSSL | main `a003590712db` (first run: `6808336722d5`) | 1024 only | `-curves MLKEM1024` |
| wolfSSL | master `8d2d1d57fa46` (says 5.9.4 in `version.h`; first run: `a1c56138d9d0`) | 512, 768, 1024 | **needs `--enable-tls-mlkem-standalone`** at build time ("default: disabled", `configure.ac:2361-2364`); then `--pqc ML_KEM_x` |
| Go | 1.27.3 | 1024 only (`tls.MLKEM1024`) | `CurvePreferences` |
| rustls | 0.23.46 + aws-lc-rs 1.19.0 | 768 and 1024 | `kx_group::MLKEM768`, `MLKEM1024` |
| NSS | master `5eae8b16c663` (3.135) + NSPR 4.41 | 1024 only | `-I MLKEM1024` and also the policy `allow=mlkem1024`: it ships disabled for TLS ("applications must opt in", `lib/util/secoid.c`) |
| Botan | master `3ee5a99b7be8` (3.15.0, unreleased; first run: `7b9671d4a13e`) | 512, 768, 1024 | policy `key_exchange_groups = ML-KEM-…` |

**No pure ML-KEM in TLS** (not tested):

- **GnuTLS** 3.8.14 (latest release) and master (`2cb4201bf7f1`, 25-11-2026): `lib/algorithms/groups.c` defines MLKEM768 and MLKEM1024 only as parts of the hybrids, without a `tls_id` ("absense of .tls_id means that this group alone cannot be used in TLS").
- **LibreSSL** 4.4.1 (release tarball, sha256 `290cdf1b53c086255dc302f118b98602a444e9ae6d11e9bfdd8c9b1b60aa3a22`): only `X25519MLKEM768` (`ssl/t1_lib.c:312`).
- **mbedTLS** development `0e2cc5fdac71`: no ML-KEM in `library/` or `include/`.

`build.sh clones` fetches mbedTLS so that its source can be read; LibreSSL and GnuTLS master were read from the release tarball and the GitLab repository, outside these scripts. `build.sh` also has a `gnutls` step (GnuTLS 3.8.14 with leancrypto 1.9.1 and nettle 3.10.2; tarball sha256 `7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a`); for this directory only its source was needed. The GnuTLS tarball is fetched from `$GNUTLS_MIRROR` (by default `https://www.gnupg.org/ftp/gcrypt/gnutls`, a mirror of the official GnuTLS release area): compare the sha256 that `build.sh` writes to `/tmp/tls13-pure/downloads/sha256_gnutls.txt` with the one above.

`build.sh` clones the current head of each development branch with `--depth 1` (OpenSSL 3.6 and 3.5: the highest tag) and records the commit it built in `/tmp/tls13-pure/inst/<name>/VERSION`; a later run builds later code unless you check out the commits above.

## What is tested

`tls13_peer.py` is a hand-written TLS 1.3 peer that extends [`../recheck/tls13_recheck_peer.py`](../recheck/): MLKEM512 (with kyber-py 1.2.0, because pyca/cryptography 50.0.2 does not have it; 768 and 1024 with pyca), the client side for pure groups, and the defect `coef_last`. Before sending each defective encapsulation key, the script checks that it really fails FIPS 203 §7.2 (and that the good one passes).

| Side under test | Cases (2 repetitions each) | Requires |
|---|---|---|
| Server (tested with the `tls13_peer.py` client) | `normal` (control); `short` (ek 1 B short); `extra_end` (1 B long); `coef` (coefficient 0 = 3329); `coef4095` (coefficient 0 = 4095); `coef_last` (last coefficient = 3329) | R1: `illegal_parameter` |
| Client (tested with the `tls13_peer.py` server) | `normal` (control); `ct_short` (ciphertext 1 B short); `ct_long` (1 B long, `00`); `extra_end_random16` (correct + 16 random bytes at the end). The lengths of the entry and of the extension are always consistent | R2: `illegal_parameter` |
| Classical controls (both sides) | X25519 and P-256: `normal`, ±1 B (`short`/`extra_end` on the server side, `ecdhe_short`/`ecdhe_long` on the client side), X25519 all zero (`ecdhe_zero`), point off the curve (`ecdhe_off_curve`) | to see whether a behaviour is specific to ML-KEM |

Captures: what `tls13_peer.py` receives and, separately, `strace -f -e write,writev,sendto,sendmsg -xx` of the process under test. The test server pauses 0.5 s after the ServerHello so that the client's alert arrives before the rest of the flight. The server under test listens on a different port for each case (6201-6400; Botan's server cannot reopen a port in TIME_WAIT). The OpenSSL client is not run here: it is covered by step `b2` of [`../recheck`](../recheck/).

Check of the script (`smoke`): `tls13_peer.py` against itself completes the handshake in MLKEM512/768/1024, x25519 and secp256r1, and its own FIPS 203 §7.2 checks are exercised. In every stack the `normal` case completes the handshake (Finished verified in both directions and application data) with the same script that then sends the defect.

## Files

| File | What it does |
|---|---|
| `build.sh` | Clones and builds each implementation in `/tmp/tls13-pure` and writes `inst/<name>/VERSION`; `certs` makes the test certificates (ECDSA P-256 for `tls13_peer.py`, RSA-2048 for the servers under test) |
| `run.sh` | `prepare` (NSS database with the ML-KEM-1024 policy, Botan policy), `smoke`, `srv:<impl>`, `cli:<impl>` |
| `tls13_peer.py` | The hand-written TLS 1.3 peer (`cert`, `server`, `client`) |
| `table.py` | One row per case from the logs, with what the peer saw, the alert in strace and the assessment |
| `go_tls/main.go` | Minimal server and client on Go's `crypto/tls` |
| `rustls_tls/` | Minimal server and client on rustls 0.23.46 with aws-lc-rs |
| `nss_probe.sh` | Build probe for NSS (not a test case): `tstclnt` with MLKEM1024 and with `secp384r1mlkem1024`, with and without the database |

## Requirements and use

Linux x86_64 with git, curl, python3 (with venv), gcc, g++, cmake, make, perl, autoconf, automake, libtool, strace and `unshare` (user namespaces); Go 1.27.3 and rustup/cargo for the Go and rustls programs; the system `openssl` command for the RSA certificate. Everything lives in `/tmp/tls13-pure`; nothing is installed system-wide. The directory that reuses these builds ([`../../tls13-hybrid-older-releases`](../../tls13-hybrid-older-releases/)) expects them there.

```sh
bash build.sh venv clones certs openssl-master openssl-3.6 openssl-3.5 boringssl wolfssl go rustls botan nss
bash run.sh prepare smoke
bash run.sh srv:openssl-master srv:openssl-3.6 srv:openssl-3.5 \
     srv:boringssl cli:boringssl srv:wolfssl cli:wolfssl srv:go cli:go srv:rustls cli:rustls \
     srv:nss cli:nss srv:botan cli:botan
/tmp/tls13-pure/venv/bin/python -I table.py /tmp/tls13-pure/logs > /tmp/tls13-pure/logs/table.md
```

`run.sh` re-launches itself with `unshare -rn`: every server and client runs in a network namespace of its own in which only `127.0.0.1` exists. Only `build.sh` uses the network, to download code (clones, tarballs, pip, crates).

## Expected output

We first ran these tests on 26 November 2026; the logs in [`../results/pure/`](../results/pure/) are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

Every cell is 2 repetitions per case and group, with the same response in all of them.

| Stack | Groups | Server (R1: ek ±1 B, coefficient 3329/4095/last) | Client (R2: ciphertext ±1 B, +16 B) | Classical controls |
|---|---|---|---|---|
| OpenSSL master / 3.6.5 / 3.5.9 | 512, 768, 1024 | conforms (`02 2f` in the 15 cases of each version) | not run here (see `../recheck`, step `b2`) | server: `illegal_parameter` |
| BoringSSL main | 1024 | conforms | **wrong alert**: `internal_error` in the 3 cases | client: `internal_error` also with X25519 and P-256 |
| wolfSSL master | 512, 768, 1024 | conforms | conforms | client: `illegal_parameter`; server: ServerHello and close without alert (below) |
| Go 1.27.3 | 1024 | conforms | conforms | `illegal_parameter` on both sides |
| rustls 0.23.46 | 768, 1024 | conforms | conforms | `illegal_parameter` on both sides |
| NSS master (3.135) | 1024 | conforms | conforms | `illegal_parameter` on both sides |
| Botan master (3.15.0, unreleased) | 512, 768, 1024 | conforms | conforms | `illegal_parameter` on both sides |

- **BoringSSL client.** With an MLKEM1024 ciphertext of 1567 B, 1569 B or 1568+16 B it aborts, correctly, but with `15 03 03 00 02 02 50` (`internal_error`). strace shows `\x14\x03\x03\x00\x01\x01\x15\x03\x03\x00\x02\x02\x50`: change_cipher_spec and the alert in a single write. Code (main `6808336722d5`): `MLKEM1024KeyShare::Decap` (`ssl/ssl_key_share.cc:326-341`) correctly sets `SSL_AD_ILLEGAL_PARAMETER` (line 336) when `MLKEM1024_decap` rejects the length; `ssl_ext_key_share_parse_serverhello` then overwrites it: `ssl/extensions.cc:2552-2553`, `*out_alert = SSL_AD_INTERNAL_ERROR;`. It does the same with X25519 of 31/33 B and with P-256 off the curve or of the wrong length, so it is not specific to ML-KEM. Its own test runner does not see it: in `ssl/test/runner/curve_tests.go:90-96`, when BoringSSL is a TLS 1.3 client the runner cannot read the plaintext alert and only expects "bad record MAC".
- **wolfSSL server, classical controls** (outside ML-KEM): with X25519 of 31/33 B, X25519 all zero or P-256 off the curve it sends ServerHello and change_cipher_spec, then detects "Bad ECC Peer Key" (-352) and closes without an alert. It aborts; only the alert is missing (a SHOULD of RFC 9846 §6.2). The pure ML-KEM groups do not have this issue: it aborts before the ServerHello with `illegal_parameter`.

`table.py` marks the pure-group cases as `conforms`, `wrong alert (MUST)` and so on, the controls as `control: ok`, and the classical groups as `classical control`.

## Build pitfalls (fixed before the runs that count)

- **wolfSSL** without `--enable-tls-mlkem-standalone`: the control fails with `handshake_failure`.
- **Botan as a client** must trust the test certificate (`--trusted-cas`); without it the defective cases already gave `illegal_parameter`, but the control did not complete.
- **NSS** needs the `allow=mlkem1024` policy (`run.sh prepare`) and its own softoken: `softokn3` and `freeblpriv3` are loaded with dlopen, and if they are not built NSS silently loads the system softoken (NSS 3.98 on Ubuntu, without ML-KEM-1024) and fails with `SEC_ERROR_NO_TOKEN`, even in the hybrid `secp384r1mlkem1024`. `build.sh` builds them through a ninja wrapper; `nss_probe.sh` shows the difference.
- **Botan** was re-run in full after we removed a process left over from an interrupted session that shared temporary files.
- strace must trace `writev`: in our first rustls round it did not, and the alert did not show (`run.sh` traces it).

## Limits

- The standard is a draft (-11, Informational). If the text of §4.2 changes, so does the reading.
- The OpenSSL client is not run here; see [`../recheck`](../recheck/).
- Programs: each project's example programs (`s_server`, `bssl`, the wolfSSL examples, `selfserv`/`tstclnt`, `botan tls_*`) and minimal programs of our own for Go and rustls. No real applications.
- wolfSSL only with `--enable-tls-mlkem-standalone`; NSS only with the `allow=mlkem1024` policy. In the other stacks the groups were enabled explicitly; we did not check what each one offers by default.
- TLS 1.3 over TCP only. No DTLS.
- MLKEM512 only where it exists (OpenSSL, wolfSSL, Botan).
- `tls13_peer.py` does not verify the server's CertificateVerify or certificate (it does verify the Finished).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
