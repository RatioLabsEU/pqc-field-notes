# Independent re-check: OpenSSL and BoringSSL clients, and the 0x06/0x07 point

A sceptical second pass over two results of [`../hybrid`](../hybrid/): the alert that the OpenSSL and BoringSSL clients send when the server's key share is malformed, and OpenSSL's acceptance of a P-256/P-384 point in the 0x06/0x07 form. The aim was to try to disprove each result with a method that does not depend on the day-one scripts. Defined cases only, each with the response the standard requires; no fuzzing and no crash hunting.

## How the method is independent

| Day one ([`../hybrid`](../hybrid/)) | This re-check |
|---|---|
| `raw_tls.py`, `bad_server.py`, `tlslite_long_share_server.py` (tlslite-ng, kyber-py, python-ecdsa) | `tls13_recheck_peer.py`: TLS 1.3 written by hand (record layer, key schedule of RFC 9846 §7.1, HelloRetryRequest with `message_hash`, EncryptedExtensions, Certificate, ECDSA CertificateVerify, Finished). Primitives from **pyca/cryptography 50.0.2** (ML-KEM from its bundled OpenSSL 4.0.3), not kyber-py nor tlslite-ng. It imports nothing from the day-one scripts |
| alert as read by the test server | two captures: the bytes that `tls13_recheck_peer.py` receives and, separately, `strace -xx` of the `write`/`sendto` calls of the client process |
| tlsfuzzer | not used |

`tls13_recheck_peer.py` was validated with complete handshakes (Finished verified in both directions and application data) against OpenSSL master, 3.6.5 and 3.5.9 (client and server) and BoringSSL (client), in the three hybrid groups and in x25519, secp256r1 and secp384r1. Without those controls no negative result would mean anything.

## Versions we tested

The commits of the published logs ([`../results/recheck/`](../results/recheck/)), with the commit of the first run where a branch has moved:

| | Commit |
|---|---|
| OpenSSL master | `2c112b259312115ff6a880cf6a3cf47acc7f8b8d` (26-11-2026, 4.2.0-dev; first run: `bcec9790eb3c4db6afef0c1de43f5d80361ef2a6`) |
| OpenSSL 3.6.5 (latest 3.6) | `c8bd5a57108599ac650bbae77fcabe3109dab2e8` |
| OpenSSL 3.5.9 (latest 3.5) | `45e844fa2a14ec92d146bd8f5778ac130b6625fb` |
| BoringSSL main | `a003590712db258f80de823b660ee788589c98cf` (26-11-2026; first run: `6808336722d5b841f6a1b9a9c7766a5c642c021e`) |

The file and line references below were read at the commits of the first run.

`build.sh` clones the current head of each branch (or the highest 3.6.x / 3.5.x tag) with `--depth 1` and records the commit it built in `/tmp/tls13-recheck/inst/<name>/VERSION`; a later run builds later code unless you check out these commits.

## Files

| File | What it does |
|---|---|
| `build.sh` | Clones and builds in `/tmp/tls13-recheck` (virtual environment, OpenSSL master/3.6/3.5, BoringSSL). Writes `inst/<name>/VERSION` |
| `tls13_recheck_peer.py` | Hand-written TLS 1.3 peer: `cert`, `server` (server share altered: `extra_end`, `extra_end_random16`, `ct_short`, `ct_long`, `ecdhe_zero`, `ecdhe_off_curve`, `ecdhe_06`, `ecdhe_short`, `ecdhe_long`; `--pause`) and `client` (client share altered: `short`, `extra_end`, `coef`, `coef4095`, `ecdhe_zero`, `ecdhe_off_curve`, `ecdhe_06`; `--after-hrr none|valid|same`) |
| `run.sh` | Steps `certs`, `smoke`, `b`, `b2`, `c`, each inside `unshare -rn` |

## Requirements and use

Linux x86_64 with git, python3 (with venv), gcc, cmake, make, perl, strace and `unshare` (user namespaces). Everything lives in `/tmp/tls13-recheck`; nothing is installed system-wide.

```sh
bash build.sh venv openssl-master openssl-3.6 openssl-3.5 boringssl
bash run.sh certs smoke b b2 c
```

Logs go to `/tmp/tls13-recheck/logs/`: `b_client_alerts.log`, `b2_openssl_with_pure_mlkem.log` and `c_point_06.log`. The published ones are in [`../results/recheck/`](../results/recheck/).

**Network isolation.** `run.sh` re-launches itself with `unshare -rn`: a network namespace of its own in which only the `lo` interface exists. The test peer and the programs under test listen and connect on `127.0.0.1` only. The only network traffic is the cloning of code and `pip install` during `build.sh`.

## What we saw

We first ran these steps between 23:43 on 25 November 2026 and 00:03 on 26 November 2026 (CET), and the `b2` step on 26 November 2026 at 01:18, after rebuilding from scratch at the same OpenSSL commits. The logs in [`../results/recheck/`](../results/recheck/) are from a complete second run on 29 November 2026, from 18:55 CET, with the scripts as published here. Every result was the same.

### B · OpenSSL and BoringSSL clients: `internal_error`

Confirmed. In OpenSSL it is specific to the hybrid path; in BoringSSL it happens with every group. Bytes captured twice (what `tls13_recheck_peer.py` receives, and the client's `write` seen by strace):

| Client | Hybrid cases (ciphertext −1 B, +1 B, +1 B at the end, X25519 all zero, point off the curve) | Classical controls (x25519 all zero / 31 B / 33 B; P-256 and P-384 off the curve / ±1 B / 0x06) |
|---|---|---|
| OpenSSL master, 3.6.5, 3.5.9 | `write(3, "\x15\x03\x03\x00\x02\x02\x50", 7)` = `internal_error` | `15 03 03 00 02 02 2f` = `illegal_parameter` |
| BoringSSL main (X25519MLKEM768 only) | `write(3, "\x14\x03\x03\x00\x01\x01\x15\x03\x03\x00\x02\x02\x50", 13)` = change_cipher_spec + `internal_error` | the same `... 15 03 03 00 02 02 50` = `internal_error` |

Code. OpenSSL master: `ssl/statem/extensions_clnt.c:2483-2490` passes the share to `ssl_decapsulate` as it is; `ssl/s3_lib.c:5579-5583` and `5591-5593` turn any failure into `SSLfatal(s, SSL_AD_INTERNAL_ERROR, …)`. The provider does detect the error: `providers/implementations/kem/mlx_kem.c:324-328` ("wrong decapsulation input ciphertext size: 1121"), `crypto/ec/ecx_key.c:146`, `crypto/ec/ec_lib.c:913`. The classical path sets `illegal_parameter`: `ssl/t1_lib.c:5111-5114` with `extensions_clnt.c:2471`, and `ssl/s3_lib.c:5533-5537` ("the public key was probably a weak key"). In 3.5.9 `ssl_decapsulate` is at `s3_lib.c:5461` (called at `extensions_clnt.c:2031`); in 3.6.5 at `s3_lib.c:5531` (`extensions_clnt.c:2025`). BoringSSL main: `ssl/extensions.cc:2552-2553` overwrites with `SSL_AD_INTERNAL_ERROR` the alert that `Decap` had already set to `SSL_AD_ILLEGAL_PARAMETER` (`ssl/ssl_key_share.cc:274` hybrid, `95` EC, `171` X25519).

Standard. Ciphertext −1/+1 and +1 at the end: RFC 10024 §4.2, "the client MUST check if the ciphertext length matches the selected group and abort with an illegal_parameter alert if it fails"; X25519 all zero: §4.3, "… including the all-zero shared secret check for X25519, and abort the connection with an illegal_parameter alert if it fails"; point off the curve: §4.2, "… process the ECDHE part … including all validity checks, and abort with an illegal_parameter alert if it fails"; together with RFC 9846 §6.2 ("MUST send alert X if it sends any alert"). The sentence of §4.2 that asks for `internal_error` ("If ML-KEM decapsulation fails for any other reason") does not cover these cases. Every client aborts: the difference is only the alert code.

### B2 · OpenSSL client with pure ML-KEM, and a repeat

- **Pure ML-KEM:** with the server's ciphertext one byte short or one byte long, the OpenSSL client sends `internal_error` in MLKEM768 and MLKEM1024 and in the three versions (12 cases). `draft-ietf-tls-mlkem-11` asks for `illegal_parameter` for a wrong length, as RFC 10024 does. It is the same code path (`ssl_decapsulate`).
- **Repeat of step B:** the 12 hybrid cases give `internal_error` and the 7 classical ones give `illegal_parameter`, in the three versions. No difference.
- strace captures in this log: 48 of `02 50` and 21 of `02 2f`; 90 cases in all, counting the 21 normal control handshakes, all of them complete.

### C · the 0x06/0x07 point in the NIST-curve hybrids

The behaviour is confirmed; there is no unambiguous MUST against it. OpenSSL master, 3.6.5 and 3.5.9, in SecP256r1MLKEM768 and SecP384r1MLKEM1024, accept a valid point with the 0x06/0x07 prefix **in both roles** (client in step `b`, server in step `c`): complete handshake, Finished verified and data (`HTTP/1.0 200 ok` from `s_server -www`). With classical secp256r1/secp384r1 they reject it (`15 03 03 00 02 02 2f`; `s_server`: "bad key share", `ssl/statem/extensions_srvr.c:631` in master). BoringSSL has no NIST-curve hybrids; classical P-256 with 0x06 gives `internal_error`.

Code (master): the `enckey[0] != 0x04` check of the classical path (`ssl/t1_lib.c:5111-5114`) is not applied in the hybrid one; as a client, `providers/implementations/kem/mlx_kem.c:357-363` passes the EC part directly to `EVP_PKEY_set1_encoded_public_key`; as a server, loading goes through `providers/implementations/keymgmt/mlx_kmgmt.c` (`load_slot`, 340-375; not followed further).

Standard (conservative reading): RFC 10024 §4.1 and §4.2 describe the form ("the serialized value of the uncompressed ECDHE point representation", "encoded in the same way as the client share") without a BCP 14 keyword. The MUST of §4.2 refers to "all validity checks" of RFC 9846 §4.3.8.2, which lists three checks (not the point at infinity, coordinates in range, on the curve): a valid point in hybrid form passes them. The structure fixes `uint8 legacy_form = 4;`, and RFC 9846 §3.7 explains "=" as "must always be", in lower case. The strongest reading against it would be that a value other than 4 does not match the syntax and that RFC 9846 §6 then calls for `decode_error`, but that is debatable. Conclusion: a departure from the only encoding TLS 1.3 defines, and inconsistent with OpenSSL's own classical path, without an explicit MUST that forbids it.

## Expected output

- `b_client_alerts.log` and `b2_openssl_with_pure_mlkem.log`: every `normal` case ends with a complete handshake; in the defective cases the `client strace|` lines show `\x15\x03\x03\x00\x02\x02\x50` (`internal_error`) for the hybrid and pure ML-KEM groups and `\x15\x03\x03\x00\x02\x02\x2f` (`illegal_parameter`) for the classical OpenSSL controls; BoringSSL shows `\x02\x50` everywhere.
- `c_point_06.log`: `HANDSHAKE COMPLETE` for `ecdhe_06` in the two hybrid groups and an `illegal_parameter` alert for `ecdhe_06` in secp256r1 and secp384r1.

## What was not determined or not run

- B, in the first run: OpenSSL 3.6.5 and 3.5.9 were run twice (once without the pause after the ServerHello and once with the pause and strace); OpenSSL master three times (one without the pause); BoringSSL twice with the pause and strace. In a round without the pause BoringSSL closed with RST and the alert was lost (which is why `--pause` exists); that round does not count for BoringSSL. The published `run.sh` always uses the pause; the logs in `../results/recheck/` have one round of each.
- C: a 0x06/0x07 prefix with the wrong parity of Y was not tried.
- `tls13_recheck_peer.py` does not verify the CertificateVerify signature or the server's certificate (these questions do not need it); it does verify the Finished.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
