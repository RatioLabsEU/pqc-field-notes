| Side under test | Impl. | Group | Case | Repetitions (what tls13_peer saw) | Alert written (strace) | Assessment |
|---|---|---|---|---|---|---|
| client | gnutls-3.8.10 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.10 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.10 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.10 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.10 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.10 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.10 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.10 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.10 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.10 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.10 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.13 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.13 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.13 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.13 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.13 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.13 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.9 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | gnutls-3.8.9 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | gnutls-3.8.9 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.9 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | gnutls-3.8.9 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | gnutls-3.8.9 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.0 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.0 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.0 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.0 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.0 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.0 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.13 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.13 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.13 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.13 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.13 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.13 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.13 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.13 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.4 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.4 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.4 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.4 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.24.4 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.4 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.24.4 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.24.4 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.25.3 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.25.3 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.25.3 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.25.3 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.25.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.25.3 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.25.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.25.3 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.26.0 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.26.0 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | go-1.26.0 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.26.0 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go-1.26.0 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | go-1.26.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.26.0 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | go-1.26.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go-1.26.0 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.105 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.105 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.105 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.105 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.105 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.105 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.105 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.105 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.110 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.110 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.110 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.110 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.110 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.110 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.110 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.110 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.112 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.112 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.112 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.112 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.112 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.112 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.112 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.112 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.120 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.120 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | nss-3.120 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.120 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss-3.120 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | nss-3.120 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.120 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | nss-3.120 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss-3.120 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0 | x25519 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | openssl-3.5.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0_round2 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0_round2 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.0_round2 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0_round2 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0_round2 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0_round2 | x25519 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | openssl-3.5.0_round2 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.0_round2 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0_round2 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.0_round2 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.1 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.1 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.1 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.1 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.1 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.1 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.5 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-3.5.5 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-3.5.5 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.5 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-3.5.5 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-3.5.5 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-4.0.3 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | openssl-4.0.3 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | openssl-4.0.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-4.0.3 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | openssl-4.0.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | openssl-4.0.3 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-go-1.27.3 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-go-1.27.3 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-go-1.27.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | ref-go-1.27.3 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | ref-go-1.27.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-go-1.27.3 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-nss-3.135 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-nss-3.135 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-nss-3.135 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | ref-nss-3.135 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | ref-nss-3.135 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-nss-3.135 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-openssl-3.5.9 | X25519MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | X25519MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | X25519MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | extra_end | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| client | ref-openssl-3.5.9 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | ref-openssl-3.5.9 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | ref-openssl-3.5.9 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-openssl-3.5.9 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-rustls-0.23.46 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-rustls-0.23.46 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | ref-rustls-0.23.46 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | ref-rustls-0.23.46 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-rustls-0.23.46 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-wolfssl-master | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | ref-wolfssl-master | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | ref-wolfssl-master | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | ref-wolfssl-master | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | ref-wolfssl-master | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | ref-wolfssl-master | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | rustls-0.23.22 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls-0.23.22 | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls-0.23.22 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls-0.23.22 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls-0.23.22 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | rustls-0.23.22 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | rustls-0.23.22 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls-0.23.22 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable | X25519MLKEM768 | ct_short | ERROR in the test server: ValueError('An ML-KEM-768 public key is 1184 bytes lon; alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | wrong alert (MUST) |
| client | wolfssl-v5.8.0-stable | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | X25519MLKEM768 | ecdhe_zero | ERROR in the test server: ValueError('An ML-KEM-768 public key is 1184 bytes lon; alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | wrong alert (MUST) |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.8.0-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable | secp256r1 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | classical control |
| client | wolfssl-v5.8.0-stable | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | normal | ERROR in the test server: ValueError('An ML-KEM-768 public key is 1184 bytes lon; handshake complete (x2) | — | CONTROL FAILED |
| client | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | ct_long | ERROR in the test server: ValueError('An ML-KEM-768 public key is 1184 bytes lon; alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | wrong alert (MUST) |
| client | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.8.0-stable_round2 | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable_round2 | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable_round2 | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable_round2 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable_round2 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.8.0-stable_round2 | secp256r1 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | classical control |
| client | wolfssl-v5.8.0-stable_round2 | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.8.0-stable_round2 | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.0-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.0-stable | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | DOES NOT ABORT: continued with another secret (MUST) |
| client | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.0-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.0-stable | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.0-stable | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.0-stable | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.0-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.0-stable | secp256r1 | ecdhe_off_curve | continued and encrypted with another secret (x2) | — | classical control |
| client | wolfssl-v5.9.0-stable | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.0-stable | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.1-stable | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.1-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.1-stable | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.1-stable | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.1-stable | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.4-stable | X25519MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | X25519MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| client | wolfssl-v5.9.4-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.4-stable | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl-v5.9.4-stable | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl-v5.9.4-stable | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.10 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.10 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.10 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.10 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.10 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.10 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.10 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.10 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.10 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.13 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.13 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.13 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.13 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.13 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.13 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.13 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.13 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.13 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.9 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.9 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | gnutls-3.8.9 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | gnutls-3.8.9 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.9 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.9 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.9 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | gnutls-3.8.9 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | gnutls-3.8.9 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.0 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.0 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.0 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.0 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.0 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.0 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.0 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.13 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.13 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.13 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.13 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.13 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.13 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.13 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.13 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.13 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.13 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.13 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.4 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.4 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.4 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.4 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.4 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.24.4 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.4 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.4 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.4 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.24.4 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.24.4 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.25.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.25.3 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.25.3 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.25.3 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.25.3 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.25.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.25.3 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.25.3 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.25.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.25.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.25.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.26.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.26.0 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.26.0 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | go-1.26.0 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.26.0 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go-1.26.0 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | go-1.26.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.26.0 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.26.0 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.26.0 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go-1.26.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | go-1.26.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.105 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.105 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.105 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.105 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.105 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.105 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.105 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.105 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.105 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.105 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.105 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.110 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.110 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.110 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.110 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.110 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.110 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.110 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.110 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.110 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.110 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.110 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.112 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.112 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.112 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.112 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.112 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.112 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.112 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.112 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.112 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.112 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.112 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.120 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.120 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.120 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | nss-3.120 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.120 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss-3.120 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | nss-3.120 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.120 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.120 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.120 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss-3.120 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | nss-3.120 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.0 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0 | x25519 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| server | openssl-3.5.0 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0_round2 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0_round2 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | X25519MLKEM768 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.0_round2 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.0_round2 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0_round2 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0_round2 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.0_round2 | x25519 | ecdhe_zero | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| server | openssl-3.5.0_round2 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.0_round2 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.1 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.1 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.1 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.1 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.1 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.1 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.1 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.1 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.1 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.5 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.5 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5.5 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-3.5.5 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.5 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.5 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.5 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5.5 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5.5 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-4.0.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-4.0.3 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-4.0.3 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | openssl-4.0.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-4.0.3 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-4.0.3 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-4.0.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-4.0.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-4.0.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-go-1.27.3 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-go-1.27.3 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-go-1.27.3 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-go-1.27.3 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | ref-go-1.27.3 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-go-1.27.3 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-go-1.27.3 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-go-1.27.3 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | ref-go-1.27.3 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-nss-3.135 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-nss-3.135 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-nss-3.135 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-nss-3.135 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | ref-nss-3.135 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-nss-3.135 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-nss-3.135 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-nss-3.135 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | ref-nss-3.135 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-openssl-3.5.9 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-openssl-3.5.9 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP256r1MLKEM768 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-openssl-3.5.9 | SecP384r1MLKEM1024 | ecdhe_06 | handshake complete (x2) | — | informational (not fixed by the standard) |
| server | ref-openssl-3.5.9 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | ref-openssl-3.5.9 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-openssl-3.5.9 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-openssl-3.5.9 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-openssl-3.5.9 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | ref-openssl-3.5.9 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-rustls-0.23.46 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-rustls-0.23.46 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-rustls-0.23.46 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-rustls-0.23.46 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | ref-rustls-0.23.46 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-rustls-0.23.46 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-rustls-0.23.46 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-rustls-0.23.46 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | ref-rustls-0.23.46 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | ref-wolfssl-master | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-wolfssl-master | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | ref-wolfssl-master | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | ref-wolfssl-master | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | ref-wolfssl-master | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | ref-wolfssl-master | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | ref-wolfssl-master | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | ref-wolfssl-master | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | ref-wolfssl-master | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | rustls-0.23.22 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | rustls-0.23.22 | X25519MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls-0.23.22 | X25519MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls-0.23.22 | X25519MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls-0.23.22 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls-0.23.22 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | rustls-0.23.22 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls-0.23.22 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls-0.23.22 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls-0.23.22 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | rustls-0.23.22 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | wolfssl-v5.8.0-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | X25519MLKEM768 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.8.0-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable_round2 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable_round2 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | coef | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.8.0-stable_round2 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.8.0-stable_round2 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable_round2 | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable_round2 | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable_round2 | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.8.0-stable_round2 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.8.0-stable_round2 | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.0-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.0-stable | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | X25519MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.9.0-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | DOES NOT ABORT (MUST) |
| server | wolfssl-v5.9.0-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.0-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.0-stable | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.0-stable | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.0-stable | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.0-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.0-stable | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.1-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.1-stable | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | X25519MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.1-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.1-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.1-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.1-stable | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.1-stable | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.1-stable | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.1-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.1-stable | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | X25519MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.4-stable | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable_round2 | X25519MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable_round2 | X25519MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | X25519MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | X25519MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | X25519MLKEM768 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable_round2 | SecP256r1MLKEM768 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | short | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | extra_end | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | coef | closed without alert (x2) | — | aborts without alert / no answer (SHOULD) |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl-v5.9.4-stable_round2 | SecP384r1MLKEM1024 | ecdhe_06 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | informational (not fixed by the standard) |
| server | wolfssl-v5.9.4-stable_round2 | x25519 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable_round2 | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable_round2 | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable_round2 | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl-v5.9.4-stable_round2 | secp256r1 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl-v5.9.4-stable_round2 | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
