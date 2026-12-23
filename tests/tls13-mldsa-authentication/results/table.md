# ML-DSA authentication in TLS 1.3 · case-by-case table

Generated with `table.py` from the logs of `run.sh`. "client" = the client under test receives the certificate and the CertificateVerify of `tls13_mldsa_peer.py`; "server" = the server under test, with client authentication required, receives those of the `tls13_mldsa_peer.py` client. In brackets, the key under which the server alert arrived when it is not the expected application key (`s_hs`).

## cli_boringssl.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_ku | of the key | normal | all | illegal_parameter / illegal_parameter | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_ku | of the key | normal | all | illegal_parameter / illegal_parameter | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_ku | of the key | normal | all | illegal_parameter / illegal_parameter | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter / illegal_parameter | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | illegal_parameter / illegal_parameter | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |

## cli_gnutls.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | internal_error / internal_error | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | internal_error / internal_error | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | internal_error / internal_error | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter / illegal_parameter | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | internal_error / internal_error | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |

## cli_go.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decode_error / decode_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |

## cli_nss.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_ku | of the key | normal | all | certificate_unknown / certificate_unknown | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_ku | of the key | normal | all | certificate_unknown / certificate_unknown | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_ku | of the key | normal | all | certificate_unknown / certificate_unknown | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf44 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter / illegal_parameter | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter / illegal_parameter | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | certificate_unknown / certificate_unknown | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |

## cli_openssl-3.5.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [plaintext] / handshake_failure [plaintext] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## cli_openssl-3.6.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [plaintext] / handshake_failure [plaintext] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## cli_openssl-master.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [plaintext] / bad_certificate [plaintext] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [plaintext] / handshake_failure [plaintext] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [plaintext] / decrypt_error [plaintext] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [plaintext] / illegal_parameter [plaintext] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [plaintext] / unsupported_certificate [plaintext] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## cli_rustls.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44 | mldsa65 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa44 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf87 | mldsa65 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa87 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter / illegal_parameter | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | decrypt_error / decrypt_error | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with decrypt_error) |
| leafec_null_sig | of the key | normal | all | decrypt_error / decrypt_error | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leafec_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |

## cli_wolfssl-5.9.4.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf44_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf65_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf87_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44 | mldsa65 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf65 | mldsa44 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf87 | mldsa65 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf65 | mldsa87 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | **DOES NOT CONFORM (accepts)** |
| leafec_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leafec_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |

## cli_wolfssl.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf44_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf65_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf87_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44 | mldsa65 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa44 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf87 | mldsa65 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa87 | normal | all | decrypt_error / decrypt_error | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error / decrypt_error | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | decrypt_error / decrypt_error | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with decrypt_error) |
| leafec_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leafec_ku | of the key | normal | all | bad_certificate / bad_certificate | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |

## srv_boringssl.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_ku | of the key | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_ku | of the key | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_ku | of the key | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with illegal_parameter (not a certificate-related alert; RFC 9846 §4.5.1.2) |

## srv_gnutls.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | internal_error [s_ap] / internal_error [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | internal_error [s_ap] / internal_error [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | internal_error [s_ap] / internal_error [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | internal_error [s_ap] / internal_error [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects with internal_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |

## srv_go.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | unknown_ca [s_ap] / unknown_ca [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (unknown_ca) |
| leaf44_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | unknown_ca [s_ap] / unknown_ca [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (unknown_ca) |
| leaf65_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decode_error [s_ap] / decode_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decode_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | unknown_ca [s_ap] / unknown_ca [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (unknown_ca) |
| leaf87_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |

## srv_nss.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf44_null_sig | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_ku | of the key | normal | all | certificate_unknown [s_ap] / certificate_unknown [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf65_null_sig | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_ku | of the key | normal | all | certificate_unknown [s_ap] / certificate_unknown [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf87_null_sig | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_ku | of the key | normal | all | certificate_unknown [s_ap] / certificate_unknown [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | certificate_unknown [s_ap] / certificate_unknown [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (certificate_unknown) |

## srv_openssl-3.5.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [s_ap] / handshake_failure [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## srv_openssl-3.6.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [s_ap] / handshake_failure [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## srv_openssl-master.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |
| leaf44 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa44 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf87 | mldsa65 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | mldsa87 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with illegal_parameter) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | handshake_failure [s_ap] / handshake_failure [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (handshake_failure) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | illegal_parameter [s_ap] / illegal_parameter [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with illegal_parameter) |
| leafec_null_sig | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leafec_ku | of the key | normal | all | unsupported_certificate [s_ap] / unsupported_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (unsupported_certificate) |

## srv_rustls.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf44_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf65_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leaf87_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44 | mldsa65 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa44 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf87 | mldsa65 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa87 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | of the key | normal | limited | ACCEPTS / ACCEPTS | complete (control of the limited list) | control ok |
| leaf44 | of the key | normal | limited | illegal_parameter [s_ap] / illegal_parameter [s_ap] | not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2) | rejects (illegal_parameter) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with decrypt_error) |
| leafec_null_sig | of the key | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects with decrypt_error (not a certificate-related alert; RFC 9846 §4.5.1.2) |
| leafec_ku | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | accepts (not fixed) |

## srv_wolfssl-5.9.4.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf44_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf65_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf87_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44 | mldsa65 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf65 | mldsa44 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf87 | mldsa65 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leaf65 | mldsa87 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | **DOES NOT CONFORM (accepts)** |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | ACCEPTS / ACCEPTS | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | **DOES NOT CONFORM (accepts)** |
| leafec_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leafec_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |

## srv_wolfssl.log

| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |
|---|---|---|---|---|---|---|
| leaf44 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf44 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf44_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf44_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf44_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf65 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf65 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf65_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf65_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf65_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf87 | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leaf87 | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | ctx | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87 | of the key | hash | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leaf87_null_spki | of the key | normal | all | ACCEPTS / ACCEPTS | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | accepts (not fixed) |
| leaf87_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leaf87_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |
| leaf44 | mldsa65 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa44 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf87 | mldsa65 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leaf65 | mldsa87 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 §3.6.2: a key of another length "shall return false"). Alert: decrypt_error on the strict reading; illegal_parameter is also defensible | conforms (rejects with decrypt_error) |
| leafec | of the key | normal | all | ACCEPTS / ACCEPTS | complete | control ok |
| leafec | of the key | sig_short | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | of the key | sig_long16 | all | decrypt_error [s_ap] / decrypt_error [s_ap] | decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2) | conforms |
| leafec | ecdsa_secp384r1_sha384 | normal | all | decrypt_error [s_ap] / decrypt_error [s_ap] | must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is P-256); ECDSA control of the scheme case | conforms (rejects with decrypt_error) |
| leafec_null_sig | of the key | normal | all | closed without alert / closed without alert | not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert | rejects without alert |
| leafec_ku | of the key | normal | all | bad_certificate [s_ap] / bad_certificate [s_ap] | not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert | rejects (bad_certificate) |

