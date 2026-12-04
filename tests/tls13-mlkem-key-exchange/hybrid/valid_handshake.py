#!/usr/bin/env python3
"""Hybrid key exchange tests · full and valid handshake with tlsfuzzer (control), independent of how the application
answers: it ends when the first application data record arrives. It is there for echo servers (Botan tls_server)
that send the request back in several records, which test-tls13-mlkem.py does not accept.
tlsfuzzer verifies the server Certificate, CertificateVerify and Finished before that point.

Usage: python valid_handshake.py <port> <tlslite group> [hrr] [cookie]

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import sys

from tlsfuzzer.runner import Runner
from tlsfuzzer.messages import Connect, ClientHelloGenerator, FinishedGenerator, ApplicationDataGenerator, \
    ch_cookie_handler
from tlsfuzzer.expect import ExpectServerHello, ExpectChangeCipherSpec, ExpectEncryptedExtensions, ExpectCertificate, \
    ExpectCertificateVerify, ExpectFinished, ExpectApplicationData, ExpectNewSessionTicket, ExpectHelloRetryRequest
from tlslite.constants import CipherSuite, GroupName, ExtensionType, SignatureScheme
from tlslite.extensions import ClientKeyShareExtension, SupportedVersionsExtension, SupportedGroupsExtension, \
    SignatureAlgorithmsExtension, SignatureAlgorithmsCertExtension
from tlsfuzzer.helpers import key_share_gen, SIG_ALL

port = int(sys.argv[1])
group = getattr(GroupName, sys.argv[2])
hrr = "hrr" in sys.argv[3:]
cookie = "cookie" in sys.argv[3:]


def extensions(shares):
    return {
        ExtensionType.key_share: ClientKeyShareExtension().create(shares),
        ExtensionType.supported_versions: SupportedVersionsExtension().create([(3, 4)]),
        ExtensionType.supported_groups: SupportedGroupsExtension().create([group]),
        ExtensionType.signature_algorithms: SignatureAlgorithmsExtension().create(
            [SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pss_pss_sha256,
             SignatureScheme.ecdsa_secp256r1_sha256]),
        ExtensionType.signature_algorithms_cert: SignatureAlgorithmsCertExtension().create(SIG_ALL),
    }


c = Connect("127.0.0.1", port)
if hrr:
    n = c.add_child(ClientHelloGenerator([CipherSuite.TLS_AES_128_GCM_SHA256], extensions=extensions([])))
    n = n.add_child(ExpectHelloRetryRequest())
    n = n.add_child(ExpectChangeCipherSpec())
    e2 = extensions([key_share_gen(group)])
    if cookie:
        e2[ExtensionType.cookie] = ch_cookie_handler
    n = n.add_child(ClientHelloGenerator([CipherSuite.TLS_AES_128_GCM_SHA256], extensions=e2))
    n = n.add_child(ExpectServerHello())
else:
    n = c.add_child(ClientHelloGenerator([CipherSuite.TLS_AES_128_GCM_SHA256],
                                         extensions=extensions([key_share_gen(group)])))
    n = n.add_child(ExpectServerHello())
    n = n.add_child(ExpectChangeCipherSpec())
n = n.add_child(ExpectEncryptedExtensions())
n = n.add_child(ExpectCertificate())
n = n.add_child(ExpectCertificateVerify())
n = n.add_child(ExpectFinished())
n = n.add_child(FinishedGenerator())
n = n.add_child(ApplicationDataGenerator(bytearray(b"GET / HTTP/1.0\r\n\r\n")))
loop = ExpectNewSessionTicket()
n = n.add_child(loop)
n.add_child(loop)
n.next_sibling = ExpectApplicationData()
try:
    Runner(c).run()
    print("RESULT: handshake complete%s with %s (server Finished verified, application data received)" % (
        " after HRR" if hrr else "", sys.argv[2]))
except Exception as e:
    print("RESULT: does not complete: %s" % str(e).splitlines()[0][:300])
