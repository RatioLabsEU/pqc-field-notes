#!/usr/bin/env python3
"""Hybrid key exchange tests · full check with tlsfuzzer: a TLS 1.3 handshake with a NIST-curve hybrid group whose
ECDHE share uses the "hybrid" point encoding (prefix 0x06/0x07, valid point).
If the server accepts it, the handshake completes (tlsfuzzer verifies the server Finished and receives application
data), which proves it used that point. If it rejects it, the alert is recorded.

Usage: python hybrid_point_handshake.py <port> <tlslite group: secp256r1mlkem768|secp384r1mlkem1024|secp256r1>

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import sys
import traceback

from tlsfuzzer.runner import Runner
from tlsfuzzer.messages import Connect, ClientHelloGenerator, FinishedGenerator, ApplicationDataGenerator, AlertGenerator
from tlsfuzzer.expect import ExpectServerHello, ExpectChangeCipherSpec, ExpectEncryptedExtensions, ExpectCertificate, \
    ExpectCertificateVerify, ExpectFinished, ExpectApplicationData, ExpectAlert, ExpectClose, ExpectNewSessionTicket
from tlslite.constants import CipherSuite, AlertLevel, AlertDescription, GroupName, ExtensionType, SignatureScheme
from tlslite.extensions import ClientKeyShareExtension, SupportedVersionsExtension, SupportedGroupsExtension, \
    SignatureAlgorithmsExtension, SignatureAlgorithmsCertExtension
from tlsfuzzer.helpers import key_share_gen, SIG_ALL

port = int(sys.argv[1])
group = getattr(GroupName, sys.argv[2])
ks = key_share_gen(group, point_format="hybrid")
off = 0  # the ECDHE share comes first in both NIST hybrids, and is all of it in secp256r1
print("ECDHE share sent: prefix 0x%02x, %d bytes of key_share" % (ks.key_exchange[off], len(ks.key_exchange)))
assert ks.key_exchange[off] in (6, 7)

ext = {
    ExtensionType.key_share: ClientKeyShareExtension().create([ks]),
    ExtensionType.supported_versions: SupportedVersionsExtension().create([(3, 4)]),
    ExtensionType.supported_groups: SupportedGroupsExtension().create([group]),
    ExtensionType.signature_algorithms: SignatureAlgorithmsExtension().create(
        [SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pss_pss_sha256, SignatureScheme.ecdsa_secp256r1_sha256]),
    ExtensionType.signature_algorithms_cert: SignatureAlgorithmsCertExtension().create(SIG_ALL),
}
c = Connect("127.0.0.1", port)
n = c.add_child(ClientHelloGenerator([CipherSuite.TLS_AES_128_GCM_SHA256], extensions=ext))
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
n = n.next_sibling.add_child(AlertGenerator(AlertLevel.warning, AlertDescription.close_notify))
n = n.add_child(ExpectAlert())
n.next_sibling = ExpectClose()
try:
    Runner(c).run()
    print("RESULT: handshake COMPLETE with the point in hybrid encoding (server Finished verified, application data received)")
except Exception as e:
    print("RESULT: does not complete: %s" % str(e).splitlines()[0][:300])
