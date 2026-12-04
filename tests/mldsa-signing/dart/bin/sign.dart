// Wycheproof ML-DSA signing vectors against the pqcrypto 0.4.4 package from pub.dev (pure Dart), through its public
// interface.
// Usage:  dart run bin/sign.dart <sign_NN.txt> <44|65|87>
//
// Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result.
//
// Public interface (lib/pqcrypto.dart exports MlDsa and DilithiumParams; lib/src/algos/dilithium/dsa.dart):
//   - MlDsa.generateKeyPairSeeded(params, seed) -> (pk, sk): ArgumentError if the seed is not 32 bytes long.
//   - The private key is the expanded key as it is (Uint8List): MlDsa.sign(sk, m, params, ctx:, rnd:) unpacks it with
//     unpackSK (lib/src/algos/dilithium/packing.dart) on every signature. There is no separate import function.
//   - sign takes a 32-byte rnd ("Pass a value only for deterministic test vectors"): without an rnd in the vector,
//     rnd = 0^32 is passed, which is what signDeterministic does; so everything is compared byte for byte.
//     ctx: ArgumentError above 255 bytes.
//   - No external mu (signInternal takes M', not mu): the "Internal" vectors are "no interface".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import 'dart:io';
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart' as pq;

Uint8List? field(String s) {
  if (s == '-') return null;
  final b = Uint8List(s.length ~/ 2);
  for (var i = 0; i < b.length; i++) {
    b[i] = int.parse(s.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return b;
}

String hex(Uint8List b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
String clean(String s) {
  s = s.replaceAll(RegExp(r'[|\r\n]'), ' ');
  return s.length > 160 ? s.substring(0, 160) : s;
}

void main(List<String> a) {
  final par = {'44': pq.DilithiumParams.mlDsa44, '65': pq.DilithiumParams.mlDsa65, '87': pq.DilithiumParams.mlDsa87}[a[1]]!;
  final out = StringBuffer();
  for (final line in File(a[0]).readAsLinesSync()) {
    final c = line.split('|');
    if (c.length < 13) continue;
    final tc = c[0], type = c[2];
    final key = field(c[3])!, msg = field(c[6]), ctx = field(c[7]), rnd = field(c[9]);
    final via = type == 'seed' ? 'seed' : 'expanded';
    if (msg == null) {
      out.writeln('$tc|nointerface|pqcrypto (Dart) does not sign with external μ|');
      continue;
    }
    try {
      final sk = type == 'seed' ? pq.MlDsa.generateKeyPairSeeded(par, key).$2 : key;
      final s = pq.MlDsa.sign(sk, msg, par, ctx: ctx ?? Uint8List(0), rnd: rnd ?? Uint8List(32));
      out.writeln('$tc|sig|${hex(s)}|$via');
    } catch (e) {
      // ArgumentError, RangeError...: the library did not sign (rejection)
      out.writeln('$tc|error|${clean('${e.runtimeType}: $e')}|$via');
    }
  }
  stdout.write(out);
}
