// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against pqcrypto from pub.dev (pure Dart), through its
// public interface. Usage:  dart-slhdsa <file.txt>...
//
// Interface and conventions of pqcrypto 0.4.4, read in lib/src/algos/slhdsa/slhdsa.dart:
//   SlhDsa.generateKeyPairSeeded(params, SK.seed, SK.prf, PK.seed) -> (publicKey, secretKey).
//   SlhDsa.signDeterministic(sk, msg, params, context:) (opt_rand = PK.seed) and SlhDsa.sign(sk, msg, params,
//     context:, additionalRandomness:) (given addrnd); hashSignDeterministic / hashSign with SlhDsaPreHash (the 12
//     ACVP functions). The "s" sets require allowSlowSigning: true (otherwise they throw). They throw if |ctx| > 255.
//   SlhDsa.verify(pk, msg, signature, params, context:) / hashVerify(...) -> bool ("Malformed inputs return false").
//   _signInternal / _verifyInternal are private: the "internal" groups count as "no interface".
// An exception from the library counts as a rejection; its type and message are recorded.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import 'dart:io';
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';

const name = 'pqcrypto (Dart) 0.4.4';

Uint8List h(String s) {
  final r = Uint8List(s.length ~/ 2);
  for (var i = 0; i < r.length; i++) {
    r[i] = int.parse(s.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return r;
}

String toHex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

bool equal(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

final paramSets = <String, SlhDsaParams>{
  'SLH-DSA-SHA2-128s': SlhDsaParams.sha2128s, 'SLH-DSA-SHA2-128f': SlhDsaParams.sha2128f,
  'SLH-DSA-SHA2-192s': SlhDsaParams.sha2192s, 'SLH-DSA-SHA2-192f': SlhDsaParams.sha2192f,
  'SLH-DSA-SHA2-256s': SlhDsaParams.sha2256s, 'SLH-DSA-SHA2-256f': SlhDsaParams.sha2256f,
  'SLH-DSA-SHAKE-128s': SlhDsaParams.shake128s, 'SLH-DSA-SHAKE-128f': SlhDsaParams.shake128f,
  'SLH-DSA-SHAKE-192s': SlhDsaParams.shake192s, 'SLH-DSA-SHAKE-192f': SlhDsaParams.shake192f,
  'SLH-DSA-SHAKE-256s': SlhDsaParams.shake256s, 'SLH-DSA-SHAKE-256f': SlhDsaParams.shake256f,
};

final hashes = <String, SlhDsaPreHash>{
  'SHA2-224': SlhDsaPreHash.sha224, 'SHA2-256': SlhDsaPreHash.sha256, 'SHA2-384': SlhDsaPreHash.sha384,
  'SHA2-512': SlhDsaPreHash.sha512, 'SHA2-512/224': SlhDsaPreHash.sha512224, 'SHA2-512/256': SlhDsaPreHash.sha512256,
  'SHA3-224': SlhDsaPreHash.sha3224, 'SHA3-256': SlhDsaPreHash.sha3256, 'SHA3-384': SlhDsaPreHash.sha3384,
  'SHA3-512': SlhDsaPreHash.sha3512, 'SHAKE-128': SlhDsaPreHash.shake128, 'SHAKE-256': SlhDsaPreHash.shake256,
};

/// Result: value, rejection (reason) or "no interface" (category).
class R<T> {
  final T? v;
  final String? err, none;
  R.ok(this.v) : err = null, none = null;
  R.e(this.err) : v = null, none = null;
  R.n(this.none) : v = null, err = null;
}

R<T> attempt<T>(T Function() f) {
  try {
    return R.ok(f());
  } on NoSuchMethodError {
    rethrow;
  } catch (e) {
    return R.e('${e.runtimeType}: $e'.split('\n').first);
  }
}

R<(Uint8List, Uint8List)> keygen(String j, Uint8List a, Uint8List b, Uint8List c) {
  final p = paramSets[j];
  if (p == null) return R.n('parameter set $j');
  return attempt(() {
    final (pk, sk) = SlhDsa.generateKeyPairSeeded(p, a, b, c);
    return (sk, pk);
  });
}

R<Uint8List> sign(String j, String itf, String ph, String ha, Uint8List sk, Uint8List msg, Uint8List ctx, Uint8List? ad) {
  final p = paramSets[j]!;
  if (itf == 'internal') return R.n('internal (_signInternal is private)');
  if (ph == 'preHash') {
    final r = hashes[ha];
    if (r == null) return R.n('pre-hash $ha');
    return attempt(() => ad == null
        ? SlhDsa.hashSignDeterministic(sk, msg, r, p, context: ctx, allowSlowSigning: true)
        : SlhDsa.hashSign(sk, msg, r, p, context: ctx, additionalRandomness: ad, allowSlowSigning: true));
  }
  return attempt(() => ad == null
      ? SlhDsa.signDeterministic(sk, msg, p, context: ctx, allowSlowSigning: true)
      : SlhDsa.sign(sk, msg, p, context: ctx, additionalRandomness: ad, allowSlowSigning: true));
}

R<bool> verify(String j, String itf, String ph, String ha, Uint8List pk, Uint8List msg, Uint8List ctx, Uint8List sig) {
  final p = paramSets[j]!;
  if (itf == 'internal') return R.n('internal (_verifyInternal is private)');
  if (ph == 'preHash') {
    final r = hashes[ha];
    if (r == null) return R.n('pre-hash $ha');
    return attempt(() => SlhDsa.hashVerify(pk, msg, sig, r, p, context: ctx));
  }
  return attempt(() => SlhDsa.verify(pk, msg, sig, p, context: ctx));
}

// ---------- shared part: reading, counting and output (same format as the other languages) ----------
void run(String file) {
  final t0 = DateTime.now();
  var n = 0, pass = 0, vr = 0, ia = 0, diff = 0, nv = 0, ni = 0;
  var mode = '', pset = '';
  final fingerprints = <String>[];
  for (final line in File(file).readAsLinesSync()) {
    final x = line.split('|');
    if (x.length < 9) continue;
    final own = x[1].startsWith('P');
    mode = x[0] == 'K' ? 'keyGen' : own ? 'own' : x[0] == 'G' ? 'sigGen' : 'sigVer';
    pset = x[2];
    final tc = x[1];
    n++;
    void note(String kind, String com, [String extra = '']) =>
        print('  $kind [$name · $mode] tcId=$tc $com${extra.isNotEmpty ? ' — $extra' : ''}');
    void noIface(String cat) {
      ni++;
      print('  no interface [$name · $mode] $cat');
    }

    if (x[0] == 'K') {
      final r = keygen(x[2], h(x[3]), h(x[4]), h(x[5]));
      if (r.none != null) {
        noIface(r.none!);
      } else if (r.err != null) {
        vr++;
        note('valid rejected', x[8], r.err!);
      } else if (equal(r.v!.$1, h(x[6])) && equal(r.v!.$2, h(x[7]))) {
        pass++;
      } else {
        diff++;
        note('KEY DIFFERS', x[8]);
      }
    } else if (x[0] == 'G') {
      final itf = x[3], ph = x[4], ha = x[5], det = x[6] == '1', exp = x[7] == '1', com = x[14];
      final pk = h(x[9]), msg = h(x[11]), ctx = h(x[12]), sig = h(x[13]);
      final r = sign(x[2], itf, ph, ha, h(x[8]), msg, ctx, det ? null : h(x[10]));
      if (r.none != null) {
        noIface(r.none!);
      } else if (r.err != null) {
        if (exp) {
          vr++;
          note('valid rejected', com, r.err!);
        } else {
          pass++;
        }
      } else if (!exp) {
        ia++;
        note('INVALID ACCEPTED', com, equal(r.v!, sig) ? 'the signature is the one for (empty ctx, C‖M)' : 'signature differs from the one for (empty ctx, C‖M)');
      } else if (sig.isNotEmpty) {
        if (equal(r.v!, sig)) {
          pass++;
        } else {
          diff++;
          note('SIGNATURE DIFFERS', com);
        }
      } else {
        final v = verify(x[2], itf, ph, ha, pk, msg, ctx, r.v!);
        if (v.v == true) {
          pass++;
          // fingerprint: first 8 bytes of SHA-256(signature), with the sha256 the package itself exports (dart:core
          // has none)
          fingerprints.add('$tc=${toHex(sha256(r.v!).sublist(0, 8))}');
        } else {
          nv++;
          note('SIGNATURE DOES NOT VERIFY', com, v.err ?? v.none ?? '');
        }
      }
    } else if (x[0] == 'V') {
      final itf = x[3], ph = x[4], ha = x[5], exp = x[6] == '1', com = x[11];
      final r = verify(x[2], itf, ph, ha, h(x[7]), h(x[8]), h(x[9]), h(x[10]));
      if (r.none != null) {
        noIface(r.none!);
      } else if (r.err != null) {
        if (exp) {
          vr++;
          note('valid rejected', com, r.err!);
        } else {
          pass++;
        }
      } else if (r.v == exp) {
        pass++;
      } else if (exp) {
        vr++;
        note('valid rejected', com);
      } else {
        ia++;
        note('INVALID ACCEPTED', com);
      }
    }
  }
  final t = DateTime.now().difference(t0).inMilliseconds / 1000;
  print('$name · $mode · $pset: $n vectors | pass $pass | valid rejected $vr | INVALID ACCEPTED $ia | '
      'different $diff | signatures not verifying $nv | no interface $ni | ${t.toStringAsFixed(1)} s');
  if (fingerprints.isNotEmpty) print('# fingerprints $name $pset: ${fingerprints.join(' ')}');
}

void main(List<String> args) {
  for (final f in args) {
    run(f);
  }
}
