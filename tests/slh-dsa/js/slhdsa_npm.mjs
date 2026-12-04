// SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against npm packages with their own implementation,
// through their public interface.
// Usage:  node slhdsa_npm.mjs <noble> <file.txt>...
//   noble = @noble/post-quantum (pure JavaScript), with the hash functions of @noble/hashes
//
// Interface and conventions of @noble/post-quantum 0.7.1, read in src/slh-dsa.ts and src/utils.ts of the package:
//   slh_dsa_<set>.keygen(seed) with seed = SK.seed || SK.prf || PK.seed (3n bytes) -> {publicKey, secretKey}
//   sign(msg, sk, {context, extraEntropy}) -> signature. extraEntropy: false = deterministic (opt_rand = PK.seed);
//     a Uint8Array of n bytes = that randomness (addrnd); without the option, system randomness. Throws RangeError if
//     |context| > 255 (getMessage).
//   verify(signature, msg, pk, {context}) -> boolean (false if the signature does not have the right length; throws
//     if |context| > 255).
//   prehash(hash) -> object with the sign / verify of HashSLH-DSA; hash is a function of @noble/hashes with its OID.
//     checkHash() refuses, when the object is created, the functions whose collision resistance (output bits / 2) is
//     lower than the security category of the set (for example SHA2-224 with the 128-bit sets): those vectors are
//     counted separately as "no interface: refused by policy", not as a failure.
//   internal.sign(M', sk, {extraEntropy}) / internal.verify(signature, M', pk): internal interface (slh_sign_internal /
//     slh_verify_internal), public and documented in the SphincsSigner type.
// An exception from the library counts as a rejection; its class and message are recorded. ReferenceError and
// SyntaxError (bugs in this program) are let through.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [pkg, ...files] = process.argv.slice(2);
const here = dirname(fileURLToPath(import.meta.url));
const version = (p) => JSON.parse(readFileSync(join(here, 'node_modules', p, 'package.json'), 'utf8')).version;
const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const equal = (a, b) => !!a && !!b && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const attempt = (f) => {
  try { return { v: f() }; } catch (e) {
    if (e instanceof ReferenceError || e instanceof SyntaxError) throw e;
    return { err: `${e?.constructor?.name ?? 'Error'}: ${e?.message ?? e}` };
  }
};

// ---------- adapters: { name, keygen, sign, verify }; each returns {v} | {err} | {none} ----------
let lib;
if (pkg === 'noble') {
  const m = await import('@noble/post-quantum/slh-dsa.js');
  const s2 = await import('@noble/hashes/sha2.js');
  const s3 = await import('@noble/hashes/sha3.js');
  const hashes = {
    'SHA2-224': s2.sha224, 'SHA2-256': s2.sha256, 'SHA2-384': s2.sha384, 'SHA2-512': s2.sha512,
    'SHA2-512/224': s2.sha512_224, 'SHA2-512/256': s2.sha512_256, 'SHA3-224': s3.sha3_224, 'SHA3-256': s3.sha3_256,
    'SHA3-384': s3.sha3_384, 'SHA3-512': s3.sha3_512, 'SHAKE-128': s3.shake128_32, 'SHAKE-256': s3.shake256_64,
  };
  const alg = (j) => m[j.replace('SLH-DSA-', 'slh_dsa_').replace('-', '_').toLowerCase()];
  // Signer object for the interface: pure, pre-hash (may be refused by policy) or internal.
  const signer = (j, itf, ph, ha) => {
    const a = alg(j);
    if (!a) return { none: `parameter set ${j}` };
    if (itf === 'internal') return { v: a.internal };
    if (ph !== 'preHash') return { v: a };
    const h = hashes[ha];
    if (!h) return { none: `pre-hash ${ha}` };
    try { return { v: a.prehash(h) }; } catch (e) {
      return { none: `pre-hash ${ha} refused by policy (${e.message.split(':')[0]})` };
    }
  };
  lib = {
    name: `@noble/post-quantum ${version('@noble/post-quantum')}`,
    keygen: (j, a, b, c) => {
      const s = alg(j);
      if (!s) return { none: `parameter set ${j}` };
      return attempt(() => { const k = s.keygen(Uint8Array.from([...a, ...b, ...c])); return [k.secretKey, k.publicKey]; });
    },
    sign: (j, itf, ph, ha, sk, msg, ctx, addrnd) => {
      const f = signer(j, itf, ph, ha);
      if (!f.v) return f;
      const op = { extraEntropy: addrnd ?? false };
      if (itf !== 'internal') op.context = ctx;
      return attempt(() => [f.v.sign(msg, sk, op), true]);
    },
    verify: (j, itf, ph, ha, pk, msg, ctx, sig) => {
      const f = signer(j, itf, ph, ha);
      if (!f.v) return f;
      return attempt(() => itf === 'internal' ? f.v.verify(sig, msg, pk) : f.v.verify(sig, msg, pk, { context: ctx }));
    },
  };
} else {
  console.log('Usage: node slhdsa_npm.mjs <noble> <file.txt>...');
  process.exit(2);
}

// ---------- shared part: reading, counting and output (same format as the other languages) ----------
function run(file) {
  const t0 = process.hrtime.bigint();
  const c = { n: 0, pass: 0, vr: 0, ia: 0, diff: 0, nv: 0, ni: 0 };
  let mode = '', pset = '';
  const fingerprints = [];
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const x = line.split('|');
    if (x.length < 9) continue;
    const own = x[1].startsWith('P');
    mode = x[0] === 'K' ? 'keyGen' : own ? 'own' : x[0] === 'G' ? 'sigGen' : 'sigVer';
    pset = x[2];
    const tc = x[1];
    c.n++;
    const note = (kind, com, extra = '') => console.log(`  ${kind} [${lib.name} · ${mode}] tcId=${tc} ${com}${extra ? ' — ' + extra : ''}`);
    const noIface = (cat) => { c.ni++; console.log(`  no interface [${lib.name} · ${mode}] ${cat}`); };
    if (x[0] === 'K') {
      const r = lib.keygen(x[2], hex(x[3]), hex(x[4]), hex(x[5]));
      if (r.none) noIface(r.none);
      else if (r.err) { c.vr++; note('valid rejected', x[8], r.err); }
      else if (equal(r.v[0], hex(x[6])) && equal(r.v[1], hex(x[7]))) c.pass++;
      else { c.diff++; note('KEY DIFFERS', x[8]); }
    } else if (x[0] === 'G') {
      const [, , j, itf, ph, ha, det, exp, sk, pk, ad, msg, ctx, sig, com] = x;
      const M = hex(msg), C = hex(ctx), S = hex(sig), PK = hex(pk);
      const r = lib.sign(j, itf, ph, ha, hex(sk), M, C, det === '1' ? undefined : hex(ad));
      if (r.none) noIface(r.none);
      else if (r.err) { if (exp === '1') { c.vr++; note('valid rejected', com, r.err); } else c.pass++; }
      else if (exp === '0') {
        c.ia++;
        note('INVALID ACCEPTED', com, equal(r.v[0], S) ? 'the signature is the one for (empty ctx, C‖M)' : 'signature differs from the one for (empty ctx, C‖M)');
      } else if (S.length > 0 && r.v[1]) {
        if (equal(r.v[0], S)) c.pass++; else { c.diff++; note('SIGNATURE DIFFERS', com); }
      } else {
        const v = lib.verify(j, itf, ph, ha, PK, M, C, r.v[0]);
        if (v.v === true) {
          c.pass++;
          if (S.length === 0 && r.v[1]) fingerprints.push(`${tc}=${createHash('sha256').update(r.v[0]).digest('hex').slice(0, 16)}`);
          if (!r.v[1]) note('only verified', com, "library's own randomness: cannot be compared with the vector's");
        } else { c.nv++; note('SIGNATURE DOES NOT VERIFY', com, v.err ?? v.none ?? ''); }
      }
    } else if (x[0] === 'V') {
      const [, , j, itf, ph, ha, exp, pk, msg, ctx, sig, com] = x;
      const r = lib.verify(j, itf, ph, ha, hex(pk), hex(msg), hex(ctx), hex(sig));
      if (r.none) noIface(r.none);
      else if (r.err) { if (exp === '1') { c.vr++; note('valid rejected', com, r.err); } else c.pass++; }
      else if (r.v === (exp === '1')) c.pass++;
      else if (exp === '1') { c.vr++; note('valid rejected', com); }
      else { c.ia++; note('INVALID ACCEPTED', com); }
    }
  }
  const t = Number(process.hrtime.bigint() - t0) / 1e9;
  console.log(`${lib.name} · ${mode} · ${pset}: ${c.n} vectors | pass ${c.pass} | valid rejected ${c.vr} | INVALID ACCEPTED ${c.ia} | different ${c.diff} | signatures not verifying ${c.nv} | no interface ${c.ni} | ${t.toFixed(1)} s`);
  if (fingerprints.length) console.log(`# fingerprints ${lib.name} ${pset}: ${fingerprints.join(' ')}`);
}

for (const f of files) run(f);
