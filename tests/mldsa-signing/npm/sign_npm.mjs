// Wycheproof ML-DSA signing vectors against npm packages, through their public interface. Writes one raw line per
// vector, "tcId|status|data|via", which common/classify.py compares with the expected result (statuses: sig, random,
// error, nointerface; vector format in common/vectors_to_text.py).
//
// Usage:  node sign_npm.mjs <noble|theqrl|noqtis> <sign_NN.txt> <44|65|87> <msg|mu>
//   (run with the working directory where node_modules is)
//
// Public interfaces, read in the installed package:
//   @noble/post-quantum (src/ml-dsa.ts, d.ts):
//     ml_dsaNN.keygen(32-byte seed) -> {publicKey, secretKey (expanded)}; sign(msg, secretKey, {context, extraEntropy}):
//     extraEntropy=false -> zero rnd (deterministic), Uint8Array(32) -> that rnd. ml_dsaNN.internal.sign(mu, sk,
//     {externalMu: true, extraEntropy}) signs an external mu (documented in the d.ts and in the README example).
//     Signing only takes the expanded key; the seed goes in through keygen.
//   @theqrl/mldsa87 (src/index.d.ts), ML-DSA-87 only:
//     cryptoSignKeypair(seed, pk, sk) fills pk and sk; cryptoSignSignature(sig, m, sk, randomized, ctx) returns 0 or
//     throws. No chosen rnd (deterministic or its own randomness) and no external mu.
//   noqtis (lib/index.d.ts; a C library compiled to WebAssembly):
//     sign.keygen(alg, {seed}) -> {publicKey, secretKey (expanded)}; sign.sign(alg, sk, msg, {ctx, deterministic, rnd});
//     sign.signmu(alg, sk, mu, {rnd | deterministic}). They throw NoqtisError when they refuse.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { readFileSync } from 'node:fs';

const [pkg, file, set, mode] = process.argv.slice(2);
const hex = (s) => (s === '-' ? null : Uint8Array.from(Buffer.from(s, 'hex')));
const toHex = (b) => Buffer.from(b).toString('hex');
const clean = (s) => String(s).replace(/[|\r\n]/g, ' ').slice(0, 160);
// (the packages do not export package.json: it is read from node_modules in the working directory)
const version = (p) => JSON.parse(readFileSync(`${process.cwd()}/node_modules/${p}/package.json`, 'utf8')).version;

let sign; // (v) -> [status, data, via]
if (pkg === 'noble') {
  const m = await import('@noble/post-quantum/ml-dsa.js');
  const d = m[`ml_dsa${set}`];
  console.error(`@noble/post-quantum ${version('@noble/post-quantum')}`);
  sign = (v) => {
    let sk, via;
    if (v.type === 'seed') { sk = d.keygen(v.key).secretKey; via = 'seed'; }
    else { sk = v.key; via = 'expanded'; }
    const extraEntropy = v.rnd ?? false;
    if (v.msg === null || (mode === 'mu' && v.mu !== null)) {
      return ['sig', toHex(d.internal.sign(v.mu, sk, { externalMu: true, extraEntropy })), via + '+mu'];
    }
    const opts = { extraEntropy };
    if (v.ctx !== null) opts.context = v.ctx;
    return ['sig', toHex(d.sign(v.msg, sk, opts)), via];
  };
} else if (pkg === 'theqrl') {
  if (set !== '87') { console.error('@theqrl/mldsa87 only has ML-DSA-87'); process.exit(2); }
  const m = await import('@theqrl/mldsa87');
  console.error(`@theqrl/mldsa87 ${version('@theqrl/mldsa87')}`);
  sign = (v) => {
    if (v.msg === null) return ['nointerface', '@theqrl/mldsa87 does not sign with external μ', ''];
    let sk, via;
    if (v.type === 'seed') {
      const pk = new Uint8Array(m.CryptoPublicKeyBytes);
      sk = new Uint8Array(m.CryptoSecretKeyBytes);
      m.cryptoSignKeypair(v.key, pk, sk);
      via = 'seed';
    } else { sk = v.key; via = 'expanded'; }
    const sig = new Uint8Array(m.CryptoBytes);
    const ctx = v.ctx ?? new Uint8Array(0);
    // With an rnd in the vector it cannot be set: it is signed with the package's randomness ("randomizedSigning" =
    // true) and only verified.
    const randomized = v.rnd !== null;
    const r = m.cryptoSignSignature(sig, v.msg, sk, randomized, ctx);
    if (r !== 0) return ['error', `returns ${r}`, via];
    return [randomized ? 'random' : 'sig', toHex(sig), via];
  };
} else if (pkg === 'noqtis') {
  const nq = await import('noqtis');
  await nq.init();
  const alg = `ML-DSA-${set}`;
  console.error(`noqtis ${version('noqtis')} (library ${nq.version()})`);
  sign = (v) => {
    let sk, via;
    if (v.type === 'seed') { sk = nq.sign.keygen(alg, { seed: v.key }).secretKey; via = 'seed'; }
    else { sk = v.key; via = 'expanded'; }
    const o = v.rnd !== null ? { rnd: v.rnd } : { deterministic: true };
    if (v.msg === null || (mode === 'mu' && v.mu !== null)) {
      return ['sig', toHex(nq.sign.signmu(alg, sk, v.mu, o)), via + '+mu'];
    }
    if (v.ctx !== null) o.ctx = v.ctx;
    return ['sig', toHex(nq.sign.sign(alg, sk, v.msg, o)), via];
  };
} else {
  console.error('Usage: node sign_npm.mjs <noble|theqrl|noqtis> <sign_NN.txt> <44|65|87> <msg|mu>');
  process.exit(2);
}

const out = [];
for (const l of readFileSync(file, 'utf8').split('\n')) {
  const c = l.split('|');
  if (c.length < 13) continue;
  const v = { tc: c[0], type: c[2], key: hex(c[3]), msg: hex(c[6]), ctx: hex(c[7]), mu: hex(c[8]), rnd: hex(c[9]) };
  let r;
  try { r = sign(v); } catch (e) { r = ['error', clean(`${e?.name}: ${e?.message}`), '']; }
  out.push(`${v.tc}|${r[0]}|${r[0] === 'error' || r[0] === 'nointerface' ? clean(r[1]) : r[1]}|${r[2]}`);
}
process.stdout.write(out.join('\n') + '\n');
