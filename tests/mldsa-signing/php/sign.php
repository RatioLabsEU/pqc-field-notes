<?php
// Wycheproof ML-DSA signing vectors against paragonie/pqcrypto_compat 0.3.4 (pure PHP).
// Usage:  php sign.php <sign_NN.txt> <44|65|87> <public|internal>      (from the directory with vendor/)
//
// Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result.
//
// Public interface (README and src/Compat.php, src/MLDSA44/SigningKey.php of 0.3.4; the same in 65 and 87):
//   - Compat::mldsaNN_sign($key, $message, $ctx): the key is ONLY the 32-byte seed (it throws MLDSAInternalException
//     for any other length). The library says so itself in Internal/MLDSA/InternalSigningKey.php:
//     "We do NOT support semi-expanded secret keys". The expanded-key vectors are "no interface".
//   - Signing uses random_bytes(32) as rnd: it cannot be set. Mode "public": "random" signatures, which classify.py
//     can only verify. Context: yes (MLDSAInternalException above 255 bytes). External mu: no.
//   - If the "pqcrypto" extension were loaded, Compat would use it with an empty context; it is not (this is checked).
// Mode "internal" (separately, only to compare byte for byte): Internal\MLDSA\InternalSigningKey::keyGenInternal($seed)
//   and ->signInternal(M', $rnd), with M' = 0 || |ctx| || ctx || M built by Operations::prepareMessage (which refuses a
//   context longer than 255 bytes). This is the package's "Internal" namespace, not its documented interface.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
declare(strict_types=1);
require __DIR__ . '/vendor/autoload.php';

use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Internal\MLDSA\InternalSigningKey;
use ParagonIE\PQCrypto\Internal\MLDSA\Operations;
use ParagonIE\PQCrypto\Internal\MLDSA\Params;

[$_, $file, $set, $mode] = $argv;
if (extension_loaded('pqcrypto')) {
    fwrite(STDERR, "warning: the pqcrypto extension is loaded; Compat would use it with an empty context\n");
}
$signFn = "mldsa{$set}_sign";
$params = constant(Params::class . "::MLDSA$set");

function field(string $s): ?string { return $s === '-' ? null : hex2bin($s); }
function clean(string $s): string { return substr(str_replace(['|', "\n", "\r"], ' ', $s), 0, 160); }

foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
    $c = explode('|', $line, 13);
    if (count($c) < 13) continue;
    [$tc, $res, $type] = [$c[0], $c[1], $c[2]];
    $key = field($c[3]); $msg = field($c[6]); $ctx = field($c[7]) ?? ''; $rnd = field($c[9]);
    if ($msg === null) { echo "$tc|nointerface|pqcrypto_compat does not sign with external μ|\n"; continue; }
    if ($type !== 'seed') { echo "$tc|nointerface|pqcrypto_compat only imports the seed|\n"; continue; }
    try {
        if ($mode === 'public') {
            $s = Compat::$signFn($key, $msg, $ctx)->bytes();
            echo "$tc|random|" . bin2hex($s) . "|seed\n";
        } else {
            $sk = InternalSigningKey::keyGenInternal($params, $key);
            $s = $sk->signInternal(Operations::prepareMessage($msg, $ctx), $rnd ?? str_repeat("\0", 32))->bytes();
            echo "$tc|sig|" . bin2hex($s) . "|seed+internal\n";
        }
    } catch (\Throwable $e) {
        echo "$tc|error|" . clean(get_class($e) . ': ' . $e->getMessage()) . "|seed\n";
    }
}
