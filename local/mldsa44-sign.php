<?php
declare(strict_types=1);

use ParagonIE\Certainty\MLDSA44;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\MLDSA44\SigningKey;

require __DIR__ . '/../vendor/autoload.php';

if (PHP_SAPI !== 'cli' || $argc !== 2) {
    exit("Usage: php local/mldsa44-sign.php path/to/ca-certs.json|path/to/bundle.pem\n");
}

$path = $argv[1];
$contents = file_get_contents($path);
if ($contents === false) {
    throw new RuntimeException('Could not read input file.');
}
$hex = file_get_contents(__DIR__ . '/dev-testing/mldsa44/signing.key');
if ($hex === false) {
    throw new RuntimeException('Missing ML-DSA-44 signing key.');
}
$hex = rtrim($hex, "\r\n");
if (strlen($hex) !== 64) {
    throw new RuntimeException('Expected a 64-character hexadecimal ML-DSA-44 seed.');
}
$key = SigningKey::fromBytes(Hex::decode($hex));
$public = base64_encode($key->getVerificationKey()->bytes());
if (str_ends_with($path, '.pem')) {
    $signature = base64_encode(Compat::mldsa44_sign($key, $contents)->bytes());
    if (!MLDSA44::verify($contents, $signature, $public)) {
        throw new RuntimeException('Bundle signature verification failed.');
    }
    echo $signature, PHP_EOL;
    exit(0);
}
if (!str_ends_with($path, '.json') || !is_array(json_decode($contents, false, flags: JSON_THROW_ON_ERROR))) {
    throw new RuntimeException('Expected a JSON manifest array or a PEM file.');
}
$destination = dirname($path) . '/' . MLDSA44::manifestFilename($contents);
$pem = MLDSA44::signManifest($contents, $key);
if (!MLDSA44::verifyManifest($contents, $pem, $public)) {
    throw new RuntimeException('Manifest signature verification failed.');
}
$stream = fopen($destination, 'xb');
if (!$stream) {
    throw new RuntimeException('Cannot create manifest signature. Check for an existing file.');
}
try {
    if (fwrite($stream, $pem) !== strlen($pem) || !fflush($stream)) {
        throw new RuntimeException('Incomplete signature write.');
    }
} finally {
    fclose($stream);
}
echo $destination, PHP_EOL;
