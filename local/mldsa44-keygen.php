<?php
declare(strict_types=1);

use ParagonIE\ConstantTime\Hex;
use ParagonIE\PQCrypto\Compat;

require __DIR__ . '/../vendor/autoload.php';

if (PHP_SAPI !== 'cli') {
    exit(1);
}

umask(0077);
$directory = __DIR__ . '/dev-testing/mldsa44';
if (!is_dir($directory) && !mkdir($directory, 0700, true)) {
    throw new RuntimeException('Cannot create signing directory.');
}
$path = $directory . '/signing.key';
if (file_exists($path) || is_link($path)) {
    throw new RuntimeException('Refusing to overwrite an existing ML-DSA-44 signing key.');
}

$pair = Compat::mldsa44_keygen();
$stream = fopen($path, 'xb');
if (!$stream) {
    throw new RuntimeException('Cannot create signing key.');
}
try {
    $hex = Hex::encode($pair['signingKey']->bytes());
    if (fwrite($stream, $hex) !== strlen($hex) || !fflush($stream)) {
        throw new RuntimeException('Incomplete signing key write.');
    }
} finally {
    fclose($stream);
}
echo base64_encode($pair['verificationKey']->bytes()), PHP_EOL;
