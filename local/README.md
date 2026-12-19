# Signing Certainty manifests

Run these commands from the project root after installing dependencies with
`composer install --no-scripts`. Keep signing keys on the publisher's machine.
Never distribute the `local/dev-testing/mldsa44/` directory. Restrict access to the signing
account and keep a secure backup of the signing seed.

## Key generation

Run `php local/mldsa44-keygen.php` once for a new trust policy. It creates
`local/dev-testing/mldsa44/signing.key` as a 64-character hexadecimal seed and prints
only the Base64 public key. It refuses to replace an existing key. The default verification key is pinned in
`src/MLDSA44.php`. For a private repository, pin the public key in your application's
`Validator::MLDSA44_PUBLIC_KEY` override and configure that class with `setValidatorClass()`.

## Signing an update

1. Sign the final PEM bytes with Ed25519 as usual. To add ML-DSA-44, run
   `php local/mldsa44-sign.php data/cacert-YYYY-MM-DD.pem` and put the printed padded
   Base64 value in the row's `mldsa44` field. Existing Ed25519-only rows can stay unchanged.
2. Finish the manifest, including the Chronicle reference. Run
   `php local/mldsa44-sign.php data/ca-certs.json` to create the detached signature.
3. Distribute the PEM files and matching signature before the corresponding JSON.
   Preserve the exact signed bytes at every step. Retain earlier signatures for readers
   that still have the previous manifest.

The signature file is named `cacert-<sha256>.json.sig`. Compute the lowercase hexadecimal
SHA-256 over the JSON file as stored. The ML-DSA-44 message is the complete original
JSON byte string, with the default empty context. The PEM label is `ML-DSA-44 SIGNATURE`,
with 64-column padded Base64 and a final newline. The same signing key signs the raw PEM
bytes for the optional row field. Chronicle remains Ed25519-only.

[LocalCACertBuilder](../docs/features/LocalCACertBuilder.md) produces both signatures
when configured with `setMLDSA44SigningKey()`. Use a distinct dated filename for each
release. Custom distributions without ML-DSA-44 must explicitly configure their legacy
validator.
