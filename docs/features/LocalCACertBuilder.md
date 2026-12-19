# Using Certainty with Custom CA Certificates

So you want to run your own in-house certificate authority. Certainty was designed to make
your life easier, by allowing you to:

* Keep your users up-to-date with the latest CA-Cert bundles (like all Certainty users)
* Bundle your in-house CA Certificate(s) alongside the Mozilla list

This allows your internal CA to be trusted by the software deployed on your network without
causing CA validation pains for external Internet resources. 

However, this is an advanced use-case, so it requires a little bit of work to get started.

## Getting Started with Custom CAs

### Generate a Keypair

We include a script in the `local` directory for generating a keypair.

```bash
php local/keygen.php
```

This will save an Ed25519 keypair to a file called keys.json.

### Create a Custom Validator

For example:

```php
<?php
namespace AcmeCorp\Certainty;

use ParagonIE\Certainty\Validator;

class CustomValidator extends Validator
{
    const string PRIMARY_SIGNING_PUBKEY = 'your hex-encoded public key goes here';
    const string MLDSA44_PUBLIC_KEY = 'your Base64 ML-DSA-44 verification key';
    
    // Blank these values to disable Chronicle verification:
    const string CHRONICLE_URL = '';
    const string CHRONICLE_PUBKEY = ''; // Base64url-encoded
}
```

Configure the validator in each application that consumes your bundles. Both `Fetch`
and `RemoteFetch` ignore validator names in manifests, including cached manifests.

```php
<?php
use AcmeCorp\Certainty\CustomValidator;
use ParagonIE\Certainty\RemoteFetch;

$fetch = new RemoteFetch('/path/to/acme/data', 'https://ca.example.com/data');
$latest = $fetch->setValidatorClass(CustomValidator::class)->getLatestBundle();
```

For a legacy private distribution without ML-DSA-44, explicitly set
`const string MLDSA44_PUBLIC_KEY = '';` on its trusted validator. This disables manifest
authentication for that validator. Rows carrying an ML-DSA-44 signature still require
a valid key. The default channel always requires a signed manifest.

New builds include a signed release timestamp and trust channel in the PEM header.
Use a unique UTC-dated filename for each release. Rebuild older custom distributions
that lack a supported signed timestamp before upgrading their clients. For legacy
Mozilla-based PEMs, Certainty uses the date in the original Mozilla header.

### Sign and Publish Your CA-Cert Bundle

For ML-DSA-44 signing, install `paragonie/pqcrypto_compat` in your publishing project
on 64-bit PHP. Certainty includes it in its own development dependencies.

At a very high level overview, this is what the workflow will look like:

1. Update the CA-Cert bundle locally.
2. Append your CA certificates to the latest verified bundle.
3. Sign your latest bundle and prepend it to the ca-certs.json file.
4. Publish your updated data directory.

It sounds like a lot, but you really only need to execute a script that does this:

```php
<?php
use ParagonIE\Certainty\LocalCACertBuilder;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\ConstantTime\Hex;

$latest = (new RemoteFetch('/path/to/certainty/data'))->getLatestBundle();

LocalCACertBuilder::fromBundle($latest)
    ->setSigningKey(Hex::decode('your hex-encoded secret key goes here'))
    ->setMLDSA44SigningKey(\ParagonIE\PQCrypto\MLDSA44\SigningKey::fromBytes(
        Hex::decode(rtrim(file_get_contents('/secure/path/to/signing.key'), "\r\n"))
    ))
    ->appendCACertFile('/path/to/your-in-house-ca-certs.pem')
    ->setOutputJsonFile('/path/to/output/ca-certs.json')
    ->setOutputPemFile('/path/to/output/cacert-' . gmdate('Y-m-d') . '.pem')
    ->save();
```

Once you are satisfied, you can publish your data directory and your users, whom will be using
your custom Validator alongside [`RemoteFetch`](RemoteFetch.md), should always be up-to-date.

### Chronicle Verification for Custom CAs

The default Validator is configured to verify that all updates are published to the PHP
Community's Chronicle instance. You can either chose to opt out of verification, or 
[run your own Chronicle](https://github.com/paragonie/chronicle/tree/master/docs). 

Once you have one setup, all you need to do is update your `LocalCACertBuilder` code with
the Client ID, Public Key, and URL.

```php
<?php
use ParagonIE\Certainty\LocalCACertBuilder;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\ConstantTime\Hex;

$latest = (new RemoteFetch('/path/to/certainty/data'))->getLatestBundle();

/* This snippet is mostly identical from the previous one. */
LocalCACertBuilder::fromBundle($latest)
    ->setSigningKey(Hex::decode('your hex-encoded secret key goes here'))
    ->setMLDSA44SigningKey(\ParagonIE\PQCrypto\MLDSA44\SigningKey::fromBytes(
        Hex::decode(rtrim(file_get_contents('/secure/path/to/signing.key'), "\r\n"))
    ))
    ->appendCACertFile('/path/to/your-in-house-ca-certs.pem')
    ->setOutputJsonFile('/path/to/output/ca-certs.json')
    ->setOutputPemFile('/path/to/output/cacert-' . gmdate('Y-m-d') . '.pem')
    /* This is the new part: */
    ->setChronicle(
        'https://foo-chronicle.example.com/',
         '<your public key (base64url)>',
         '<client id for this public key>',
         'acme-company/local-certainty-ca'
     )
    /* You always save() at the end */
    ->save();
```