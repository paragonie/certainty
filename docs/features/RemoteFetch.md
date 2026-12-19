# RemoteFetch

This downloads the latest CA certificates from our Github repository and caches them locally.

## Basic Usage

Using the `RemoteFetch` class is rather straightforward.

#### Basic Usage with cURL

```php
<?php
use ParagonIE\Certainty\RemoteFetch;

$fetcher = new RemoteFetch('/path/to/certainty/data');
$latestCACertBundle = $fetcher->getLatestBundle();

$ch = curl_init();
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_CAINFO, $latestCACertBundle->getFilePath());
```

#### Basic Usage with Guzzle

```php
<?php
use ParagonIE\Certainty\RemoteFetch;
use GuzzleHttp\Client;

$fetcher = new RemoteFetch('/path/to/certainty/data');
$latestCACertBundle = $fetcher->getLatestBundle();
$client = new Client();

$response = $client->request('POST', '/url', [
    'verify' => $latestCACertBundle->getFilePath() 
]);
```

#### Basic Usage with Streams

```php
<?php
use ParagonIE\Certainty\RemoteFetch;

$fetcher = new RemoteFetch('/path/to/certainty/data');
$latestCACertBundle = $fetcher->getLatestBundle();

$context = stream_context_create([
    'ssl' => [
        'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
        'verify_peer' => true,
        'cafile' => $latestCACertBundle->getFilePath(),
        'verify_depth' => 5
    ]
]);

$data = file_get_contents(
    'https://php-chronicle.pie-hosted.com/chronicle/lookup/HuICLQCF_DWnQGbosC6fK8PuifQgIrRi2WYshB2erZY=',
    false,
    $context
);
```

#### Composer Integration

**Since version 2.2.0.**

You can have Certainty request an up-to-date bundle at runtime by ensuring
you add this entry to your composer.json file:

```json
{
  "scripts": {
    "post-autoload-dump": [
      "ParagonIE\\Certainty\\Composer::postAutoloadDump"
    ]
  }
}
```

Then, you can simply use the local `Fetch` class instead of `RemoteFetch` in
your application code. Every time you run `composer update`, it will fetch
the latest bundles from Certainty.
 
This is a great way to reduce your runtime performance overhead while
guaranteeing that you have the latest CACert bundle.

### Changing the Path or URL

By default, `RemoteFetch` downloads bundles from GitHub. If the local manifest is missing, it uses
the data directory shipped with Certainty to set up the connection.

For TLS connections to GitHub and Chronicle, Certainty uses the newest local bundle that passes
both the SHA-256 and Ed25519 signature checks. If none pass, Guzzle keeps its default CA verification
enabled. This step skips the Chronicle lookup because the lookup itself needs a TLS connection.

You can change the URL or local save directory either by passing string arguments to the constructor,
like so:

```php
<?php
use ParagonIE\Certainty\RemoteFetch;

// Custom local path and remote URL:
$fetcher = new RemoteFetch(
    '/var/www/common/certs',
    'https://raw.githubusercontent.com/your-organization/certainty-fork/master/data/'
);
```

### Verifying downloaded bundles

The default channel requires an ML-DSA-44 signature for `ca-certs.json`. Both `Fetch` and
`RemoteFetch` verify it using a public key pinned in the library. The signature filename
is `cacert-<sha256>.json.sig`, where `<sha256>` is the lowercase hex SHA-256 of the exact
JSON bytes. Whitespace, line endings and trailing newlines are significant.

`RemoteFetch` obtains the matching signature locally or from the same remote directory and
verifies it before processing manifest entries. It stages new PEM files and verifies every
listed bundle's SHA-256 and Ed25519 signature. An optional `mldsa44` field adds a second
required check for that row. Chronicle still authenticates records with Ed25519.

A signed update must pass all bundle checks and the configured Chronicle policy for the
selected release. A failed download or rejected update leaves the active manifest and
refresh time unchanged. The client installs the signature alongside the exact signed JSON,
replacing the manifest with a same-directory rename.

Configure a [custom validator](LocalCACertBuilder.md#create-a-custom-validator) in application
code with `setValidatorClass()`. The manifest cannot select a PHP class. Keep a separate data
directory for each trust policy.

Both fetchers check the SHA-256 and Ed25519 signature in `getLatestBundle()`, even
when the first argument is `false`. Passing `true` as the second
argument forces a fresh Chronicle lookup. Passing `false` skips Chronicle for that call
and does not record a successful lookup. Only the selected release needs a Chronicle check.
`getAllBundles()` also verifies an expired update before installing it. Its result is an
inventory that can include historical releases. Use `getLatestBundle()` for TLS.

### Rollback protection

Both `Fetch` and `RemoteFetch` persist the highest verified release timestamp in
`ca-certs-release-<channel hash>.cache`. Each successful selection must meet that
minimum, even after a restart. A failed check, a local inventory listing or an internal
TLS bootstrap cannot advance the minimum. With the default validator, `RemoteFetch`
also checks the signed release shipped with Certainty when initializing a new directory.

By default, Certainty stores state in the data directory. **If another party can
replace the data directory, keep state in a separate protected directory.** A writer
who can also replace the state can erase the history needed to detect a replay.
Create the directory in advance and give the application read and write access.
Use the same state directory for readers of the same distribution and trust policy.

```php
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\RemoteFetch;

$data = '/srv/certainty/data';
$state = '/var/lib/my-app/certainty';
$updater = new RemoteFetch($data, RemoteFetch::DEFAULT_URL, null, null, '', '', 5, $state);
$reader = new Fetch($data, $state);
```

Preserve the release file across deployments. When moving existing state, stop writers
and copy the trusted release file into the new directory before switching readers.
An empty directory starts a new history. Provision a trusted initial release for
standalone readers. A read-only bundle directory also requires a writable state
directory for the first selection and each newer release.

Certainty raises an exception if it cannot persist a new minimum or if only older
bundles are available. Restore the last verified PEM or fetch a newer release.

A source can withhold newer releases or replay the current signed manifest. The client cannot
prove it has the newest release available or detect a source that keeps serving the same
valid release. Custom distributions should provision a trusted initial bundle.

`ca-certs.cache` controls the refresh interval. `ca-certs-chronicle.cache` records the last
successful lookup. Certainty uses `ca-certs-update.cache` to serialize concurrent updates.

### Changing the Time Between Remote Fetches

By default, RemoteFetch will check for new certificates at most once per day. To change this
timeout, you have two options: Pass a `DateInterval` to the constructor, or change it after the
object has been created.


```php
<?php
use ParagonIE\Certainty\RemoteFetch;

// Cleaner.
$fetcher = (new RemoteFetch('/path/to/certainty/data'))
    ->setCacheTimeout(new \DateInterval('PT06H'));

// Alternatively, the constructor approach:
$fetcher = new RemoteFetch(
    '/path/to/certainty/data',
    RemoteFetch::DEFAULT_URL,
    null, // automatically selects/configures Guzzle
    new \DateInterval('PT06H') // 6 hours
);
```

## Symlinks

Being able to fetch the most recent CA-Cert bundle's file path at runtime is the preferred usage
for Certainty, but some will prefer to create a symlink at a predictable location so they can use
that path in their code.

Certainty supports this usage.

```php
<?php
use ParagonIE\Certainty\RemoteFetch;

$latest = (new RemoteFetch('/path/to/certainty/data'))->getLatestBundle();

$latest->createSymlink('/path/to/cacert.pem', true);
```

The second argument, `true`, tells Certainty to remove the existing symlink if it already exists.

## Using a Different Chronicle

To use a different Chronicle instance (i.e. a replica of the PHP Chronicle
instead of the main instance), you can configure your `RemoteFetch` object
by calling the `setChronicle()` method with a URL and a public key.

```php
<?php
use ParagonIE\Certainty\RemoteFetch;
$remoteFetch = new RemoteFetch('/var/www/my-project/data/certs');
$remoteFetch->setChronicle(
    'https://php-chronicle-replica.pie-hosted.com/chronicle/replica/_vi6Mgw6KXBSuOFUwYA2H2GEPLawUmjqFJbCCuqtHzGZ',
    'MoavD16iqe9-QVhIy-ewD4DMp0QRH-drKfwhfeDAUG0='
);
```
