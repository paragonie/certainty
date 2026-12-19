<?php
declare(strict_types=1);
namespace ParagonIE\Certainty;

use ParagonIE\Certainty\Exception\{
    BundleException,
    CertaintyException,
    EncodingException,
    FilesystemException,
    RemoteException
};
use GuzzleHttp\Exception\GuzzleException;
use Random\RandomException;
use SodiumException;
use TypeError;
use function file_get_contents, file_put_contents, hash, is_readable, is_string, serialize, uksort, unlink;

/**
 * Class Fetch
 * @api
 * @psalm-type ManifestRow = array{
 *     date: string, file: string, sha256: string, signature: string,
 *     'trust-channel': string, chronicle?: string|null, mldsa44?: string, 'bad-bundle'?: mixed, ...
 * }
 * @package ParagonIE\Certainty
 */
class Fetch
{
    const bool CHECK_SIGNATURE_BY_DEFAULT = true;
    const bool CHECK_CHRONICLE_BY_DEFAULT = false;

    /**
     * @var string $dataDirectory
     */
    protected string $dataDirectory = '';
    protected readonly string $stateDirectory;

    /**
     * @var string $trustChannel
     */
    protected string $trustChannel = Certainty::TRUST_DEFAULT;

    /**
     * @var string $chronicleUrl
     */
    protected string $chronicleUrl = '';

    /**
     * @var string $chroniclePublicKey
     */
    protected string $chroniclePublicKey = '';

    protected int $connectTimeout = Certainty::DEFAULT_CONNECT_TIMEOUT;

    /** @var class-string<Validator>|'' */
    protected string $validatorClass = '';

    /**
     * Fetch constructor.
     *
     * You almost certainly want to use RemoteFetch instead.
     *
     * @param string $dataDir Where the certificates and configuration live
     * @param string|null $stateDirectory Trusted persistent directory for release and cache files
     *
     * @throws CertaintyException
     */
    public function __construct(string $dataDir, ?string $stateDirectory = null)
    {
        if (!is_readable($dataDir)) {
            throw new FilesystemException('Directory is not readable: ' . $dataDir);
        }
        $state = realpath($stateDirectory ?? $dataDir);
        if ($state === false || !is_dir($state) || !is_readable($state)) {
            throw new FilesystemException('Invalid CA state directory.');
        }
        $this->dataDirectory = $dataDir;
        $this->stateDirectory = $state;
    }

    /**
     * Return a verified bundle and remember its authenticated release time.
     *
     * @param bool|null $checkEd25519Signature Retained for compatibility. Signatures are mandatory.
     * @param bool|null $checkChronicle        Require cert bundles be stored
     *                                         inside a Chronicle instance?
     * @return Bundle
     *
     * @throws BundleException
     * @throws CertaintyException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     */
    public function getLatestBundle(?bool $checkEd25519Signature = null, ?bool $checkChronicle = null): Bundle
    {
        return $this->selectBundle($checkChronicle, true);
    }

    /**
     * @internal Bootstrap TLS without recursively checking Chronicle or
     * recording acceptance before the configured checks have succeeded.
     *
     * @throws BundleException
     * @throws CertaintyException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     */
    public function getBundleForTls(): Bundle
    {
        return $this->selectBundle(false, false);
    }

    /**
     * @throws BundleException
     * @throws CertaintyException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     */
    private function selectBundle(?bool $checkChronicle, bool $record): Bundle
    {
        $conditionalChronicle = $checkChronicle === null;
        $checkChronicle ??= static::CHECK_CHRONICLE_BY_DEFAULT;

        $bundlesAvailable = $this->listBundles('', $this->trustChannel);
        if (empty($bundlesAvailable)) {
            throw new BundleException('No bundles were found in the data directory.');
        }
        $minimum = $this->minimumRelease();
        foreach ($bundlesAvailable as $bundle) {
            $validator = $bundle->hasCustom() ? $bundle->getValidator() : $this->validator();
            if (!$this->verifyBundle($bundle, $validator)) {
                continue;
            }
            $release = $bundle->getReleaseTimestamp();
            if ($release < $minimum) {
                throw new BundleException('Refusing to roll back the CA bundle.');
            }
            if ($checkChronicle && !$this->checkChronicle($bundle, $validator, $conditionalChronicle)) {
                continue;
            }
            if ($record && $release > $minimum) {
                // Recheck under the same lock as RemoteFetch. A newer release
                // may have been accepted while validation was in progress.
                $lock = $this->lockUpdates();
                try {
                    $this->recordRelease($release);
                } finally {
                    fclose($lock);
                }
            } elseif ($release < $this->minimumRelease()) {
                throw new BundleException('Refusing to roll back the CA bundle.');
            }
            return $bundle;
        }
        throw new BundleException('No valid bundles were found in the data directory.');
    }

    /**
     * @throws RemoteException
     * @throws EncodingException
     * @throws GuzzleException
     */
    protected function checkChronicle(Bundle $bundle, Validator $validator, bool $conditional): bool
    {
        if (!static::CHECK_CHRONICLE_BY_DEFAULT) {
            return $validator->checkChronicleHash($bundle);
        }

        $cache = $this->stateDirectory . '/ca-certs-chronicle.cache';
        $key = hash('sha256', serialize([
            $bundle->getSha256Sum(),
            $bundle->getChronicleHash(),
            $validator::class,
            $this->chronicleUrl ?: $validator::CHRONICLE_URL,
            $this->chroniclePublicKey ?: $validator::CHRONICLE_PUBKEY,
        ]));
        if ($conditional && is_readable($cache) && hash_equals($key, (string) file_get_contents($cache))) {
            return true;
        }

        if (!$validator->checkChronicleHash($bundle)) {
            if (is_readable($cache) && hash_equals($key, (string) file_get_contents($cache))) {
                unlink($cache);
            }
            return false;
        }
        return file_put_contents($cache, $key, LOCK_EX) !== false;
    }

    /**
     * Get an array of all the Bundles, ordered most-recent to oldest.
     *
     * No validation is performed automatically.
     *
     * @param class-string<Validator>|'' $customValidator Fully-qualified class name for Validator
     * @return list<Bundle>
     *
     * @throws CertaintyException
     */
    public function getAllBundles(string $customValidator = ''): array
    {
        return \array_values(
            $this->listBundles(
                $customValidator,
                $this->trustChannel
            )
        );
    }

    /**
     * @param string $url
     * @param string $publicKey
     * @return static
     */
    public function setChronicle(string $url, string $publicKey): static
    {
        $this->chronicleUrl = $url;
        $this->chroniclePublicKey = $publicKey;
        return $this;
    }

    /**
     * @return list<mixed>
     * @throws EncodingException
     * @throws Exception\CryptoException
     * @throws FilesystemException
     */
    protected function loadCaCertsFile(bool $verifyManifest = true): array
    {
        if (!\file_exists($this->dataDirectory . '/ca-certs.json')) {
            throw new FilesystemException('ca-certs.json not found in data directory.');
        }
        if (!is_readable($this->dataDirectory . '/ca-certs.json')) {
            throw new FilesystemException('ca-certs.json is not readable.');
        }
        $contents = file_get_contents($this->dataDirectory . '/ca-certs.json');
        if (!is_string($contents)) {
            throw new FilesystemException('ca-certs.json could not be read.');
        }
        $key = $this->manifestPublicKey();
        if ($verifyManifest && $key !== '') {
            $path = $this->dataDirectory . '/' . MLDSA44::manifestFilename($contents);
            if (!$this->containedFile($path) || !MLDSA44::verifyManifest($contents, (string) file_get_contents($path), $key)) {
                throw new Exception\CryptoException('Missing or invalid ML-DSA-44 manifest signature.');
            }
        }
        /** @var array|bool $data */
        $data = \json_decode($contents, true);
        if (!\is_array($data) || !array_is_list($data)) {
            throw new EncodingException('ca-certs.json is not a valid JSON file.');
        }
        return (array) $data;
    }

    /**
     * List bundles
     *
     * @param string $customValidator Fully-qualified class name for Validator
     * @param string $trustChannel
     * @return array<int, Bundle>
     *
     * @throws CertaintyException
     */
    protected function listBundles(
        string $customValidator = '',
        string $trustChannel = Certainty::TRUST_DEFAULT
    ): array {
        return $this->bundlesFromRows($this->loadCaCertsFile(), $customValidator, $trustChannel);
    }

    /**
     * @param list<mixed> $data
     * @return array<int, Bundle>
     */
    protected function bundlesFromRows(array $data, string $customValidator, string $trustChannel): array
    {
        $bundles = [];
        $dates = [];
        foreach ($data as $index => $row) {
            if (!$this->validRow($row, $trustChannel) || !empty($row['bad-bundle'])) {
                continue;
            }
            $path = $this->dataDirectory . '/' . $row['file'];
            if (!$this->containedFile($path)) {
                continue;
            }
            $dates[$index] = $row['date'];
            $bundles[$index] = $this->makeBundle($path, $row, $customValidator);
        }
        uksort($bundles, static fn ($a, $b) => $dates[$b] <=> $dates[$a] ?: $a <=> $b);
        return $bundles;
    }

    /** @psalm-assert-if-true ManifestRow $row */
    protected function validRow(mixed $row, string $channel): bool
    {
        if (!is_array($row) || ($row['trust-channel'] ?? null) !== $channel) {
            return false;
        }
        return is_string($row['date'] ?? null)
            && preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $row['date'])
            && is_string($row['file'] ?? null)
            && preg_match('/\A[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.pem\z/', $row['file'])
            && is_string($row['sha256'] ?? null)
            && preg_match('/\A[0-9a-fA-F]{64}\z/', $row['sha256'])
            && is_string($row['signature'] ?? null)
            && (!array_key_exists('mldsa44', $row) || is_string($row['mldsa44']))
            && (!isset($row['chronicle']) || (is_string($row['chronicle'])
                && preg_match('/\A[A-Za-z0-9_-]*={0,2}\z/', $row['chronicle'])));
    }

    protected function containedFile(string $path): bool
    {
        $resolved = realpath($path);
        return $resolved !== false && dirname($resolved) === realpath($this->dataDirectory)
            && !is_link($path) && is_file($path) && is_readable($path);
    }

    /**
     * @param string $path
     * @param ManifestRow $row
     * @param string $class
     * @return Bundle
     */
    protected function makeBundle(string $path, array $row, string $class = ''): Bundle
    {
        return new Bundle(
            $path,
            $row['sha256'],
            $row['signature'],
            $class !== '' || $this->validatorClass !== '' ? $this->validator($class) : '',
            $row['chronicle'] ?? '',
            $row['trust-channel'],
            $row['mldsa44'] ?? null
        );
    }

    /**
     * Only application code may choose a validator. Never autoload a class
     * named by downloaded metadata, even when reading a cached manifest.
     *
     * @param class-string<Validator> $class
     */
    public function setValidatorClass(string $class): static
    {
        if (!is_a($class, Validator::class, true)) {
            throw new TypeError('Invalid validator class');
        }
        $this->validatorClass = $class;
        return $this;
    }

    protected function validator(string $class = ''): Validator
    {
        $class = $class ?: ($this->validatorClass ?: Validator::class);
        if (!is_a($class, Validator::class, true)) {
            throw new TypeError('Invalid validator class');
        }
        return new $class(
            $this->chronicleUrl,
            $this->chroniclePublicKey,
            $this->connectTimeout,
            $this->stateDirectory
        );
    }

    protected function manifestPublicKey(): string
    {
        $class = $this->validatorClass ?: Validator::class;
        return $class::getMLDSA44PublicKey();
    }

    /**
     * @throws SodiumException
     */
    protected function verifyBundle(Bundle $bundle, Validator $validator): bool
    {
        return $validator::checkSha256Sum($bundle)
            && $validator->checkEd25519Signature($bundle)
            && ($bundle->getMLDSA44Signature() === null || $validator->checkMLDSA44Signature($bundle));
    }

    /**
     * @return string
     */
    protected function releaseFile(): string
    {
        return $this->stateDirectory . '/ca-certs-release-' . hash('sha256', $this->trustChannel) . '.cache';
    }

    /**
     * @throws FilesystemException
     */
    protected function minimumRelease(): int
    {
        $file = $this->releaseFile();
        clearstatcache(true, $file);
        if (!is_dir($this->stateDirectory) || !is_readable($this->stateDirectory) || is_link($file)) {
            throw new FilesystemException('Cannot read trusted CA release state.');
        }
        if (!file_exists($file)) {
            return 0;
        }
        $value = file_get_contents($file);
        if (!is_string($value) || !preg_match('/\A[1-9][0-9]{9}\z/', $value)) {
            throw new FilesystemException('Invalid local release timestamp.');
        }
        return (int) $value;
    }

    /**
     * @return resource
     * @throws FilesystemException
     */
    protected function lockUpdates()
    {
        $path = $this->stateDirectory . '/ca-certs-update.cache';
        if (is_link($path) || !is_writable($this->stateDirectory)) {
            throw new FilesystemException('Cannot write trusted CA release state.');
        }
        $lock = fopen($path, 'c');
        if (!$lock) {
            throw new FilesystemException('Cannot open the update lock.');
        }
        if (!flock($lock, LOCK_EX)) {
            fclose($lock);
            throw new FilesystemException('Cannot lock the CA release state.');
        }
        clearstatcache();
        return $lock;
    }

    /**
     * @throws BundleException
     * @throws FilesystemException
     * @throws RandomException
     */
    protected function recordRelease(int $release): void
    {
        $minimum = $this->minimumRelease();
        if ($release < $minimum) {
            throw new BundleException('Refusing to roll back the CA bundle.');
        }
        if ($release === $minimum) {
            return;
        }
        $state = new StagedUpdate($this->stateDirectory);
        try {
            $state->install($state->write((string) $release), $this->releaseFile());
        } finally {
            $state->cleanup();
        }
    }
}
