<?php
namespace ParagonIE\Certainty;

use DateInterval;
use DateTime;
use Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\Certainty\Exception\BundleException;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\CryptoException;
use ParagonIE\Certainty\Exception\EncodingException;
use ParagonIE\Certainty\Exception\FilesystemException;
use ParagonIE\Certainty\Exception\RemoteException;
use SodiumException;
use TypeError;

/**
 * Class RemoteFetch
 *
 * Fetches data over the network. Caches locally.
 *
 * @api
 * @psalm-import-type ManifestRow from Fetch
 * @package ParagonIE\Certainty
 */
class RemoteFetch extends Fetch
{
    const CHECK_SIGNATURE_BY_DEFAULT = true;
    const CHECK_CHRONICLE_BY_DEFAULT = true;
    const DEFAULT_URL = 'https://raw.githubusercontent.com/paragonie/certainty/master/data/';

    /**
     * @var DateInterval $cacheTimeout
     */
    protected $cacheTimeout;

    /**
     * @var Client $http
     */
    protected $http;

    /**
     * @var string $url
     */
    protected $url = '';

    /**
     * RemoteFetch constructor.
     *
     * @param string $dataDir
     * @param string $url
     * @param Client|null $http
     * @param DateInterval|string|null $timeout
     * @param string $chronicleUrl
     * @param string $chroniclePublicKey
     * @param int $connectTimeout Connection timeout in seconds for bundle and Chronicle requests
     * @param string|null $stateDirectory Trusted persistent directory shared with Fetch
     *
     * @throws CertaintyException
     * @throws GuzzleException
     * @throws SodiumException
     * @throws TypeError
     * @psalm-suppress RedundantConditionGivenDocblockType
     */
    public function __construct(
        $dataDir = '',
        $url = self::DEFAULT_URL,
        $http = null,
        $timeout = null,
        $chronicleUrl = '',
        $chroniclePublicKey = '',
        $connectTimeout = Certainty::DEFAULT_CONNECT_TIMEOUT,
        $stateDirectory = null
    ) {
        parent::__construct($dataDir, $stateDirectory);
        $this->connectTimeout = $connectTimeout;
        $this->url = $url;

        if (\is_null($http)) {
            if (\file_exists($this->dataDirectory . '/ca-certs.json')) {
                $http = Certainty::getGuzzleClient(
                    new Fetch($this->dataDirectory, $this->stateDirectory),
                    $connectTimeout
                );
            } else {
                $http = Certainty::getGuzzleClient(
                    new Fetch(__DIR__."/../data/", $this->stateDirectory),
                    $connectTimeout
                );
            }
        }
        /** @psalm-suppress DocblockTypeContradiction PHP 5 lacks nullable type hints. */
        if (!$http instanceof Client) {
            throw new TypeError('Expected a Guzzle client.');
        }
        $this->http = $http;

        if (\is_null($timeout)) {
            /* Default: 24 hours */
            try {
                $timeoutObj = new DateInterval('P01D');
            } catch (Exception $ex) {
                throw new CertaintyException('Invalid DateInterval', 0, $ex);
            }
        } elseif (is_string($timeout)) {
            try {
                $timeoutObj = new DateInterval($timeout);
            } catch (Exception $ex) {
                throw new CertaintyException('Invalid DateInterval', 0, $ex);
            }
        } elseif ($timeout instanceof DateInterval) {
            $timeoutObj = $timeout;
        } else {
            throw new TypeError('Invalid timeout. Expected a DateInterval or string.');
        }
        $this->cacheTimeout = $timeoutObj;
        $this->setChronicle($chronicleUrl, $chroniclePublicKey);
    }

    /**
     * Do we need to fetch updates?
     *
     * @return bool
     */
    public function cacheExpired()
    {
        if (
            !is_file($this->releaseFile())
            || !is_file($this->dataDirectory . '/ca-certs.json')
            || !is_file($this->stateDirectory . '/ca-certs.cache')
        ) {
            return true;
        }
        $cacheTime = file_get_contents($this->stateDirectory . '/ca-certs.cache');
        if (!is_string($cacheTime)) {
            return true;
        }
        try {
            $expires = (new DateTime($cacheTime))->add($this->cacheTimeout);
            return $expires <= new DateTime('NOW');
        } catch (Exception $ex) {
        }
        return true;
    }

    /**
     * List bundles
     *
     * Remote updates always require a valid signature, including when a caller explicitly opts out of a Chronicle
     * lookup.
     *
     * @throws BundleException
     * @throws CertaintyException
     * @throws CryptoException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws SodiumException
     * @param bool|null $checkEd25519Signature
     * @param bool|null $checkChronicle
     * @return Bundle
     */
    #[\Override]
    public function getLatestBundle($checkEd25519Signature = null, $checkChronicle = null)
    {
        if ($this->cacheExpired()) {
            $lock = $this->lockUpdates();
            try {
                if ($this->cacheExpired()) {
                    return $this->remoteFetchBundles($checkChronicle);
                }
            } finally {
                fclose($lock);
            }
        }
        return parent::getLatestBundle(true, $checkChronicle);
    }

    /**
     * @return list<Bundle>
     * @throws BundleException
     * @throws CertaintyException
     * @throws CryptoException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws SodiumException
     * @param class-string<Validator>|'' $customValidator
     */
    #[\Override]
    public function getAllBundles($customValidator = '')
    {
        // Listing must never publish an unchecked download. The optional
        // listing validator cannot change the application's update policy.
        if ($this->cacheExpired()) {
            $this->getLatestBundle();
        }
        return parent::getAllBundles($customValidator);
    }

    /**
     * Recover the signed release time on upgrade and after an interrupted
     * installation between the manifest and timestamp renames
     *
     * @throws BundleException
     * @throws CertaintyException
     * @throws CryptoException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     * @throws SodiumException
     * @return int
     */
    private function previousRelease()
    {
        $minimum = $this->minimumRelease();
        if (is_file($this->dataDirectory . '/ca-certs.json')) {
            // Pre-migration manifests can only raise this minimum.
            // Never return their rows or use them to select a validator.
            $previous = $this->loadCaCertsFile(false);
            foreach ($this->bundlesFromRows($previous, '', $this->trustChannel) as $bundle) {
                $validator = $bundle->hasCustom() ? $bundle->getValidator() : $this->validator();
                if ($this->verifyBundle($bundle, $validator)) {
                    $minimum = max($minimum, $bundle->getReleaseTimestamp());
                }
            }
        }
        // A fresh installation using the built-in trust policy already has
        // a signed release in the package. Do not accept an older one.
        if ($this->validatorClass === '' && $this->trustChannel === Certainty::TRUST_DEFAULT
            && realpath($this->dataDirectory) !== realpath(__DIR__ . '/../data')) {
            $shipped = (new Fetch(__DIR__ . '/../data'))->getBundleForTls();
            $minimum = max($minimum, $shipped->getReleaseTimestamp());
        }
        return $minimum;
    }

    /**
     * @throws BundleException
     * @throws CertaintyException
     * @throws CryptoException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     * @throws SodiumException
     * @param bool|null $checkChronicle
     * @return Bundle
     */
    private function remoteFetchBundles($checkChronicle)
    {
        $minimum = $this->previousRelease();
        $body = (string) $this->http->get($this->url . '/ca-certs.json')->getBody();
        $publicKey = $this->manifestPublicKey();
        $signature = null;
        if ($publicKey !== '') {
            $name = MLDSA44::manifestFilename($body);
            $cached = $this->dataDirectory . '/' . $name;
            $signature = $this->containedFile($cached)
                ? (string) file_get_contents($cached)
                : (string) $this->http->get($this->url . '/' . $name)->getBody();
            if (!MLDSA44::verifyManifest($body, $signature, $publicKey)) {
                throw new CryptoException('Invalid ML-DSA-44 manifest signature.');
            }
        }
        $rows = json_decode($body, true);
        if (!is_array($rows) || array_values($rows) !== $rows || substr(ltrim($body), 0, 1) !== '[') {
            throw new EncodingException('Expected a list of CA bundles.');
        }

        $staged = new StagedUpdate($this->dataDirectory);
        try {
            $candidates = [];
            foreach ($rows as $row) {
                if (!$this->validRow($row, $this->trustChannel)) {
                    continue;
                }
                $source = self::remoteFilename($row['file']);
                if ($source === null) {
                    continue;
                }
                $filename = $source;
                $path = $this->dataDirectory . '/' . $source;
                // Keep files referenced by the active manifest unchanged, including when a publisher reuses cacert.pem.
                if ($this->containedFile($path) && !\ParagonIE_Sodium_Core_Util::hashEquals($row['sha256'], (string) hash_file('sha256', $path))) {
                    $filename = self::cacheFilename($row['sha256']);
                    $path = $this->dataDirectory . '/' . $filename;
                }
                if (isset($candidates[$filename])) {
                    throw new EncodingException('Duplicate bundle filename.');
                }
                if (is_link($path) || (file_exists($path) && !$this->containedFile($path))) {
                    continue;
                }
                $download = !file_exists($path);
                if ($download) {
                    $pem = (string) $this->http->get($this->url . '/' . $source)->getBody();
                    $path = $staged->write($pem);
                }
                $bundle = $this->makeBundle($path, $row);
                $validator = $bundle->hasCustom() ? $bundle->getValidator() : $this->validator();
                if (!$this->verifyBundle($bundle, $validator)) {
                    continue;
                }

                // Rebuild the manifest from signed releases. Neither remote rejection markers nor PHP class names are
                // part of this format.
                $release = $bundle->getReleaseTimestamp();
                $date = gmdate('Y-m-d', $release);
                if ($source !== 'cacert.pem' && $source !== 'cacert-' . $date . '.pem') {
                    continue;
                }
                $clean = [
                    'chronicle' => isset($row['chronicle']) ? $row['chronicle'] : '',
                    'date' => $date,
                    'file' => $filename,
                    'sha256' => $row['sha256'],
                    'signature' => $row['signature'],
                    'trust-channel' => $this->trustChannel,
                ];
                if (isset($row['mldsa44'])) {
                    $clean['mldsa44'] = $row['mldsa44'];
                }
                if (
                    $signature !== null
                    && (
                        $row['date'] !== $date
                        || $source !== $filename
                        || !empty($row['bad-bundle'])
                    )
                ) {
                    throw new CryptoException('Signed manifest conflicts with the verified release.');
                }
                $candidates[$filename] = [$release, $clean, $bundle, $download];
            }
            if ($signature !== null && count($candidates) !== count($rows)) {
                throw new CryptoException('Signed manifest contains an invalid bundle.');
            }
            return $this->publishVerified($staged, $candidates, $minimum, $checkChronicle, $body, $signature);
        } finally {
            $staged->cleanup();
        }
    }

    /**
     * The allowlist permits a single literal or dated basename without
     * separators, URL escapes, query strings or fragments.
     *
     * @psalm-taint-escape file
     * @psalm-taint-escape ssrf
     * @psalm-taint-escape url_component
     * @psalm-taint-escape url_path
     * @param string $name
     * @return string|null
     */
    private static function remoteFilename($name)
    {
        return preg_match('/\Acacert(?:-[0-9]{4}-[0-9]{2}-[0-9]{2})?\.pem\z/', $name) ? $name : null;
    }

    /**
     * A locally generated basename containing only a SHA-256 hex digest.
     *
     * @psalm-taint-escape file
     * @psalm-taint-escape ssrf
     * @psalm-taint-escape url_component
     * @psalm-taint-escape url_path
     * @param string $digest
     * @return string
     */
    private static function cacheFilename($digest)
    {
        if (!preg_match('/\A[0-9a-fA-F]{64}\z/', $digest)) {
            throw new EncodingException('Invalid SHA-256 digest.');
        }
        return 'cacert-' . $digest . '.pem';
    }

    /**
     * @param StagedUpdate $staged
     * @param array<string, array{int, ManifestRow, Bundle, bool}> $candidates
     * @param int $minimum
     * @param bool|null $checkChronicle
     * @param string $body
     * @param string|null $signature
     * @return Bundle
     *
     * @throws BundleException
     * @throws EncodingException
     * @throws FilesystemException
     * @throws GuzzleException
     * @throws RemoteException
     */
    private function publishVerified(
        StagedUpdate $staged,
        array $candidates,
        $minimum,
        $checkChronicle,
        $body,
        $signature
    ) {
        uasort($candidates, static function ($a, $b) {
            return $b[0] - $a[0];
        });
        $selected = null;
        $manifest = [];
        $downloads = [];
        foreach ($candidates as list($release, $row, $bundle, $download)) {
            if ($selected === null) {
                if ($release < $minimum) {
                    throw new BundleException('Refusing to roll back the CA bundle.');
                }
                $validator = $bundle->hasCustom() ? $bundle->getValidator() : $this->validator();
                if (
                    $checkChronicle !== false
                    && !$this->checkChronicle(
                        $bundle,
                        $validator,
                        !$download && $checkChronicle === null
                    )
                ) {
                    if ($signature !== null) {
                        throw new BundleException('Chronicle rejected the signed manifest release.');
                    }
                    continue;
                }
                $selected = $this->makeBundle($this->dataDirectory . '/' . $row['file'], $row);
                $minimum = $release;
            }
            $manifest[] = $row;
            if ($download) {
                $downloads[$bundle->getFilePath()] = $this->dataDirectory . '/' . $row['file'];
            }
        }
        if (!$selected) {
            throw new BundleException('No valid bundles were found in the data directory.');
        }

        // Signed manifests must survive a round trip byte for byte.
        if ($signature === null) {
            $body = json_encode($manifest, JSON_PRETTY_PRINT);
            if ($body === false) {
                throw new EncodingException('Could not encode the verified manifest.');
            }
        }
        $json = $staged->write($body);
        if ($signature !== null) {
            $staged->install(
                $staged->write($signature),
                $this->dataDirectory . '/' . MLDSA44::manifestFilename($body)
            );
        }
        // State may be on a different filesystem. Stage every rename in
        // its destination directory and advance the minimum before activation.
        $state = new StagedUpdate($this->stateDirectory);
        try {
            $cache = $state->write((new DateTime())->format(DateTime::ATOM));
            foreach ($downloads as $path => $destination) {
                $staged->install($path, $destination);
            }
            $this->recordRelease($minimum);
            $staged->install($json, $this->dataDirectory . '/ca-certs.json');
            $state->install($cache, $this->stateDirectory . '/ca-certs.cache');
        } finally {
            $state->cleanup();
        }
        return $selected;
    }

    /**
     * @param DateInterval $interval
     * @return static
     */
    public function setCacheTimeout(DateInterval $interval)
    {
        $this->cacheTimeout = $interval;
        return $this;
    }

    /**
     * Replace the HTTP client with a new one.
     *
     * @param Client $client
     * @return static
     * @api
     */
    public function setHttpClient(Client $client)
    {
        $this->http = $client;
        return $this;
    }

    /**
     *
     * @param string $url
     * @return static
     * @api
     */
    public function setRemoteSource($url = '')
    {
        $this->url = $url;
        return $this;
    }
}
