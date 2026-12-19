<?php
namespace ParagonIE\Certainty;

use DateTimeImmutable;
use DateTimeZone;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\FilesystemException;
use ParagonIE\ConstantTime\Hex;
use TypeError;

/**
 * Class Bundle
 *
 * Encapsulates a certificate bundle
 *
 * @api
 * @package ParagonIE\Certainty
 */
class Bundle
{
    /** @var string|null */
    protected $mldsa44;

    /**
     * @var string $chronicleHash
     */
    protected $chronicleHash = '';

    /**
     * @var ?Validator $customValidator
     */
    protected $customValidator = null;

    /**
     * @var string $filePath
     */
    protected $filePath = '';

    /**
     * @var string $sha256sum
     */
    protected $sha256sum = '';

    /**
     * @var string $signature
     */
    protected $signature = '';

    /**
     * @var string $trustChannel
     */
    protected $trustChannel = Certainty::TRUST_DEFAULT;

    /**
     * Bundle constructor.
     *
     * @param string $filePath              Path to the CACert bundle
     * @param string $sha256sum             Hex-encoded string
     * @param string $signature             Hex-encoded string
     * @param class-string|Validator|'' $customValidator Fully-Qualified Class Name
     * @param string $chronicleHash         Chronicle Hash
     * @param string $trustChannel          Default trust channel for this bundle
     * @param string|null $mldsa44 Base64 ML-DSA-44 signature, when supplied
     * @throws TypeError
     */
    public function __construct(
        $filePath = '',
        $sha256sum = '',
        $signature = '',
        $customValidator = '',
        $chronicleHash = '',
        $trustChannel = Certainty::TRUST_DEFAULT,
        $mldsa44 = null
    ) {
        $this->mldsa44 = $mldsa44;
        $this->filePath = $filePath;
        $this->sha256sum = $sha256sum;
        $this->signature = $signature;
        $this->chronicleHash = $chronicleHash;
        if ($customValidator instanceof Validator) {
            $this->customValidator = $customValidator;
        } elseif ($customValidator !== '') {
            if (!Validator::isValidatorClass($customValidator)) {
                throw new TypeError('Invalid validator class');
            }
            $this->customValidator = new $customValidator();
        }
        $this->trustChannel = $trustChannel;
    }

    /**
     * @return string|null
     */
    public function getMLDSA44Signature()
    {
        return $this->mldsa44;
    }

    /**
     * Creates a symbolic link that points to this bundle.
     *
     * @param string $destination
     * @param bool $unlinkIfExists
     * @return bool
     * @throws CertaintyException
     */
    public function createSymlink($destination = '', $unlinkIfExists = false)
    {
        if (file_exists($destination)) {
            if ($unlinkIfExists) {
                unlink($destination);
            } else {
                throw new FilesystemException('Destination already exists.');
            }
        }
        return symlink($this->filePath, $destination);
    }

    /**
     * @return string
     * @throws CertaintyException
     */
    public function getFileContents()
    {
        $contents = file_get_contents($this->filePath);
        if (!is_string($contents)) {
            throw new FilesystemException('Could not read file ' . $this->filePath);
        }
        return (string) $contents;
    }

    /**
     * @return string
     */
    public function getFilePath()
    {
        return $this->filePath;
    }

    /**
     * @throws CertaintyException
     * @throws Exception\BundleException
     * @return int
     */
    public function getReleaseTimestamp()
    {
        $contents = $this->getFileContents();
        if (preg_match('/\A## Certainty release: ([0-9]{10}) ([^\r\n]+)\r?\n/', $contents, $match)
            && $match[2] === $this->trustChannel) {
            return (int) $match[1];
        }
        if ($this->trustChannel === Certainty::TRUST_DEFAULT && preg_match(
            '/\A##\r?\n## Bundle of CA Root Certificates\r?\n##\r?\n## Certificate data from Mozilla as of: ([^\r\n]+) GMT\r?\n/',
            $contents,
            $match
        )) {
            $date = DateTimeImmutable::createFromFormat(
                '!D M j H:i:s Y',
                $match[1],
                new DateTimeZone('UTC')
            );
            if ($date && $date->format('D M j H:i:s Y') === str_replace('  ', ' ', $match[1])) {
                return $date->getTimestamp();
            }
        }
        throw new Exception\BundleException('Missing or invalid signed release timestamp.');
    }

    /**
     * Get the SHA256 hash of this bundle's contents. Defaults
     * to returning a hex-encoded string.
     *
     * @param bool $raw Return a raw binary string rather than hex-encoded?
     * @return string
     */
    public function getSha256Sum($raw = false)
    {
        if ($raw) {
            return Hex::decode($this->sha256sum);
        }
        return $this->sha256sum;
    }

    /**
     * Get the Ed25519 signature for this bundle. Defaults
     * to returning a hex-encoded string.
     *
     * @param bool $raw Return a raw binary string rather than hex-encoded?
     * @return string
     */
    public function getSignature($raw = false)
    {
        if ($raw) {
            return Hex::decode($this->signature);
        }
        return $this->signature;
    }

    /**
     * @return string
     */
    public function getTrustChannel()
    {
        return $this->trustChannel;
    }

    /**
     * Get the Chronicle hash (always base64url-encoded)
     *
     * @return string
     */
    public function getChronicleHash()
    {
        return $this->chronicleHash;
    }

    /**
     * Return the supplied validator or a default for standalone use.
     * @return Validator
     */
    public function getValidator()
    {
        return $this->customValidator !== null ? $this->customValidator : new Validator();
    }

    /**
     * Does this Bundle need a custom validator? This is typically only true
     * if a custom CA cert is being employed in addition to the Mozilla bundles.
     *
     * @return bool
     */
    public function hasCustom()
    {
        return $this->customValidator !== null;
    }
}
