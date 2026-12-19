<?php
declare(strict_types=1);
namespace ParagonIE\Certainty;

use DateTimeImmutable;
use DateTimeZone;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\FilesystemException;
use ParagonIE\ConstantTime\Hex;
use TypeError;
use function file_exists, file_get_contents, is_a, is_string, symlink, unlink;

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
    /**
     * @var string $chronicleHash
     */
    protected string $chronicleHash = '';

    /**
     * @var ?Validator $customValidator
     */
    protected ?Validator $customValidator = null;

    /**
     * @var string $filePath
     */
    protected string $filePath = '';

    /**
     * @var string $sha256sum
     */
    protected string $sha256sum = '';

    /**
     * @var string $signature
     */
    protected string $signature = '';

    /**
     * @var string $trustChannel
     */
    protected string $trustChannel = Certainty::TRUST_DEFAULT;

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
        string $filePath = '',
        string $sha256sum = '',
        string $signature = '',
        string|Validator $customValidator = '',
        string $chronicleHash = '',
        string $trustChannel = Certainty::TRUST_DEFAULT,
        protected ?string $mldsa44 = null
    ) {
        $this->filePath = $filePath;
        $this->sha256sum = $sha256sum;
        $this->signature = $signature;
        $this->chronicleHash = $chronicleHash;
        if ($customValidator instanceof Validator) {
            $this->customValidator = $customValidator;
        } elseif ($customValidator !== '') {
            if (!is_a($customValidator, Validator::class, true)) {
                throw new TypeError('Invalid validator class');
            }
            $this->customValidator = new $customValidator();
        }
        $this->trustChannel = $trustChannel;
    }

    public function getMLDSA44Signature(): ?string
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
    public function createSymlink(string $destination = '', bool $unlinkIfExists = false): bool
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
    public function getFileContents(): string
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
    public function getFilePath(): string
    {
        return $this->filePath;
    }

    /**
     * @throws CertaintyException
     * @throws Exception\BundleException
     */
    public function getReleaseTimestamp(): int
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
    public function getSha256Sum(bool $raw = false): string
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
    public function getSignature(bool $raw = false): string
    {
        if ($raw) {
            return Hex::decode($this->signature);
        }
        return $this->signature;
    }

    /**
     * @return string
     */
    public function getTrustChannel(): string
    {
        return $this->trustChannel;
    }

    /**
     * Get the Chronicle hash (always base64url-encoded)
     *
     * @return string
     */
    public function getChronicleHash(): string
    {
        return $this->chronicleHash;
    }

    /**
     * Return the supplied validator or a default for standalone use.
     */
    public function getValidator(): Validator
    {
        return $this->customValidator ?? new Validator();
    }

    /**
     * Does this Bundle need a custom validator? This is typically only true
     * if a custom CA cert is being employed in addition to the Mozilla bundles.
     *
     * @return bool
     */
    public function hasCustom(): bool
    {
        return $this->customValidator !== null;
    }
}
