<?php
declare(strict_types=1);
namespace ParagonIE\Certainty;

use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\FilesystemException;
use ParagonIE\ConstantTime\Hex;
use TypeError;

/**
 * Class Bundle
 *
 * Encapsulates a certificate bundle
 *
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
     * @param class-string $customValidator Fully-Qualified Class Name
     * @param string $chronicleHash         Chronicle Hash
     * @param string $trustChannel          Default trust channel for this bundle
     * @throws TypeError
     */
    public function __construct(
        string $filePath = '',
        string $sha256sum = '',
        string $signature = '',
        string $customValidator = '',
        string $chronicleHash = '',
        string $trustChannel = Certainty::TRUST_DEFAULT
    ) {
        $this->filePath = $filePath;
        $this->sha256sum = $sha256sum;
        $this->signature = $signature;
        $this->chronicleHash = $chronicleHash;
        if ($customValidator !== '' && \class_exists($customValidator)) {
            /** @psalm-suppress MixedMethodCall */
            $validator = new $customValidator();
            if (!$validator instanceof Validator) {
                throw new TypeError('Invalid validator class');
            }
            $this->customValidator = $validator;
        }
        $this->trustChannel = $trustChannel;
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
        if (\file_exists($destination)) {
            if ($unlinkIfExists) {
                \unlink($destination);
            } else {
                throw new FilesystemException('Destination already exists.');
            }
        }
        return \symlink($this->filePath, $destination);
    }

    /**
     * @return string
     * @throws CertaintyException
     */
    public function getFileContents(): string
    {
        $contents = \file_get_contents($this->filePath);
        if (!\is_string($contents)) {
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
