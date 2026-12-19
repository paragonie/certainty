<?php
declare(strict_types=1);
namespace ParagonIE\Certainty;

use ParagonIE\Certainty\Exception\FilesystemException;
use Random\RandomException;
use function bin2hex, date, fflush, fopen, fwrite, random_bytes, rename, strlen, unlink;

/**
 * @internal
 */
final class StagedUpdate
{
    /** @var array<string, true> */
    private array $pending = [];

    public function __construct(private readonly string $directory)
    {}

    /**
     * @throws FilesystemException
     * @throws RandomException
     */
    public function write(string $contents): string
    {
        $path = $this->directory
            . '/ca-certs-'
            . date('ymd')
            . '-'
            . bin2hex(random_bytes(16))
            . '.tmp';
        $stream = fopen($path, 'xb');
        if (!$stream) {
            throw new FilesystemException('Could not stage CA update.');
        }
        $this->pending[$path] = true;
        try {
            if (fwrite($stream, $contents) !== strlen($contents) || !fflush($stream)) {
                throw new FilesystemException('Could not write complete CA update.');
            }
        } finally {
            fclose($stream);
        }
        return $path;
    }

    /**
     * @throws FilesystemException
     */
    public function install(string $path, string $destination): void
    {
        if (!isset($this->pending[$path]) || !rename($path, $destination)) {
            throw new FilesystemException('Could not install ' . $destination);
        }
        unset($this->pending[$path]);
    }

    public function cleanup(): void
    {
        foreach ($this->pending as $path => $_) {
            unlink($path);
        }
    }
}
