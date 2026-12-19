<?php
namespace ParagonIE\Certainty;

use ParagonIE\Certainty\Exception\FilesystemException;

/**
 * @internal
 */
final class StagedUpdate
{
    /** @var array<string, true> */
    private $pending = [];

    /** @var string */
    private $directory;

    /**
     * @param string $directory
     */
    public function __construct($directory)
    {
        $this->directory = $directory;
    }

    /**
     * @throws FilesystemException
     * @param string $contents
     * @return string
     */
    public function write($contents)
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
     * @param string $path
     * @param string $destination
     * @return void
     */
    public function install($path, $destination)
    {
        if (!isset($this->pending[$path]) || !rename($path, $destination)) {
            throw new FilesystemException('Could not install ' . $destination);
        }
        unset($this->pending[$path]);
    }

    /**
     * @return void
     */
    public function cleanup()
    {
        foreach ($this->pending as $path => $_) {
            unlink($path);
        }
    }
}
