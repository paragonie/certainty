<?php
namespace ParagonIE\Certainty;

use Composer\Script\Event;
use GuzzleHttp\Exception\ConnectException;

/**
 * Class Composer
 * @api
 * @package ParagonIE\Certainty
 */
class Composer
{
    /**
     * @param Event $event
     *
     * @throws ConnectException
     * @throws Exception\CertaintyException
     * @throws \SodiumException
     * @return void
     * @psalm-suppress UnresolvableInclude
     */
    public static function postAutoloadDump(Event $event)
    {
        $travis = \getenv('TRAVIS');
        if ($travis !== false && $travis !== '' && $travis !== '0') {
            // GnuTLS error
            return;
        }
        /** @var string $vendorDir */
        $vendorDir = $event->getComposer()->getConfig()->get('vendor-dir');
        require_once $vendorDir . '/autoload.php';

        $dataDir = \dirname($vendorDir) . '/data';
        $fetch = new RemoteFetch($dataDir, RemoteFetch::DEFAULT_URL, null, null, '', '', 30);
        $maxAttempts = \getenv('GITHUB_ACTIONS') === 'true' ? 3 : 1;
        for ($attempt = 1; $attempt <= $maxAttempts; ++$attempt) {
            try {
                self::dos2unixAll($dataDir);
                $fetch->getLatestBundle();
                break;
            } catch (ConnectException $ex) {
                if ($attempt === $maxAttempts) {
                    throw $ex;
                }
                $event->getIO()->writeError("Certainty connection failed. Retrying in {$attempt}s.");
                \sleep($attempt);
            }
        }

        echo '[OK] Remote Fetch of latest CACert Bundle', PHP_EOL;
    }

    /**
     * Prevent newline weirdness with Git from causing invalid files (SHA-256, signatures)
     *
     * @param string $dataDir
     * @return void
     */
    public static function dos2unixAll($dataDir)
    {
        $files = glob($dataDir . '/*.pem');
        if ($files === false) {
            throw new Exception\FilesystemException('Could not list PEM files in ' . $dataDir);
        }
        foreach ($files as $pemFile) {
            if (is_link($pemFile) || !is_file($pemFile)) {
                continue;
            }
            $contents = file_get_contents($pemFile);
            if ($contents === false) {
                throw new Exception\FilesystemException('Could not read ' . $pemFile);
            }
            $fixed = str_replace("\r\n", "\n", $contents);
            if ($contents !== $fixed && file_put_contents($pemFile, $fixed) !== strlen($fixed)) {
                throw new Exception\FilesystemException('Could not normalize ' . $pemFile);
            }
        }
    }
}
