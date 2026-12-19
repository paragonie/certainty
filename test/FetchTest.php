<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Fetch;
use Throwable;

/**
 * Class FetchTest
 * @package ParagonIE\Certainty\Tests
 */
class FetchTest extends TemporaryDirectoryTestCase
{
    /**
     * @var string
     */
    protected $defaultDir;

    /** @var string */
    protected $root;

    protected function setUp(): void
    {
        parent::setUp();
        $this->defaultDir = dirname(__DIR__) . '/data';
        if (!\is_dir($this->defaultDir)) {
            \mkdir($this->defaultDir);
        }
        $this->root = __DIR__ . '/static/';
    }

    /**
     * @covers \ParagonIE\Certainty\Fetch
     */
    public function testEmptyDir()
    {
        try {
            (new Fetch($this->root . 'empty-dir'))->getAllBundles();
            $this->fail('Expected an exception.');
        } catch (\Exception $ex) {
            $this->assertSame(
                'ca-certs.json not found in data directory.',
                $ex->getMessage()
            );
        }
    }

    /**
     * @covers \ParagonIE\Certainty\Fetch
     * @throws Throwable
     */
    public function testEmptyJson()
    {
        $this->assertSame(
            [],
            (new Fetch($this->root . 'data-empty'))
                ->setValidatorClass(LegacyValidator::class)
                ->getAllBundles()
        );
    }

    /**
     * @throws Throwable
     */
    public function testManifestCannotRequestAutoloading(): void
    {
        $row = json_decode(file_get_contents($this->defaultDir . '/ca-certs.json'), true)[0];
        $row['custom'] = 'UnconfiguredValidator';
        copy($this->defaultDir . '/' . $row['file'], $this->dir . '/' . $row['file']);
        file_put_contents($this->dir . '/ca-certs.json', json_encode([$row]));
        $autoload = static function (string $class) use ($row): void {
            if ($class === $row['custom']) {
                self::fail('The manifest triggered autoloading.');
            }
        };
        spl_autoload_register($autoload);
        try {
            $fetch = (new Fetch($this->dir))->setValidatorClass(LegacyValidator::class);
            $this->assertInstanceOf(LegacyValidator::class, $fetch->getLatestBundle()->getValidator());
            $this->assertInstanceOf(
                ChronicleTestValidator::class,
                $fetch->getAllBundles(ChronicleTestValidator::class)[0]->getValidator()
            );
        } finally {
            spl_autoload_unregister($autoload);
        }
    }

    /**
     * @throws Throwable
     */
    public function testOnlyContainedLocalPemFilesAreListed(): void
    {
        $row = json_decode(file_get_contents($this->defaultDir . '/ca-certs.json'), true)[0];
        copy($this->defaultDir . '/' . $row['file'], $this->dir . '/combined.pem');
        $row['file'] = 'combined.pem';
        $rows = [$row];
        foreach (['../' . basename($this->dir) . '/combined.pem', './combined.pem', 'combined.pem' . "\n", [], null] as $file) {
            $rows[] = ['file' => $file] + $row;
        }
        if (@symlink($this->dir . '/combined.pem', $this->dir . '/link.pem')) {
            $rows[] = ['file' => 'link.pem'] + $row;
        }
        file_put_contents($this->dir . '/ca-certs.json', json_encode($rows));
        $this->assertCount(1, (new Fetch($this->dir))->setValidatorClass(LegacyValidator::class)->getAllBundles());
    }

    /**
     * @throws Throwable
     */
    public function testInvalid()
    {
        foreach (['ca-certs.json', 'cacert-2017-09-20.pem'] as $file) {
            copy($this->root . 'data-invalid/' . $file, $this->dir . '/' . $file);
        }
        try {
            (new Fetch($this->dir))->setValidatorClass(LegacyValidator::class)->getLatestBundle();
            $this->fail('Expected an exception.');
        } catch (\Exception $ex) {
            $this->assertSame(
                'No valid bundles were found in the data directory.',
                $ex->getMessage()
            );
        }
    }

    /**
     * @throws CertaintyException
     * @throws \SodiumException
     * @throws Throwable
     */
    public function testLiveDataDir()
    {
        // Check the manifest against the newest dated PEM shipped in this checkout.
        $files = glob($this->defaultDir . '/cacert-????-??-??.pem');
        $this->assertNotEmpty($files);
        $path = max($files);
        $latest = (new Fetch($this->defaultDir))->getLatestBundle(true, false);
        $this->assertSame($path, $latest->getFilePath());
        $this->assertSame(hash_file('sha256', $path), $latest->getSha256Sum());
    }
}
