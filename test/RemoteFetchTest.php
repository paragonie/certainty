<?php
namespace ParagonIE\Certainty\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use ParagonIE\Certainty\Composer;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\RemoteFetch;
use PHPUnit\Framework\TestCase;

/**
 * Class RemoteFetchTest
 * @package ParagonIE\Certainty\Tests
 */
class RemoteFetchTest extends TestCase
{
    /** @var string */
    protected $dir;

    protected $ranOnce = false;

    /**
     * @before
     */
    public function before()
    {
        $this->ranOnce = true;
        $this->dir = __DIR__ . '/static/data-remote';
        if (!\is_dir($this->dir)) {
            \mkdir($this->dir);
        }
    }

    /**
     * @after
     */
    public function after()
    {
        if (file_exists($this->dir . '/ca-certs.json')) {
            \unlink($this->dir . '/ca-certs.json');
        }
        foreach (['ca-certs.cache', 'ca-certs-chronicle.cache'] as $cache) {
            if (file_exists($this->dir . '/' . $cache)) {
                \unlink($this->dir . '/' . $cache);
            }
        }
        foreach(\glob($this->dir . '/*.pem') as $f) {
            $real = \realpath($f);
            if (\strpos($real, $this->dir) === 0) {
                \unlink($f);
            }
        }
    }

    /**
     * @covers \ParagonIE\Certainty\RemoteFetch
     * @throws CertaintyException
     * @throws \SodiumException
     */
    public function testRemoteFetch()
    {
        if (!$this->ranOnce) {
            $this->before();
        }
        $this->assertFalse(\file_exists($this->dir . '/ca-certs.json'));
        $fetch = new RemoteFetch($this->dir);
        Composer::dos2unixAll($this->dir);
        $fetch->getLatestBundle();
        $this->assertTrue(\file_exists($this->dir . '/ca-certs.json'));

        // Force a cache expiration
        \file_put_contents(
            $this->dir . '/ca-certs.cache',
            (new \DateTime())
                ->sub(new \DateInterval('PT06H'))
                ->format(\DateTime::ATOM)
        );
        $fetch->setCacheTimeout(new \DateInterval('PT01M'));
        $this->assertTrue($fetch->cacheExpired());


        $latest = $fetch->getLatestBundle();
        file_put_contents($latest->getFilePath(), ' corrupt', FILE_APPEND);
        (new RemoteFetch($this->dir))->getLatestBundle();

        $cacerts = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true);
        $this->assertTrue(!empty($cacerts[0]['bad-bundle']));
    }

    public function testLatest()
    {
        if (!$this->ranOnce) {
            $this->before();
        }
        $dir = dirname(__DIR__) . '/data';
        $rows = json_decode(file_get_contents($dir . '/ca-certs.json'), true, flags: JSON_THROW_ON_ERROR);
        [$unlisted, $latest, $older] = $rows;

        // A cached remote manifest can lag the PEM files already on disk.
        foreach ([$unlisted, $latest, $older] as $row) {
            copy($dir . '/' . $row['file'], $this->dir . '/' . $row['file']);
        }
        Composer::dos2unixAll($this->dir);
        $http = new Client(['handler' => new MockHandler([
            new Response(200, [], json_encode([$older, $latest], JSON_THROW_ON_ERROR))
        ])]);
        $fetch = new RemoteFetch($this->dir, http: $http);
        $bundle = $fetch->getLatestBundle();
        $this->assertSame($this->dir . '/' . $latest['file'], $bundle->getFilePath());
        $this->assertSame(hash_file('sha256', $bundle->getFilePath()), $bundle->getSha256Sum());
    }
}
