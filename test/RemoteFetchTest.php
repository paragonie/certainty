<?php
namespace ParagonIE\Certainty\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use ParagonIE\Certainty\RemoteFetch;

class RemoteFetchTest extends TemporaryDirectoryTestCase
{
    private array $rows;

    protected function setUp(): void
    {
        parent::setUp();
        $rows = json_decode(file_get_contents(__DIR__ . '/../data/ca-certs.json'), true, flags: JSON_THROW_ON_ERROR);
        $this->rows = array_slice($rows, 0, 3);
        foreach ($this->rows as $i => $row) {
            $this->rows[$i]['custom'] = ChronicleTestValidator::class;
        }
        ChronicleTestValidator::$checks = [];
    }

    private function pem(array $row): string
    {
        $contents = file_get_contents(__DIR__ . '/../data/' . $row['file']);
        return str_replace("\r\n", "\n", $contents);
    }

    public function testRemoteFetch(): void
    {
        [$newest, $older] = $this->rows;
        $manifest = json_encode([$newest, $older], JSON_THROW_ON_ERROR);
        $handler = new MockHandler([
            new Response(200, [], $manifest),
            new Response(200, [], $this->pem($newest)),
            new Response(200, [], $this->pem($older)),
            // After expiry, only the manifest needs downloading again.
            new Response(200, [], $manifest),
        ]);
        $fetch = new RemoteFetch($this->dir, http: new Client(['handler' => $handler]));
        $this->assertFileDoesNotExist($this->dir . '/ca-certs.json');
        $this->assertSame($newest['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertFileExists($this->dir . '/ca-certs.json');
        $this->assertFalse($fetch->cacheExpired());

        file_put_contents(
            $this->dir . '/ca-certs.cache',
            (new \DateTime('-6 hours'))->format(\DateTime::ATOM)
        );
        $fetch->setCacheTimeout(new \DateInterval('PT01M'));
        $this->assertTrue($fetch->cacheExpired());

        $latest = $fetch->getLatestBundle();
        $this->assertCount(0, $handler);
        file_put_contents($latest->getFilePath(), ' corrupt', FILE_APPEND);
        $fallback = (new RemoteFetch($this->dir))->getLatestBundle();
        $this->assertSame($older['sha256'], $fallback->getSha256Sum());
        $this->assertSame([$newest['chronicle'], $older['chronicle']], ChronicleTestValidator::$checks);

        $data = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true, flags: JSON_THROW_ON_ERROR);
        $this->assertStringContainsString('SHA256 mismatch', $data[0]['bad-bundle']);
    }

    public function testLatest(): void
    {
        [$unlisted, $latest, $older] = $this->rows;

        // A cached remote manifest can lag the PEM files already on disk.
        foreach ([$unlisted, $latest, $older] as $row) {
            file_put_contents($this->dir . '/' . $row['file'], $this->pem($row));
        }
        $http = new Client(['handler' => new MockHandler([
            new Response(200, [], json_encode([$older, $latest], JSON_THROW_ON_ERROR))
        ])]);
        $fetch = new RemoteFetch($this->dir, http: $http);
        $bundle = $fetch->getLatestBundle();
        $this->assertSame($this->dir . '/' . $latest['file'], $bundle->getFilePath());
        $this->assertSame(hash_file('sha256', $bundle->getFilePath()), $bundle->getSha256Sum());
    }
}
