<?php
declare(ticks = 1);
namespace ParagonIE\Certainty\Tests;

use DateInterval;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use ParagonIE\Certainty\Exception\{
    BundleException,
    CertaintyException,
    CryptoException,
    EncodingException,
    FilesystemException,
    RemoteException
};
use ParagonIE\Certainty\{
    Fetch,
    MLDSA44,
    RemoteFetch
};
use RuntimeException;
use SodiumException;
use stdClass;
use Throwable;

class RemoteFetchTest extends TemporaryDirectoryTestCase
{
    private array $rows;

    protected function setUp(): void
    {
        parent::setUp();
        $rows = json_decode(
            file_get_contents(__DIR__ . '/../data/ca-certs.json'),
            true,
            flags: JSON_THROW_ON_ERROR
        );
        $this->rows = array_slice($rows, 0, 3);
        ChronicleTestValidator::$checks = [];
    }

    private function pem(array $row): string
    {
        $contents = file_get_contents(__DIR__ . '/../data/' . $row['file']);
        return str_replace("\r\n", "\n", $contents);
    }

    /**
     * @throws Throwable
     */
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
        $fetch->setValidatorClass(ChronicleTestValidator::class);
        $this->assertFileDoesNotExist($this->dir . '/ca-certs.json');
        $this->assertSame($newest['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertFileExists($this->dir . '/ca-certs.json');
        $this->assertFalse($fetch->cacheExpired());

        file_put_contents(
            $this->dir . '/ca-certs.cache',
            (new \DateTime('-6 hours'))->format(\DateTime::ATOM)
        );
        $fetch->setCacheTimeout(new DateInterval('PT01M'));
        $this->assertTrue($fetch->cacheExpired());

        $latest = $fetch->getLatestBundle();
        $this->assertCount(0, $handler);
        file_put_contents($latest->getFilePath(), ' corrupt', FILE_APPEND);
        $cached = (new RemoteFetch($this->dir))
            ->setValidatorClass(ChronicleTestValidator::class);
        $this->expectException(BundleException::class);
        $this->expectExceptionMessage('roll back');
        $cached->getLatestBundle();
    }

    /**
     * @throws CertaintyException
     * @throws GuzzleException
     * @throws SodiumException
     */
    private function remote(array $responses): RemoteFetch
    {
        $client = new Client(['handler' => new MockHandler($responses)]);
        return (new RemoteFetch($this->dir, http: $client))
            ->setValidatorClass(ChronicleTestValidator::class);
    }

    /**
     * @throws Throwable
     */
    public function testRejectedRefreshPreservesTheActiveFiles(): void
    {
        [$latest, $older] = $this->rows;
        $this->remote([
            new Response(200, [], json_encode([$older])),
            new Response(200, [], $this->pem($older)),
        ])->getLatestBundle();

        $manifest = $this->dir . '/ca-certs.json';
        $cache = $this->dir . '/ca-certs.cache';
        $original = file_get_contents($manifest);
        $expired = '2000-01-01T00:00:00+00:00';
        file_put_contents($cache, $expired);
        $invalid = $latest;
        $invalid['signature'] = $older['signature'];
        $unlogged = $latest;
        $unlogged['chronicle'] = 'missing';
        foreach ([
            [new Response(200, [], '{}')],
            [new Response(200, [], '[]')],
            [new Response(200, [], json_encode([$invalid])), new Response(200, [], $this->pem($latest))],
            [new Response(200, [], json_encode([$unlogged])), new Response(200, [], $this->pem($latest))],
            [new Response(200, [], json_encode([$latest])), new Response(200, [], 'incomplete')],
        ] as $responses) {
            try {
                $this->remote($responses)->getLatestBundle();
                $this->fail('Rejected update was installed.');
            } catch (BundleException | EncodingException) {
                $this->assertSame($original, file_get_contents($manifest));
                $this->assertSame($expired, file_get_contents($cache));
                $this->assertFileDoesNotExist($this->dir . '/' . $latest['file']);
                $this->assertSame([], glob($this->dir . '/*.tmp'));
                $this->assertSame(
                    $older['sha256'],
                    (new Fetch($this->dir))
                        ->setValidatorClass(ChronicleTestValidator::class)
                        ->getLatestBundle()
                        ->getSha256Sum()
                );
            }
        }

        $updated = $this->remote([
            new Response(200, [], json_encode([$latest])),
            new Response(200, [], $this->pem($latest)),
        ])->getLatestBundle();
        $this->assertSame($latest['sha256'], $updated->getSha256Sum());
        $this->assertSame($latest['sha256'], hash_file('sha256', $updated->getFilePath()));
        $this->assertNotSame($original, file_get_contents($manifest));
        $this->assertNotSame($expired, file_get_contents($cache));
        $this->assertSame([], glob($this->dir . '/*.tmp'));
    }

    /**
     * @throws Throwable
     */
    public function testRemoteMetadataCannotChoosePolicyOrReorderSignedReleases(): void
    {
        [$latest, $older] = $this->rows;
        $latest['bad-bundle'] = 'remote';
        $latest['custom'] = stdClass::class;
        $older['date'] = '2099-12-31';
        $bundle = $this->remote([
            new Response(200, [], json_encode([$older, $latest])),
            new Response(200, [], $this->pem($older)),
            new Response(200, [], $this->pem($latest)),
        ])->getLatestBundle();
        $this->assertSame($latest['sha256'], $bundle->getSha256Sum());
        $data = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true);
        $this->assertSame(
            array_column(
                array_slice($this->rows, 0, 2),
                'date'
            ),
            array_column($data, 'date')
        );
        $this->assertArrayNotHasKey('custom', $data[0]);
        $this->assertArrayNotHasKey('bad-bundle', $data[0]);
    }

    /**
     * @throws Throwable
     */
    public function testRollbackRefusedAfterRestartAndOnUpgrade(): void
    {
        [$latest, $older] = $this->rows;
        $manifest = $this->dir . '/ca-certs.json';
        $original = json_encode([$latest]);
        file_put_contents($manifest, $original);
        file_put_contents($this->dir . '/' . $latest['file'], $this->pem($latest));
        $older['date'] = '2099-12-31';
        for ($i = 0; $i < 2; ++$i) {
            $fetch = $this->remote([
                new Response(200, [], json_encode([$older])),
                new Response(200, [], $this->pem($older)),
            ])->setCacheTimeout(new DateInterval('PT0S'));
            try {
                $fetch->getLatestBundle();
                $this->fail('An older signed release replaced the local one.');
            } catch (BundleException $ex) {
                $this->assertStringContainsString('roll back', $ex->getMessage());
                $this->assertSame($original, file_get_contents($manifest));
                $this->assertFileDoesNotExist($this->dir . '/' . $older['file']);
            }
            if ($i === 0) {
                $this->remote([new Response(200, [], $original)])->getLatestBundle();
                $original = file_get_contents($manifest);
                // The persisted timestamp still applies without the previous PEM.
                unlink($this->dir . '/' . $latest['file']);
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testDefaultTrustAcceptsTheShippedData(): void
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $rows = json_decode($manifest, true, flags: JSON_THROW_ON_ERROR);
        $signature = file_get_contents(__DIR__ . '/../data/' . MLDSA44::manifestFilename($manifest));
        $responses = [new Response(200, [], $manifest), new Response(200, [], $signature)];
        foreach ($rows as $row) {
            $responses[] = new Response(200, [], $this->pem($row));
        }
        $http = new Client(['handler' => new MockHandler($responses)]);
        $fetch = new RemoteFetch($this->dir, http: $http);
        $latest = $fetch->getLatestBundle(null, false);
        $this->assertSame($rows[0]['sha256'], $latest->getSha256Sum());
        $this->assertCount(count($rows), $fetch->getAllBundles());
        $this->assertSame($latest->getSha256Sum(), (new Fetch($this->dir))->getLatestBundle()->getSha256Sum());
        $this->assertSame($manifest, file_get_contents($this->dir . '/ca-certs.json'));
    }

    /**
     * @throws Throwable
     */
    public function testExplicitFlagsCannotPublishAnUnsignedPem(): void
    {
        [$row, $other] = $this->rows;
        $row['signature'] = $other['signature'];
        $fetch = $this->remote([
            new Response(200, [], json_encode([$row])),
            new Response(200, [], $this->pem($row)),
        ]);
        try {
            $fetch->getLatestBundle(false, false);
            $this->fail('An invalid signature was accepted.');
        } catch (BundleException) {
            $this->assertFileDoesNotExist($this->dir . '/ca-certs.json');
            $this->assertFileDoesNotExist($this->dir . '/ca-certs.cache');
            $this->assertFileDoesNotExist($this->dir . '/' . $row['file']);
        }
    }

    /**
     * @throws Throwable
     */
    public function testDefaultTrustRejectsUnsignedRemoteManifest(): void
    {
        $older = $this->rows[1];
        $http = new Client(['handler' => new MockHandler([
            new Response(200, [], json_encode([$older])),
            new Response(200, [], 'not a signature'),
        ])]);
        try {
            (new RemoteFetch($this->dir, http: $http))
                ->getLatestBundle(null, false);
            $this->fail('Fresh install accepted an unsigned manifest.');
        } catch (CryptoException $ex) {
            $this->assertStringContainsString('ML-DSA-44', $ex->getMessage());
            $this->assertFileDoesNotExist($this->dir . '/ca-certs.json');
        }
    }

    /**
     * @throws Throwable
     */
    public function testInterruptedRefreshLeavesThePreviousBundleUsable(): void
    {
        [$latest, $older, $initial] = $this->rows;
        $this->remote([
            new Response(200, [], json_encode([$initial])),
            new Response(200, [], $this->pem($initial)),
        ])->getLatestBundle();
        $path = $this->dir . '/ca-certs.json';
        $original = file_get_contents($path);
        $fetch = $this->remote([
            new Response(200, [], json_encode([$latest, $older])),
            new Response(200, [], $this->pem($latest)),
            new RuntimeException('Download interrupted'),
        ])->setCacheTimeout(new DateInterval('PT0S'));
        try {
            $fetch->getLatestBundle();
            $this->fail('Partial download was accepted.');
        } catch (RuntimeException $ex) {
            $this->assertSame('Download interrupted', $ex->getMessage());
            $this->assertSame($original, file_get_contents($path));
            $this->assertFileDoesNotExist($this->dir . '/' . $latest['file']);
            $this->assertSame([], glob($this->dir . '/*.tmp'));
            $this->assertSame(
                $initial['sha256'],
                (new Fetch($this->dir))
                    ->setValidatorClass(ChronicleTestValidator::class)
                    ->getLatestBundle()
                    ->getSha256Sum()
            );
        }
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
     */
    public function testReusedFilenameDoesNotOverwriteActivePem(): void
    {
        [$latest, $older] = $this->rows;
        $first = $this->remote([
            new Response(200, [], json_encode([['file' => 'cacert.pem'] + $older])),
            new Response(200, [], $this->pem($older)),
        ])->getLatestBundle();
        $next = $this->remote([
            new Response(200, [], json_encode([['file' => 'cacert.pem'] + $latest])),
            new Response(200, [], $this->pem($latest)),
        ])->setCacheTimeout(new DateInterval('PT0S'))->getLatestBundle();
        $this->assertSame($latest['sha256'], hash_file('sha256', $next->getFilePath()));
        $this->assertSame($older['sha256'], hash_file('sha256', $first->getFilePath()));
        $this->assertSame(
            $next->getFilePath(),
            (new Fetch($this->dir))
                ->setValidatorClass(ChronicleTestValidator::class)
                ->getLatestBundle()
                ->getFilePath()
        );
    }

    /**
     * @throws Throwable
     */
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
        $fetch->setValidatorClass(ChronicleTestValidator::class);
        $bundle = $fetch->getLatestBundle();
        $this->assertSame($this->dir . '/' . $latest['file'], $bundle->getFilePath());
        $this->assertSame(hash_file('sha256', $bundle->getFilePath()), $bundle->getSha256Sum());
    }
}
