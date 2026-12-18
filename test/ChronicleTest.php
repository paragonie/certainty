<?php
namespace ParagonIE\Certainty\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use ParagonIE\Certainty\Bundle;
use ParagonIE\Certainty\Certainty;
use ParagonIE\Certainty\Exception\BundleException;
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\LocalCACertBuilder;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\Certainty\Validator;
use ParagonIE\ConstantTime\Base64UrlSafe;

class ChronicleTest extends TemporaryDirectoryTestCase
{
    private array $rows;

    protected function setUp(): void
    {
        parent::setUp();
        $rows = json_decode(file_get_contents(__DIR__ . '/../data/ca-certs.json'), true);
        $this->rows = array_slice($rows, 0, 2);
        foreach ($this->rows as $i => $row) {
            $this->rows[$i]['custom'] = ChronicleTestValidator::class;
        }
        ChronicleTestValidator::$checks = [];
    }

    private function fetch(array $rows = []): RemoteFetch
    {
        $responses = [];
        if ($rows) {
            $responses[] = new Response(200, [], json_encode($rows));
            foreach ($rows as $row) {
                $pem = file_get_contents(__DIR__ . '/../data/' . $row['file']);
                $responses[] = new Response(200, [], str_replace("\r\n", "\n", $pem));
            }
        }
        return new RemoteFetch($this->dir, http: new Client(['handler' => new MockHandler($responses)]));
    }

    private function assertRejected(RemoteFetch $fetch, ?bool $chronicle = null): void
    {
        try {
            $fetch->getLatestBundle(null, $chronicle);
            $this->fail('A rejected bundle was returned.');
        } catch (BundleException $ex) {
            $this->assertSame('No valid bundles were found in the data directory.', $ex->getMessage());
        }
    }

    public function testFailedChronicleCheckRejectsFirstUse(): void
    {
        $this->rows[0]['chronicle'] = 'missing';
        $fetch = $this->fetch([$this->rows[0]]);
        $this->assertCount(1, $fetch->getAllBundles());
        $this->assertRejected($fetch);
        $this->assertSame(['missing'], ChronicleTestValidator::$checks);
        $data = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true);
        $this->assertStringContainsString('Chronicle', $data[0]['bad-bundle']);
        $this->assertSame([], $this->fetch()->getAllBundles());
    }

    public function testListedDownloadStillNeedsVerificationInANewInstance(): void
    {
        $this->rows[0]['chronicle'] = 'missing';
        $this->fetch([$this->rows[0]])->getAllBundles();
        $this->assertSame([], ChronicleTestValidator::$checks);
        $this->assertRejected($this->fetch());
        $this->assertSame(['missing'], ChronicleTestValidator::$checks);
    }

    public function testFallbackMarksTheCorrectManifestRow(): void
    {
        [$latest, $older] = $this->rows;
        $latest['chronicle'] = 'missing';
        $fetch = $this->fetch([$older, $latest]);
        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame(['missing', $older['chronicle']], ChronicleTestValidator::$checks);
        $this->assertSame($older['sha256'], $this->fetch()->getLatestBundle()->getSha256Sum());
        $this->assertCount(2, ChronicleTestValidator::$checks);
    }

    public function testOptOutDoesNotCountAsVerification(): void
    {
        $row = $this->rows[0];
        $fetch = $this->fetch([$row]);
        $this->assertSame($row['sha256'], $fetch->getLatestBundle(null, false)->getSha256Sum());
        $this->assertSame([], ChronicleTestValidator::$checks);
        $this->assertSame($row['sha256'], $this->fetch()->getLatestBundle()->getSha256Sum());
        $this->fetch()->getLatestBundle();
        $this->assertSame([$row['chronicle']], ChronicleTestValidator::$checks);
        $fetch->getLatestBundle(null, true);
        $this->assertCount(2, ChronicleTestValidator::$checks);
    }

    public function testExplicitFailureRejectsBundle(): void
    {
        $this->rows[0]['chronicle'] = 'missing';
        $this->assertRejected($this->fetch([$this->rows[0]]), true);
        $this->assertSame(['missing'], ChronicleTestValidator::$checks);
    }

    public function testSignatureFailureRejectsBeforeChronicle(): void
    {
        $this->rows[0]['signature'] = $this->rows[1]['signature'];
        $this->assertRejected($this->fetch([$this->rows[0]]));
        $this->assertSame([], ChronicleTestValidator::$checks);
    }

    public function testMalformedSignatureFallsBackBeforeChronicle(): void
    {
        [$latest, $older] = $this->rows;
        $latest['signature'] = '00';
        $fetch = $this->fetch([$older, $latest]);

        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame([$older['chronicle']], ChronicleTestValidator::$checks);
        $data = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true);
        $this->assertArrayNotHasKey('bad-bundle', $data[0]);
        $this->assertStringContainsString('Ed25519', $data[1]['bad-bundle']);
        $this->assertSame($older['sha256'], $this->fetch()->getLatestBundle()->getSha256Sum());
    }

    public function testNonStringSignatureDoesNotBlockFallback(): void
    {
        [$latest, $older] = $this->rows;
        $latest['signature'] = [];
        $fetch = $this->fetch([$latest, $older]);
        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame([$older['chronicle']], ChronicleTestValidator::$checks);
    }

    public function testTlsBootstrapChecksSignaturesBeforeFirstSelection(): void
    {
        [$latest, $older] = $this->rows;
        unset($latest['custom'], $older['custom']);
        $latest['signature'] = '00';
        // Listing downloads both files without validating either one.
        $this->assertCount(2, $this->fetch([$latest, $older])->getAllBundles());

        $fetch = new RemoteFetch($this->dir);
        $http = (new \ReflectionProperty(RemoteFetch::class, 'http'))->getValue($fetch);
        $this->assertSame($this->dir . '/' . $older['file'], $http->getConfig('verify'));
        $this->assertFileDoesNotExist($this->dir . '/ca-certs-chronicle.cache');
    }

    public function testTlsBootstrapUsesSystemTrustWhenNoSignatureVerifies(): void
    {
        $row = $this->rows[0];
        $row['signature'] = $this->rows[1]['signature'];
        $this->fetch([$row])->getAllBundles();

        $http = Certainty::getGuzzleClient(new Fetch($this->dir));
        $this->assertTrue($http->getConfig('verify'));
        $this->assertSame([], ChronicleTestValidator::$checks);
    }

    public function testOnlySuppliedValidatorsOverrideFetchSettings(): void
    {
        $bundle = new Bundle();
        $this->assertFalse($bundle->hasCustom());
        $this->assertInstanceOf(Validator::class, $bundle->getValidator());
        $this->assertFalse($bundle->hasCustom());
        $this->assertFalse(LocalCACertBuilder::fromBundle($bundle)->hasCustom());
        $custom = new Bundle(customValidator: ChronicleTestValidator::class);
        $this->assertTrue($custom->hasCustom());
        $this->assertSame($custom->getValidator(), LocalCACertBuilder::fromBundle($custom)->getValidator());
    }

    public function testConfiguredChronicleKeyIsUsedForOrdinaryBundles(): void
    {
        $row = $this->rows[0];
        unset($row['custom']);
        $fetch = $this->fetch([$row]);
        // The key is decoded before any network request.
        $fetch->setChronicle('https://example.invalid/chronicle', '!invalid!');
        $this->expectException(\RangeException::class);
        $fetch->getLatestBundle();
    }

    public function testPublisherKeyOnlyAuthenticatesChronicleEntries(): void
    {
        // Public entry for cacert-2026-10-20.pem, including the exact signed bytes.
        $entry = [
            'publickey' => 'J5WWvRBkRPwgQbAFuQcYSpQDr6rrGoF0FacNJ_-eN5s=',
            'signature' => 'gD-K0eklNPb_5nyGpOU5BnO0aliEmRsA6lhzetk0DAVwUmZuX9CkM9gnxVYHrULPhc6vQBKtqOxqUuQ-i3RmDQ==',
            'contents' => <<<'JSON'
            {
                "repository": "paragonie\/certainty",
                "sha256": "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe",
                "signature": "3a2d88e7a65acf2454c7c9b4e0fa9430d16865de55720955295a78bb47afbe9f34e6efc17e4584f70b47298b781b43059e6f8bc5ff0a64bc1b76be4d8178cc04",
                "time": "2026-10-20T14:28:14+00:00"
            }
            JSON
        ];
        $entry['contents'] = str_replace("\r\n", "\n", $entry['contents']);
        $bundle = new Bundle(sha256sum: json_decode($entry['contents'], true)['sha256']);
        $check = new \ReflectionMethod(Validator::class, 'validateChronicleContents');
        $this->assertTrue($check->invoke(null, $bundle, $entry));

        $path = $this->dir . '/entry.json';
        file_put_contents($path, $entry['contents']);
        $signed = new Bundle($path, signature: bin2hex(Base64UrlSafe::decode($entry['signature'])));
        $validator = new Validator();
        $this->assertFalse($validator->checkEd25519Signature($signed));
        $this->assertFalse($validator->checkEd25519Signature($signed, true));

        $entry['contents'] .= ' ';
        $this->assertFalse($check->invoke(null, $bundle, $entry));
    }

    public function testMissingChronicleHashRejectsOrdinaryBundle(): void
    {
        $row = $this->rows[0];
        unset($row['custom'], $row['chronicle']);
        $this->assertRejected($this->fetch([$row]));
    }

    public function testChangedChronicleHashRequiresANewCheck(): void
    {
        $row = $this->rows[0];
        $this->fetch([$row])->getLatestBundle();
        $row['chronicle'] = 'missing';
        file_put_contents($this->dir . '/ca-certs.json', json_encode([$row]));
        $this->assertRejected($this->fetch());
        $this->assertCount(2, ChronicleTestValidator::$checks);
    }
}
