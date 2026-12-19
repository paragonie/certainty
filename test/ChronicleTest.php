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
use ParagonIE\Certainty\MLDSA44;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\Certainty\Validator;
use ParagonIE\ConstantTime\Base64UrlSafe;

class ChronicleTest extends TemporaryDirectoryTestCase
{
    private $rows;

    /** @before */
    public function before()
    {
        parent::before();
        $rows = json_decode(file_get_contents(__DIR__ . '/../data/ca-certs.json'), true);
        $this->rows = array_slice($rows, 0, 2);
        ChronicleTestValidator::$checks = [];
    }

    private function fetch(array $rows = [], $custom = true)
    {
        $responses = [];
        if ($rows) {
            $responses[] = new Response(200, [], json_encode($rows));
            foreach ($rows as $row) {
                if (!is_string($row['signature'])) {
                    continue;
                }
                $pem = file_get_contents(__DIR__ . '/../data/' . $row['file']);
                $responses[] = new Response(200, [], str_replace("\r\n", "\n", $pem));
            }
        }
        $fetch = new RemoteFetch($this->dir, RemoteFetch::DEFAULT_URL, new Client(['handler' => new MockHandler($responses)]));
        return $fetch->setValidatorClass($custom ? ChronicleTestValidator::class : LegacyValidator::class);
    }

    private function assertRejected(RemoteFetch $fetch, $chronicle = null)
    {
        try {
            $fetch->getLatestBundle(null, $chronicle);
            $this->fail('A rejected bundle was returned.');
        } catch (BundleException $ex) {
            $this->assertSame('No valid bundles were found in the data directory.', $ex->getMessage());
        }
    }

    public function testFailedChronicleCheckRejectsFirstUse()
    {
        $this->rows[0]['chronicle'] = 'missing';
        $fetch = $this->fetch([$this->rows[0]]);
        $this->assertRejected($fetch);
        $this->assertSame(['missing'], ChronicleTestValidator::$checks);
        $this->assertFalse(file_exists($this->dir . '/ca-certs.json'));
        $this->assertFalse(file_exists($this->dir . '/ca-certs.cache'));
    }

    public function testListingCannotPublishAnUnverifiedDownload()
    {
        $this->rows[0]['chronicle'] = 'missing';
        try {
            $this->fetch([$this->rows[0]])->getAllBundles();
            $this->fail('Listing published a rejected bundle.');
        } catch (BundleException $ex) {
            $this->assertSame(['missing'], ChronicleTestValidator::$checks);
            $this->assertFalse(file_exists($this->dir . '/ca-certs.json'));
        }
    }

    public function testFallbackOmitsTheRejectedManifestRow()
    {
        list($latest, $older) = $this->rows;
        $latest['chronicle'] = 'missing';
        $fetch = $this->fetch([$older, $latest]);
        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame(['missing', $older['chronicle']], ChronicleTestValidator::$checks);
        $this->assertSame($older['sha256'], $this->fetch()->getLatestBundle()->getSha256Sum());
        $this->assertCount(2, ChronicleTestValidator::$checks);
    }

    public function testOptOutDoesNotCountAsVerification()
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

    public function testExplicitFailureRejectsBundle()
    {
        $this->rows[0]['chronicle'] = 'missing';
        $this->assertRejected($this->fetch([$this->rows[0]]), true);
        $this->assertSame(['missing'], ChronicleTestValidator::$checks);
    }

    public function testSignatureFailureRejectsBeforeChronicle()
    {
        $this->rows[0]['signature'] = $this->rows[1]['signature'];
        $this->assertRejected($this->fetch([$this->rows[0]]));
        $this->assertSame([], ChronicleTestValidator::$checks);
    }

    public function testMalformedSignatureFallsBackBeforeChronicle()
    {
        list($latest, $older) = $this->rows;
        $latest['signature'] = '00';
        $fetch = $this->fetch([$older, $latest]);

        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame([$older['chronicle']], ChronicleTestValidator::$checks);
        $data = json_decode(file_get_contents($this->dir . '/ca-certs.json'), true);
        $this->assertSame([$older['file']], array_column($data, 'file'));
        $this->assertSame($older['sha256'], $this->fetch()->getLatestBundle()->getSha256Sum());
    }

    public function testNonStringSignatureDoesNotBlockFallback()
    {
        list($latest, $older) = $this->rows;
        $latest['signature'] = [];
        $fetch = $this->fetch([$latest, $older]);
        $this->assertSame($older['sha256'], $fetch->getLatestBundle()->getSha256Sum());
        $this->assertSame([$older['chronicle']], ChronicleTestValidator::$checks);
    }

    private function seedLocalManifest(array $rows)
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        file_put_contents($this->dir . '/ca-certs.json', $manifest);
        $name = MLDSA44::manifestFilename($manifest);
        copy(__DIR__ . '/../data/' . $name, $this->dir . '/' . $name);
        foreach ($rows as $row) {
            $pem = file_get_contents(__DIR__ . '/../data/' . $row['file']);
            $contents = str_replace("\r\n", "\n", $pem);
            file_put_contents($this->dir . '/' . $row['file'], $contents);
        }
    }

    public function testTlsBootstrapChecksSignaturesBeforeFirstSelection()
    {
        list($latest, $older) = $this->rows;
        $this->seedLocalManifest([$latest, $older]);
        file_put_contents($this->dir . '/' . $latest['file'], 'corrupt');

        $fetch = new RemoteFetch($this->dir);
        $property = new \ReflectionProperty(RemoteFetch::class, 'http');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $http = $property->getValue($fetch);
        $this->assertSame($this->dir . '/' . $older['file'], $http->getConfig('verify'));
        $this->assertFalse(file_exists($this->dir . '/ca-certs-chronicle.cache'));
    }

    public function testTlsBootstrapUsesSystemTrustWhenNoSignatureVerifies()
    {
        $row = $this->rows[0];
        $this->seedLocalManifest([$row]);
        file_put_contents($this->dir . '/' . $row['file'], 'corrupt');

        $http = Certainty::getGuzzleClient(new Fetch($this->dir));
        $this->assertTrue($http->getConfig('verify'));
        $this->assertSame([], ChronicleTestValidator::$checks);
    }

    public function testOnlySuppliedValidatorsOverrideFetchSettings()
    {
        $bundle = new Bundle();
        $this->assertFalse($bundle->hasCustom());
        $this->assertInstanceOf(Validator::class, $bundle->getValidator());
        $this->assertFalse($bundle->hasCustom());
        $this->assertFalse(LocalCACertBuilder::fromBundle($bundle)->hasCustom());
        $custom = new Bundle('', '', '', ChronicleTestValidator::class);
        $this->assertTrue($custom->hasCustom());
        $this->assertSame($custom->getValidator(), LocalCACertBuilder::fromBundle($custom)->getValidator());
    }

    public function testConfiguredChronicleKeyIsUsedForOrdinaryBundles()
    {
        $row = $this->rows[0];
        $row['custom'] = ChronicleTestValidator::class;
        $fetch = $this->fetch([$row], false);
        // The key is decoded before any network request.
        $fetch->setChronicle('https://example.invalid/chronicle', '!invalid!');
        $this->expectFailure(\RangeException::class);
        $fetch->getLatestBundle();
    }

    public function testPublisherKeyOnlyAuthenticatesChronicleEntries()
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
        $bundle = new Bundle('', json_decode($entry['contents'], true)['sha256']);
        $check = new \ReflectionMethod(Validator::class, 'validateChronicleContents');
        if (PHP_VERSION_ID < 80100) {
            $check->setAccessible(true);
        }
        $this->assertTrue($check->invoke(null, $bundle, $entry));

        $path = $this->dir . '/entry.json';
        file_put_contents($path, $entry['contents']);
        $signed = new Bundle($path, '', bin2hex(Base64UrlSafe::decode($entry['signature'])));
        $validator = new Validator();
        $this->assertFalse($validator->checkEd25519Signature($signed));
        $this->assertFalse($validator->checkEd25519Signature($signed, true));

        $entry['contents'] .= ' ';
        $this->assertFalse($check->invoke(null, $bundle, $entry));
    }

    public function testMissingChronicleHashRejectsOrdinaryBundle()
    {
        $row = $this->rows[0];
        unset($row['chronicle']);
        $this->assertRejected($this->fetch([$row], false));
    }

    public function testChangedChronicleHashRequiresANewCheck()
    {
        $row = $this->rows[0];
        $this->fetch([$row])->getLatestBundle();
        $row['chronicle'] = 'missing';
        file_put_contents($this->dir . '/ca-certs.json', json_encode([$row]));
        $this->assertRejected($this->fetch());
        $this->assertCount(2, ChronicleTestValidator::$checks);
    }
}
