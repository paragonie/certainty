<?php
declare(strict_types=1);
namespace ParagonIE\Certainty\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use JsonException;
use ParagonIE\Certainty\Exception\BundleException;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\FilesystemException;
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\MLDSA44;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\Certainty\Validator;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use Random\RandomException;
use SodiumException;
use Throwable;

class ReleaseStateTest extends TemporaryDirectoryTestCase
{
    private string $state;
    private array $releases = [];

    /**
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws RandomException
     */
    protected function setUp(): void
    {
        parent::setUp();
        $this->state = $this->dir . '-state';
        mkdir($this->state, 0700);
        $keys = Compat::mldsa44_keygen();
        CustomValidator::$mlPublicKey = base64_encode($keys['verificationKey']->bytes());
        CustomValidator::setPublicKey(Validator::PRIMARY_SIGNING_PUBKEY);

        $rows = json_decode(
            file_get_contents(__DIR__ . '/../data/ca-certs.json'),
            true,
            flags: JSON_THROW_ON_ERROR
        );
        foreach (array_slice($rows, 0, 2) as $row) {
            $json = json_encode([$row], JSON_THROW_ON_ERROR);
            $this->releases[] = [
                'ca-certs.json' => $json,
                MLDSA44::manifestFilename($json) => MLDSA44::signManifest($json, $keys['signingKey']),
                $row['file'] => file_get_contents(__DIR__ . '/../data/' . $row['file']),
            ];
        }
    }

    protected function tearDown(): void
    {
        CustomValidator::$mlPublicKey = '';
        CustomValidator::setPublicKey('');
        foreach (glob($this->state . '/*') as $file) {
            unlink($file);
        }
        rmdir($this->state);
        parent::tearDown();
    }

    private function install(array $snapshot): void
    {
        foreach ($snapshot as $file => $bytes) {
            file_put_contents($this->dir . '/' . $file, $bytes);
        }
    }

    /**
     * @throws CertaintyException
     */
    private function local(): Fetch
    {
        return (new Fetch($this->dir, stateDirectory: $this->state))
            ->setValidatorClass(CustomValidator::class);
    }

    /**
     * @throws CertaintyException
     * @throws SodiumException
     */
    private function remote(array $snapshot): RemoteFetch
    {
        $responses = [];
        foreach ($snapshot as $bytes) {
            $responses[] = new Response(200, [], $bytes);
        }
        return (new RemoteFetch(
            $this->dir,
            http: new Client(['handler' => new MockHandler($responses)]),
            timeout: 'PT0S',
            stateDirectory: $this->state
        ))->setValidatorClass(CustomValidator::class);
    }

    /**
     * @throws Throwable
     */
    public function testStandaloneFetchAdvancesAndProtectsReleaseState(): void
    {
        [$new, $old] = $this->releases;
        $this->install($old);
        $first = $this->local()->getLatestBundle(true, false);
        $this->install($new);
        $latest = $this->local()->getLatestBundle();
        $this->assertGreaterThan($first->getReleaseTimestamp(), $latest->getReleaseTimestamp());
        $this->assertSame([], glob($this->dir . '/*.cache'));
        $this->assertCount(1, glob($this->state . '/ca-certs-release-*.cache'));

        foreach (glob($this->dir . '/*') as $file) {
            unlink($file);
        }
        $this->install($old);
        $this->expectException(BundleException::class);
        $this->expectExceptionMessage('roll back');
        $this->local()->getLatestBundle(true, false);
    }

    /**
     * @throws Throwable
     */
    public function testStandaloneFetchUsesDefaultStateAcrossInstances(): void
    {
        [$new, $old] = $this->releases;
        $this->install($new);
        (new Fetch($this->dir))->setValidatorClass(CustomValidator::class)->getLatestBundle();
        $this->install($old);
        $this->expectException(BundleException::class);
        $this->expectExceptionMessage('roll back');
        (new Fetch($this->dir))->setValidatorClass(CustomValidator::class)->getLatestBundle();
    }

    /**
     * @throws Throwable
     */
    public function testRemoteAndLocalReadersShareProtectedState(): void
    {
        [$new, $old] = $this->releases;
        $selected = $this->remote($new)->getLatestBundle(null, false);
        $this->assertSame($selected->getSha256Sum(), $this->local()->getLatestBundle()->getSha256Sum());
        $this->assertSame([], glob($this->dir . '/*.cache'));
        $refresh = file_get_contents($this->state . '/ca-certs.cache');
        try {
            $this->remote($old)->getLatestBundle(null, false);
            $this->fail('Remote refresh accepted an older signed manifest.');
        } catch (BundleException $ex) {
            $this->assertStringContainsString('roll back', $ex->getMessage());
            $this->assertSame($new['ca-certs.json'], file_get_contents($this->dir . '/ca-certs.json'));
            $this->assertSame($refresh, file_get_contents($this->state . '/ca-certs.cache'));
        }
        $this->install($old);
        $this->expectException(BundleException::class);
        $this->expectExceptionMessage('roll back');
        $this->local()->getLatestBundle();
    }

    /**
     * @throws Throwable
     */
    public function testBootstrapAndListingDoNotAdvanceReleaseState(): void
    {
        [$new, $old] = $this->releases;
        $this->install($new);
        $this->local()->getAllBundles();
        $this->local()->getBundleForTls();
        $this->assertSame([], glob($this->state . '/*'));
        $this->install($old);
        $this->local()->getLatestBundle();
        $this->assertCount(1, glob($this->state . '/ca-certs-release-*.cache'));
    }

    /**
     * @throws Throwable
     */
    public function testRejectedNewerReleaseDoesNotChangeMinimum(): void
    {
        [$new, $old] = $this->releases;
        $this->install($old);
        $first = $this->local()->getLatestBundle();
        $this->install($new);
        file_put_contents($this->dir . '/' . array_key_last($new), 'incomplete');
        try {
            $this->local()->getLatestBundle();
            $this->fail('Incomplete release accepted.');
        } catch (BundleException) {
            $this->install($old);
            $this->assertSame($first->getSha256Sum(), $this->local()->getLatestBundle()->getSha256Sum());
        }
    }

    /**
     * @throws Throwable
     */
    public function testMissingProtectedDirectoryDoesNotFallBackToData(): void
    {
        $this->install($this->releases[0]);
        try {
            new Fetch($this->dir, stateDirectory: $this->state . '/missing');
            $this->fail('Missing state directory accepted.');
        } catch (FilesystemException) {
            $this->assertSame([], glob($this->dir . '/*.cache'));
        }
    }

    /**
     * @throws Throwable
     */
    public function testInvalidStateFailsClosed(): void
    {
        $this->install($this->releases[0]);
        $this->local()->getLatestBundle();
        $file = glob($this->state . '/ca-certs-release-*.cache')[0];
        file_put_contents($file, 'broken');
        $this->expectException(FilesystemException::class);
        $this->local()->getLatestBundle();
    }
}
