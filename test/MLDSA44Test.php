<?php
declare(strict_types=1);
namespace ParagonIE\Certainty\Tests;

use Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use ParagonIE\Certainty\Exception\BundleException;
use ParagonIE\Certainty\Exception\CryptoException;
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\LocalCACertBuilder;
use ParagonIE\Certainty\MLDSA44;
use ParagonIE\Certainty\RemoteFetch;
use ParagonIE\Certainty\Validator;
use ParagonIE\PQCrypto\Compat;
use ParagonIE_Sodium_Compat;

class MLDSA44Test extends TemporaryDirectoryTestCase
{
    /**
     * @throws Exception
     */
    public function testPinnedManifestAndPemEncoding(): void
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $name = 'cacert-' . hash('sha256', $manifest) . '.json.sig';
        $this->assertSame($name, MLDSA44::manifestFilename($manifest));
        $pem = file_get_contents(__DIR__ . '/../data/' . $name);
        $vk = Validator::MLDSA44_PUBLIC_KEY;
        $this->assertTrue(MLDSA44::verifyManifest($manifest, $pem, $vk));
        $this->assertFalse(MLDSA44::verifyManifest($manifest . "\n", $pem, $vk));
        $other = Compat::mldsa44_keygen()['verificationKey'];
        $this->assertFalse(MLDSA44::verifyManifest($manifest, $pem, base64_encode($other->bytes())));
        $badApples = [
            '',
            $pem . $pem,
            'junk' . $pem,
            substr($pem, 0, -5),
            str_replace('44', '65', $pem)
        ];
        foreach ($badApples as $index => $bad) {
            $this->assertFalse(
                MLDSA44::verifyManifest($manifest, $bad, $vk),
                'bad apple: ' . $index
            );
        }
        $this->assertFalse(
            MLDSA44::verify($manifest, base64_encode(str_repeat("\xff", 2420)), $vk),
            'all 0xFF bytes'
        );
    }

    /**
     * @throws Exception
     */
    public function testManifestVerifiedBeforeDownloadingPemFiles(): void
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $pem = file_get_contents(__DIR__ . '/../data/' . MLDSA44::manifestFilename($manifest));
        $changed = $manifest . ' ';
        $mock = new MockHandler([new Response(200, [], $changed), new Response(200, [], $pem)]);
        $fetch = new RemoteFetch($this->dir, http: new Client(['handler' => $mock]));
        try {
            $fetch->getLatestBundle(false, false);
            $this->fail('A signature over different JSON bytes was accepted.');
        } catch (CryptoException) {
            $this->assertSame(
                MLDSA44::manifestFilename($changed),
                basename($mock->getLastRequest()->getUri()->getPath())
            );
            $this->assertFileDoesNotExist($this->dir . '/ca-certs.json');
            $this->assertSame([], glob($this->dir . '/*.pem'));
        }
    }

    public function testCachedManifestRequiresTheExactSignature(): void
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $name = MLDSA44::manifestFilename($manifest);
        file_put_contents($this->dir . '/ca-certs.json', $manifest);
        foreach ([null, 'invalid'] as $value) {
            if ($value !== null) {
                file_put_contents($this->dir . '/' . $name, $value);
            }
            try {
                (new Fetch($this->dir))->getAllBundles();
                $this->fail('Missing or malformed signature was accepted.');
            } catch (CryptoException $ex) {
                $this->assertStringContainsString('ML-DSA-44', $ex->getMessage());
            }
        }
    }

    /**
     * @throws Exception
     * @throws GuzzleException
     */
    public function testBuilderAndRemoteRoundTrip(): void
    {
        $ed = ParagonIE_Sodium_Compat::crypto_sign_keypair();
        CustomValidator::setPublicKey(bin2hex(ParagonIE_Sodium_Compat::crypto_sign_publickey($ed)));
        $keys = Compat::mldsa44_keygen();
        CustomValidator::$mlPublicKey = base64_encode($keys['verificationKey']->bytes());
        $latest = (new Fetch(__DIR__ . '/../data'))->getLatestBundle(true);
        $manifestPath = $this->dir . '/ca-certs.json';
        $bundlePath = $this->dir . '/cacert.pem';
        LocalCACertBuilder::fromBundle($latest)
            ->setSigningKey(ParagonIE_Sodium_Compat::crypto_sign_secretkey($ed))
            ->setMLDSA44SigningKey($keys['signingKey'])
            ->appendCACertFile(__DIR__ . '/static/repeat-globalsign.pem')
            ->setOutputJsonFile($manifestPath)
            ->setOutputPemFile($bundlePath)
            ->save();
        $json = file_get_contents($manifestPath);
        $signaturePath = $this->dir . '/' . MLDSA44::manifestFilename($json);
        $signature = file_get_contents($signaturePath);
        $contents = file_get_contents($bundlePath);
        $rows = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        $this->assertTrue(Compat::mldsa44_verify(
            $keys['verificationKey'], base64_decode($rows[0]['mldsa44'], true), $contents
        ));
        $local = (new Fetch($this->dir))->setValidatorClass(CustomValidator::class);
        $this->assertSame($rows[0]['mldsa44'], $local->getLatestBundle(true)->getMLDSA44Signature());

        unlink($manifestPath);
        unlink($signaturePath);
        unlink($bundlePath);
        $mock = new MockHandler([
            new Response(200, [], $json),
            new Response(200, [], $signature),
            new Response(200, [], $contents),
        ]);
        $fetch = (new RemoteFetch($this->dir, http: new Client(['handler' => $mock])))
            ->setValidatorClass(CustomValidator::class);
        $download = $fetch->getLatestBundle(null, false);
        $this->assertSame($contents, $download->getFileContents());
        $this->assertSame($json, file_get_contents($manifestPath));
        $this->assertSame($signature, file_get_contents($signaturePath));
        $this->assertSame(
            $rows[0]['mldsa44'],
            $fetch->getLatestBundle(null, false)->getMLDSA44Signature()
        );

        // A valid manifest signature cannot stand in for the PEM signature.
        $rows[0]['mldsa44'] = base64_encode(Compat::mldsa44_sign($keys['signingKey'], 'other')->bytes());
        $changed = json_encode($rows, JSON_THROW_ON_ERROR);
        file_put_contents($manifestPath, $changed);
        file_put_contents(
            $this->dir . '/' . MLDSA44::manifestFilename($changed),
            MLDSA44::signManifest($changed, $keys['signingKey'])
        );
        $this->expectException(BundleException::class);
        $local->getLatestBundle(true);
    }
}
