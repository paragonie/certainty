<?php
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
use ParagonIE_Sodium_Compat;

class MLDSA44Test extends TemporaryDirectoryTestCase
{
    /**
     * @throws Exception
     */
    public function testPinnedManifestAndPemEncoding()
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $name = 'cacert-' . hash('sha256', $manifest) . '.json.sig';
        $this->assertSame($name, MLDSA44::manifestFilename($manifest));
        $pem = file_get_contents(__DIR__ . '/../data/' . $name);
        $vk = Validator::MLDSA44_PUBLIC_KEY;
        $this->assertTrue(MLDSA44::verifyManifest($manifest, $pem, $vk));
        $this->assertFalse(MLDSA44::verifyManifest($manifest . "\n", $pem, $vk));
        $other = str_repeat("\x00", ParagonIE_Sodium_Compat::CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES);
        $this->assertFalse(MLDSA44::verifyManifest($manifest, $pem, base64_encode($other)));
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
    public function testManifestVerifiedBeforeDownloadingPemFiles()
    {
        $manifest = file_get_contents(__DIR__ . '/../data/ca-certs.json');
        $pem = file_get_contents(__DIR__ . '/../data/' . MLDSA44::manifestFilename($manifest));
        $changed = $manifest . ' ';
        $mock = new MockHandler([new Response(200, [], $changed), new Response(200, [], $pem)]);
        $fetch = new RemoteFetch($this->dir, RemoteFetch::DEFAULT_URL, new Client(['handler' => $mock]));
        try {
            $fetch->getLatestBundle(false, false);
            $this->fail('A signature over different JSON bytes was accepted.');
        } catch (CryptoException $ex) {
            $this->assertSame(
                MLDSA44::manifestFilename($changed),
                basename($mock->getLastRequest()->getUri()->getPath())
            );
            $this->assertFalse(file_exists($this->dir . '/ca-certs.json'));
            $this->assertSame([], glob($this->dir . '/*.pem'));
        }
    }

    public function testCachedManifestRequiresTheExactSignature()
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
                $this->assertNotFalse(strpos($ex->getMessage(), 'ML-DSA-44'));
            }
        }
    }

    /**
     * @throws Exception
     * @throws GuzzleException
     */
    public function testOptionalBundleSignatureAndRemoteRoundTrip()
    {
        $ed = ParagonIE_Sodium_Compat::crypto_sign_keypair();
        CustomValidator::setPublicKey(bin2hex(ParagonIE_Sodium_Compat::crypto_sign_publickey($ed)));
        $keys = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_keypair();
        $secret = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_secretkey($keys);
        CustomValidator::$mlPublicKey = base64_encode(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_publickey($keys));
        $latest = (new Fetch(__DIR__ . '/../data'))->getLatestBundle(true);
        $manifestPath = $this->dir . '/ca-certs.json';
        $bundlePath = $this->dir . '/cacert.pem';
        LocalCACertBuilder::fromBundle($latest)
            ->setSigningKey(ParagonIE_Sodium_Compat::crypto_sign_secretkey($ed))
            ->appendCACertFile(__DIR__ . '/static/repeat-globalsign.pem')
            ->setOutputJsonFile($manifestPath)
            ->setOutputPemFile($bundlePath)
            ->save();
        $contents = file_get_contents($bundlePath);
        $rows = json_decode(file_get_contents($manifestPath), true);
        $rows[0]['mldsa44'] = base64_encode(
            ParagonIE_Sodium_Compat::crypto_sign_mldsa44_detached($contents, $secret)
        );
        $json = json_encode($rows);
        $signaturePath = $this->dir . '/' . MLDSA44::manifestFilename($json);
        $signature = $this->fixtureSignature($json, $secret);
        file_put_contents($manifestPath, $json);
        file_put_contents($signaturePath, $signature);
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
        $fetch = (new RemoteFetch($this->dir, RemoteFetch::DEFAULT_URL, new Client(['handler' => $mock])))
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
        $rows[0]['mldsa44'] = base64_encode(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_detached('other', $secret));
        $changed = json_encode($rows);
        file_put_contents($manifestPath, $changed);
        file_put_contents(
            $this->dir . '/' . MLDSA44::manifestFilename($changed),
            $this->fixtureSignature($changed, $secret)
        );
        $this->expectFailure(BundleException::class);
        $local->getLatestBundle(true);
    }
}
