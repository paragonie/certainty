<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\CryptoException;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\LocalCACertBuilder;


/**
 * Class CustomCASupportTest
 * @package ParagonIE\Certainty\Tests
 */
class CustomCASupportTest extends TemporaryDirectoryTestCase
{
    /**
     * @covers \ParagonIE\Certainty\Tests\CustomValidator
     *
     * @throws CertaintyException
     * @throws CryptoException
     * @throws \SodiumException
     */
    public function testCustom()
    {
        $keypair = \ParagonIE_Sodium_Compat::crypto_sign_keypair();
        $secretKey = \ParagonIE_Sodium_Compat::crypto_sign_secretkey($keypair);
        $publicKey = \ParagonIE_Sodium_Compat::crypto_sign_publickey($keypair);

        $validator = new CustomValidator();
        $validator::setPublicKey(Hex::encode($publicKey));

        $latest = (new Fetch(dirname(__DIR__) . '/data'))->getLatestBundle();
        LocalCACertBuilder::fromBundle($latest)
            ->setCustomValidator(CustomValidator::class)
            ->setOutputPemFile($this->dir . '/combined.pem')
            ->setOutputJsonFile($this->dir . '/ca-certs.json')
            ->setSigningKey($secretKey)
            ->appendCACertFile(__DIR__ . '/static/repeat-globalsign.pem')
            ->save();

        $customLatest = (new Fetch($this->dir))->getLatestBundle();
        $this->assertSame(
            \hash_file('sha256', $this->dir . '/combined.pem'),
            $customLatest->getSha256Sum()
        );
        $this->assertTrue(file_exists($customLatest->getFilePath()), 'File does not exist');

        $this->assertTrue($validator->checkEd25519Signature($customLatest));
    }

}