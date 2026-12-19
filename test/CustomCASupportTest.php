<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Bundle;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\Certainty\Exception\CryptoException;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Certainty\Fetch;
use ParagonIE\Certainty\LocalCACertBuilder;
use TypeError;


/**
 * Class CustomCASupportTest
 * @package ParagonIE\Certainty\Tests
 */
class CustomCASupportTest extends TemporaryDirectoryTestCase
{
    public function testValidatorTypeCheckedBeforeConstruction()
    {
        UnrelatedClass::$count = 0;
        foreach ([
            function () { return new Bundle('', '', '', UnrelatedClass::class); },
            function () { return (new LocalCACertBuilder())->setCustomValidator(UnrelatedClass::class); },
            function () { return (new Fetch($this->dir))->setValidatorClass(UnrelatedClass::class); },
        ] as $construct) {
            try {
                $construct();
                $this->fail('Accepted a non-validator class.');
            } catch (TypeError $ex) {
                $this->assertSame(0, UnrelatedClass::$count);
            }
        }
    }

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

        CustomValidator::$mlPublicKey = '';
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

        $customLatest = (new Fetch($this->dir))->setValidatorClass(CustomValidator::class)->getLatestBundle();
        $this->assertSame(
            \hash_file('sha256', $this->dir . '/combined.pem'),
            $customLatest->getSha256Sum()
        );
        $this->assertTrue(file_exists($customLatest->getFilePath()), 'File does not exist');

        $this->assertTrue($validator->checkEd25519Signature($customLatest));
        $this->assertNull($customLatest->getMLDSA44Signature());
        $verified = (new Fetch($this->dir))->setValidatorClass(CustomValidator::class)->getLatestBundle(true);
        $this->assertInstanceOf(CustomValidator::class, $verified->getValidator());
        $this->assertGreaterThan(0, $verified->getReleaseTimestamp());
    }

}

class UnrelatedClass
{
    public static $count = 0;

    public function __construct()
    {
        ++self::$count;
    }
}
