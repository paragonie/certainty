<?php
namespace ParagonIE\Certainty\Tests;

use PHPUnit\Framework\TestCase;

abstract class TemporaryDirectoryTestCase extends TestCase
{
    protected $dir;

    /** @before */
    public function before()
    {
        $this->dir = sys_get_temp_dir() . '/certainty-' . bin2hex(random_bytes(8));
        mkdir($this->dir);
    }

    /** @after */
    public function after()
    {
        foreach (glob($this->dir . '/*') as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }

    // PHPUnit 4 uses setExpectedException instead of expectException.
    protected function expectFailure($class, $message = '')
    {
        if (method_exists($this, 'expectException')) {
            $this->expectException($class);
            if ($message !== '') {
                $this->expectExceptionMessage($message);
            }
        } else {
            $this->setExpectedException($class, $message);
        }
    }

    // Only test fixtures are signed here, with a fresh in-memory key.
    protected function fixtureSignature($message, $key)
    {
        $signature = \ParagonIE_Sodium_Compat::crypto_sign_mldsa44_detached($message, $key);
        return "-----BEGIN ML-DSA-44 SIGNATURE-----\n"
            . chunk_split(base64_encode($signature), 64, "\n")
            . "-----END ML-DSA-44 SIGNATURE-----\n";
    }
}
