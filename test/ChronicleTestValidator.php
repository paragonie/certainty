<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Bundle;
use ParagonIE\Certainty\Validator;

class ChronicleTestValidator extends Validator
{
    const string MLDSA44_PUBLIC_KEY = '';

    public static array $checks = [];

    public function checkChronicleHash(Bundle $bundle): bool
    {
        self::$checks[] = $bundle->getChronicleHash();
        return $bundle->getChronicleHash() !== 'missing';
    }
}
