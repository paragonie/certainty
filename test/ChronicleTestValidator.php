<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Bundle;
use ParagonIE\Certainty\Validator;

class ChronicleTestValidator extends Validator
{
    const MLDSA44_PUBLIC_KEY = '';

    public static $checks = [];

    public function checkChronicleHash(Bundle $bundle)
    {
        self::$checks[] = $bundle->getChronicleHash();
        return $bundle->getChronicleHash() !== 'missing';
    }
}
