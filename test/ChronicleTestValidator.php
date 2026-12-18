<?php
namespace ParagonIE\Certainty\Tests;

use ParagonIE\Certainty\Bundle;
use ParagonIE\Certainty\Validator;

class ChronicleTestValidator extends Validator
{
    public static array $checks = [];

    public function checkChronicleHash(Bundle $bundle): bool
    {
        self::$checks[] = $bundle->getChronicleHash();
        return $bundle->getChronicleHash() !== 'missing';
    }
}
