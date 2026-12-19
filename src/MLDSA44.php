<?php
declare(strict_types=1);
namespace ParagonIE\Certainty;

use ParagonIE\ConstantTime\Base64;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\MLDSA44\SigningKey;
use ParagonIE_Sodium_Compat;
use Random\RandomException;
use RangeException;
use SodiumException;
use ValueError;

/**
 * Class MLDSA44
 * @api
 * @package ParagonIE\Certainty
 */
final class MLDSA44
{
    public const string DEFAULT_PUBLIC_KEY =
        'DKlJLW4Lfy0qy7TVuy1hNXsQ1dbOPDdnuOQqQGaQ+b9vaS5O78aqkEi2z0GknFttSnesl4UVibQhHVowiuKpzlNM9f5o' .
        'eUiTGDEbn6TFNsJ0PyErz8Nfbs9qDscGjkn2S5vlLpiiNs8QIFuuaS0AT1KS41fLz7WTHD8/UnNLWK+yYA4/1pitML2S' .
        'kI1K758XoVVHfby6VrNL+nzjBwA4wImMhlIBLJ1brdAr9zW20VpkZwUurK2Xl47k0P+cngm129HQKxY9VI0sFs3Tlo2k' .
        'Ce9GOVQ6OqzwaVHZw91j/veCBPrHtJl57gHm5RRv25kf3pAbh10yooa/WIN8Luf9b2VazdMoXR2T9WzbRAkjOSNtnRZM' .
        'RxGLkZkKuOd0kEihvXjRCCItiP2bw1QeIHqSdYV42WUVSKOt6pFvRiWvLysRWBvBpS865VmF8kES6PRhw4SKNPvLbsVG' .
        'ec8vxrmx3nRhUK41uaabdW94X5WHm6TR4B3RyFNzpY0u8dIvvas2EF2zSXUEDqaKSki2ILtQqPBQPVhrs4Pe4YnvZIRy' .
        '+HBv85iDvaZNuHmOtPJnPYpCknJr16EJuswpa+ePtD3tijj/Us3ZuhSNIkmn5y+/1Skko2J2DFd+7eNjh3xgh+bZnGom' .
        'iG3/shh4t+iHaVF0+p6rQKCvftDXHtDKA5B6ut1V8wEDW1eu5vvDpp7o+kmvwivBAu0drfvjFprOOKRWRoF/xOpbmg2F' .
        'GrAEcXSZLVjmjPjHH6LverPwTz7beo7Y5FnCw0T/xA2M5BMI557hQc08NMt2H1Lc4y1N3chUoD/DxbGYctJ3P7isKgY/' .
        'Eqbht4ioNZxcMyIym2QzC0U39e5Gh7OxCbPwCzSL01LxwegUFEpkCXFmifNXkZ3BmH0a0toYp/T9eX6y7f9UMTVzpNex' .
        'lm4fSBLK2GW/wjodscIP+3YzdQWcyCKieMECU04RBITD95AfLoQDKlxpkYwKwRiFM0nOIBPsOTszmsBTuHclRLYN9nbY' .
        'nOWMBZOyZZ6U+t5xUb50UKbkYShXrFLOZsIeEnloRtA9yhjHAh5NADPJiOWWvNMmgEjxKxRFxAttbuNRGvK1R9FmKvj3' .
        'DJVWSSk6/KHQ/hKDeNjyxij5o8zUinqXgViEqhb1oJPAAazycjPilXmfUkGuLPc3l5bYHvdYsZHvXTd1y3bB/teBrvly' .
        'Hds5jMb1tAFo557LT3WtcRi6LTMBjYB1Felu6J7QbZlOWHdR54DidpgW6v/U63Cwu4yrebsYqVJLSXfD2yS6t2cekL3D' .
        'dB/4aImT0OWxjTc/QORgqJnzm9pF1ok92hrnPpudaILcB4uvMkEx9++2lviAsoEFm2XnLAirhOkGYCWIMQQbZJ4Kh/b9' .
        'ONwRh9+h3FCz6K4rZaR1c4XQiWIymNzot7BT4XbjJC2dZZ+ZNbaKsoFtIHkhJAwQv0P8autLslamnJi15NevwwEl0tDI' .
        'mS9z3Fdi6mc9lrm8XonFoLeNCrsO8EJ/JxKE/KdhBH1/DKpQUfTZr7yJXmZcSJua79CbMt/MslWGNcwjHoR3hordwXx/' .
        'Lwe65PhRbtXB6Z6uRczrnwaYCjsAorZ6EU1MwP18b458unhG3vaIjjt9VBrJxAEQpF5pZDqbyYCEZbJ4nJDngGXP/U5Q' .
        'KVUVIPCt8I9j3uAtkB7Bp7TN/+0xzJ/ycBV9rG5Ax8XkB3QGSpPM3Cv34jsrvmTLxEfU+lXDZNWLsKDlYFtxBmATNZJB' .
        'Jg==';

    private const int SIGNATURE_BYTES = ParagonIE_Sodium_Compat::CRYPTO_SIGN_MLDSA44_BYTES;
    private const string BEGIN = "-----BEGIN ML-DSA-44 SIGNATURE-----\n";
    private const string END = "-----END ML-DSA-44 SIGNATURE-----\n";

    public static function manifestFilename(string $json): string
    {
        return 'cacert-' . hash('sha256', $json) . '.json.sig';
    }

    /**
     * @throws MLDSAInternalException
     * @throws RandomException
     */
    public static function signManifest(string $json, SigningKey $key): string
    {
        $signature = Compat::mldsa44_sign($key, $json)->bytes();
        return self::BEGIN .
            chunk_split(Base64::encode($signature), 64, "\n") .
            self::END;
    }

    public static function verifyManifest(string $json, string $pem, string $publicKey): bool
    {
        $pem = str_replace("\r\n", "\n", $pem);
        if (!str_starts_with($pem, self::BEGIN) || !str_ends_with($pem, self::END)) {
            return false;
        }
        $body = substr($pem, strlen(self::BEGIN), -strlen(self::END));
        $encoded = str_replace("\n", '', $body);
        if ($body !== chunk_split($encoded, 64, "\n")) {
            return false;
        }
        return self::verify($json, $encoded, $publicKey);
    }

    public static function verify(string $message, string $encoded, string $publicKey): bool
    {
        if (strlen($encoded) !== 4 * (int) ceil(self::SIGNATURE_BYTES / 3) || $publicKey === '') {
            return false;
        }
        try {
            $signature = Base64::decode($encoded);
            $key = Base64::decode($publicKey);
            return strlen($signature) === self::SIGNATURE_BYTES
                && Base64::encode($signature) === $encoded
                && strlen($key) === ParagonIE_Sodium_Compat::CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES
                && ParagonIE_Sodium_Compat::crypto_sign_mldsa44_verify_detached($signature, $message, $key);
        } catch (RangeException | SodiumException | ValueError) {
            return false;
        }
    }
}
