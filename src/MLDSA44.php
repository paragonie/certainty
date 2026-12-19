<?php
namespace ParagonIE\Certainty;

use ParagonIE\ConstantTime\Base64;
use ParagonIE_Sodium_Compat;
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
    const DEFAULT_PUBLIC_KEY =
        'DKlJLW4Lfy0qy7TVuy1hNXsQ1dbOPDdnuOQqQGaQ+b9vaS5O78aqkEi2z0GknFttSnesl4UVibQhHVowiuKpzlNM9f5oeUiTGDEbn6TFNsJ0PyErz8Nfbs9qDscGjkn2S5vlLpiiNs8QIFuuaS0AT1KS41fLz7WTHD8/UnNLWK+yYA4/1pitML2SkI1K758XoVVHfby6VrNL+nzjBwA4wImMhlIBLJ1brdAr9zW20VpkZwUurK2Xl47k0P+cngm129HQKxY9VI0sFs3Tlo2kCe9GOVQ6OqzwaVHZw91j/veCBPrHtJl57gHm5RRv25kf3pAbh10yooa/WIN8Luf9b2VazdMoXR2T9WzbRAkjOSNtnRZMRxGLkZkKuOd0kEihvXjRCCItiP2bw1QeIHqSdYV42WUVSKOt6pFvRiWvLysRWBvBpS865VmF8kES6PRhw4SKNPvLbsVGec8vxrmx3nRhUK41uaabdW94X5WHm6TR4B3RyFNzpY0u8dIvvas2EF2zSXUEDqaKSki2ILtQqPBQPVhrs4Pe4YnvZIRy+HBv85iDvaZNuHmOtPJnPYpCknJr16EJuswpa+ePtD3tijj/Us3ZuhSNIkmn5y+/1Skko2J2DFd+7eNjh3xgh+bZnGomiG3/shh4t+iHaVF0+p6rQKCvftDXHtDKA5B6ut1V8wEDW1eu5vvDpp7o+kmvwivBAu0drfvjFprOOKRWRoF/xOpbmg2FGrAEcXSZLVjmjPjHH6LverPwTz7beo7Y5FnCw0T/xA2M5BMI557hQc08NMt2H1Lc4y1N3chUoD/DxbGYctJ3P7isKgY/Eqbht4ioNZxcMyIym2QzC0U39e5Gh7OxCbPwCzSL01LxwegUFEpkCXFmifNXkZ3BmH0a0toYp/T9eX6y7f9UMTVzpNexlm4fSBLK2GW/wjodscIP+3YzdQWcyCKieMECU04RBITD95AfLoQDKlxpkYwKwRiFM0nOIBPsOTszmsBTuHclRLYN9nbYnOWMBZOyZZ6U+t5xUb50UKbkYShXrFLOZsIeEnloRtA9yhjHAh5NADPJiOWWvNMmgEjxKxRFxAttbuNRGvK1R9FmKvj3DJVWSSk6/KHQ/hKDeNjyxij5o8zUinqXgViEqhb1oJPAAazycjPilXmfUkGuLPc3l5bYHvdYsZHvXTd1y3bB/teBrvlyHds5jMb1tAFo557LT3WtcRi6LTMBjYB1Felu6J7QbZlOWHdR54DidpgW6v/U63Cwu4yrebsYqVJLSXfD2yS6t2cekL3DdB/4aImT0OWxjTc/QORgqJnzm9pF1ok92hrnPpudaILcB4uvMkEx9++2lviAsoEFm2XnLAirhOkGYCWIMQQbZJ4Kh/b9ONwRh9+h3FCz6K4rZaR1c4XQiWIymNzot7BT4XbjJC2dZZ+ZNbaKsoFtIHkhJAwQv0P8autLslamnJi15NevwwEl0tDImS9z3Fdi6mc9lrm8XonFoLeNCrsO8EJ/JxKE/KdhBH1/DKpQUfTZr7yJXmZcSJua79CbMt/MslWGNcwjHoR3hordwXx/Lwe65PhRbtXB6Z6uRczrnwaYCjsAorZ6EU1MwP18b458unhG3vaIjjt9VBrJxAEQpF5pZDqbyYCEZbJ4nJDngGXP/U5QKVUVIPCt8I9j3uAtkB7Bp7TN/+0xzJ/ycBV9rG5Ax8XkB3QGSpPM3Cv34jsrvmTLxEfU+lXDZNWLsKDlYFtxBmATNZJBJg==';

    const SIGNATURE_BYTES = ParagonIE_Sodium_Compat::CRYPTO_SIGN_MLDSA44_BYTES;
    const BEGIN = "-----BEGIN ML-DSA-44 SIGNATURE-----\n";
    const END = "-----END ML-DSA-44 SIGNATURE-----\n";

    /**
     * @param string $json
     * @return string
     */
    public static function manifestFilename($json)
    {
        return 'cacert-' . hash('sha256', $json) . '.json.sig';
    }

    /**
     * @param string $json
     * @param string $pem
     * @param string $publicKey
     * @return bool
     */
    public static function verifyManifest($json, $pem, $publicKey)
    {
        $pem = str_replace("\r\n", "\n", $pem);
        if (strpos($pem, self::BEGIN) !== 0 || substr($pem, -strlen(self::END)) !== self::END) {
            return false;
        }
        $body = substr($pem, strlen(self::BEGIN), -strlen(self::END));
        $encoded = str_replace("\n", '', $body);
        if ($body !== chunk_split($encoded, 64, "\n")) {
            return false;
        }
        return self::verify($json, $encoded, $publicKey);
    }

    /**
     * @param string $message
     * @param string $encoded
     * @param string $publicKey
     * @return bool
     */
    public static function verify($message, $encoded, $publicKey)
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
        } catch (RangeException $ex) {
            return false;
        } catch (SodiumException $ex) {
            return false;
        } catch (ValueError $ex) {
            return false;
        }
    }
}
