<?php
namespace ParagonIE\Certainty;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\Certainty\Exception\CertaintyException;
use SodiumException;

/**
 * Class Certainty
 * @package ParagonIE\Certainty
 */
class Certainty
{
    const string REPOSITORY = 'paragonie/certainty';
    const string CHRONICLE_CLIENT_ID = 'Chronicle-Client-Key-ID';
    const string ED25519_HEADER = 'Body-Signature-Ed25519';
    const string TRUST_DEFAULT = 'Mozilla';
    const int DEFAULT_CONNECT_TIMEOUT = 5;

    /**
     * @param Fetch|null $fetch
     * @param int $timeout
     *
     * @return Client
     * @throws SodiumException
     * @throws GuzzleException
     */
    public static function getGuzzleClient(
        ?Fetch $fetch = null,
        int $timeout = self::DEFAULT_CONNECT_TIMEOUT
    ): Client {
        $options = ['verify' => true];
        if (!\is_null($fetch)) {
            try {
                // Chronicle uses this client too. Verify the signature locally to avoid a recursive lookup.
                $options['verify'] = $fetch
                    ->getLatestBundle(true, false)
                    ->getFilePath();
            } catch (CertaintyException) {
                // Keep Guzzle's default CA verification when no signed bundle is available.
            }
        }

        if (\defined('CURLOPT_SSLVERSION') && \defined('CURL_SSLVERSION_TLSv1_2') && \defined('CURL_SSLVERSION_TLSv1')) {
            // https://github.com/curl/curl/blob/6aa86c493bd77b70d1f5018e102bc3094290d588/include/curl/curl.h#L1927
            $options['curl.options'][CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2 | (CURL_SSLVERSION_TLSv1 << 16);
        }
        $options['connect_timeout'] = (int) $timeout;

        return new Client($options);
    }
}
