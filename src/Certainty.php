<?php
namespace ParagonIE\Certainty;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\Certainty\Exception\CertaintyException;
use SodiumException;

/**
 * Class Certainty
 * @api
 * @package ParagonIE\Certainty
 */
class Certainty
{
    const REPOSITORY = 'paragonie/certainty';
    const CHRONICLE_CLIENT_ID = 'Chronicle-Client-Key-ID';
    const ED25519_HEADER = 'Body-Signature-Ed25519';
    const TRUST_DEFAULT = 'Mozilla';
    const DEFAULT_CONNECT_TIMEOUT = 5;

    /**
     * @param Fetch|null $fetch
     * @param int $timeout
     *
     * @return Client
     * @throws SodiumException
     * @throws GuzzleException
     */
    public static function getGuzzleClient(
        $fetch = null,
        $timeout = self::DEFAULT_CONNECT_TIMEOUT
    ) {
        $options = ['verify' => true];
        if (!\is_null($fetch)) {
            /** @psalm-suppress DocblockTypeContradiction PHP 5 lacks nullable type hints. */
            if (!$fetch instanceof Fetch) {
                throw new \TypeError('Expected a Fetch instance.');
            }
            try {
                // Chronicle uses this client too. Verify the signature locally to avoid a recursive lookup.
                $options['verify'] = $fetch
                    ->getBundleForTls()
                    ->getFilePath();
            } catch (CertaintyException $ex) {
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
