<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Symmetric;

use ParagonIE\ConstantTime\Binary;
use ParagonIE\Halite\Alerts\InvalidMessage;
use ParagonIE\Halite\{
    Config as BaseConfig,
    Halite,
    Util
};
use const
    SODIUM_CRYPTO_BOX_PUBLICKEYBYTES,
    SODIUM_CRYPTO_GENERICHASH_BYTES_MAX,
    SODIUM_CRYPTO_STREAM_NONCEBYTES;

/**
 * Class Config
 *
 * This library makes heavy use of return-type declarations,
 * which are a PHP 7 only feature. Read more about them here:
 *
 * @ref https://www.php.net/manual/en/functions.returning-values.php#functions.returning-values.type-declaration
 *
 * @package ParagonIE\Halite\Symmetric
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/en-US/MPL/2.0/.
 */
final class Config extends BaseConfig
{
    /**
     * Get the configuration
     *
     * @param string $header
     * @param string $mode
     *
     * @return self
     *
     * @throws InvalidMessage
     */
    public static function getConfig(
        string $header,
        string $mode = 'encrypt'
    ): self {
        if (Binary::safeStrlen($header) < Halite::VERSION_TAG_LEN) {
            throw new InvalidMessage(
                'Invalid version tag'
            );
        }
        if (Util::chrToInt($header[0]) !== 49 || Util::chrToInt($header[1]) !== 66) {
            throw new InvalidMessage(
                'Invalid version tag'
            );
        }
        $major = Util::chrToInt($header[2]);
        $minor = Util::chrToInt($header[3]);
        if ($mode === 'encrypt') {
            return new Config(
                self::getConfigEncrypt($major, $minor)
            );
        } elseif ($mode === 'auth') {
            return new Config(
                self::getConfigAuth($major, $minor)
            );
        }
        throw new InvalidMessage(
            'Invalid configuration mode: '.$mode
        );
    }
    
    /**
     * Get the configuration for encrypt operations
     * 
     * @param int $major
     * @param int $minor
     *
     * @return array
     *
     * @throws InvalidMessage
     */
    public static function getConfigEncrypt(int $major, int $minor): array
    {
        $common = [
            'ENCODING' => Halite::ENCODE_BASE64URLSAFE,
            'SHORTEST_CIPHERTEXT_LENGTH' => 124,
            'NONCE_BYTES' => SODIUM_CRYPTO_STREAM_NONCEBYTES,
            'HKDF_SALT_LEN' => 32,
            'MAC_ALGO' => 'BLAKE2b',
            'MAC_SIZE' => SODIUM_CRYPTO_GENERICHASH_BYTES_MAX,
            'HKDF_SBOX' => 'Halite|EncryptionKey',
            'HKDF_AUTH' => 'AuthenticationKeyFor_|Halite'
        ];
        return match (true) {
            $major === 5, $major === 6 => $common + [
                'ENC_ALGO' => 'XChaCha20',
                'USE_PAE' => true,
                'HKDF_USE_INFO' => true,
                'HALITE_5_AAD_COMPAT' => $major === 5 && $minor < 1,
            ],
            ($major === 3 || $major === 4) && $minor === 0 => $common + [
                'ENC_ALGO' => 'XSalsa20',
                'USE_PAE' => false,
                'HKDF_USE_INFO' => false,
                'HALITE_5_AAD_COMPAT' => false,
            ],
            default => throw new InvalidMessage('Invalid version tag'),
        };
    }
    
    /**
     * Get the configuration for seal operations
     * 
     * @param int $major
     * @param int $minor
     *
     * @return array
     *
     * @throws InvalidMessage
     */
    public static function getConfigAuth(int $major, int $minor): array
    {
        return match ($major) {
            5, 6 => [
                'USE_PAE' => $major >= 5,
                'HKDF_SALT_LEN' => 32,
                'MAC_ALGO' => 'BLAKE2b',
                'MAC_SIZE' => SODIUM_CRYPTO_GENERICHASH_BYTES_MAX,
                'PUBLICKEY_BYTES' => SODIUM_CRYPTO_BOX_PUBLICKEYBYTES,
                'HKDF_USE_INFO' => true,
                'HKDF_SBOX' => 'Halite|EncryptionKey',
                'HKDF_AUTH' => 'AuthenticationKeyFor_|Halite'
            ],
            default => throw new InvalidMessage('Invalid version tag'),
        };
    }
}
