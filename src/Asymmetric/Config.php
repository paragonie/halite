<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\ConstantTime\Binary;
use ParagonIE\Halite\Alerts\InvalidMessage;
use ParagonIE\Halite\{
    Config as BaseConfig,
    Halite,
    Util
};

/**
 * Class Config
 *
 * This library makes heavy use of return-type declarations,
 * which are a PHP 7 only feature. Read more about them here:
 *
 * @ref https://www.php.net/manual/en/functions.returning-values.php#functions.returning-values.type-declaration
 *
 * @package ParagonIE\Halite\Asymmetric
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
        $firstTwo = substr($header, 0, 2);
        if (
               !hash_equals("\x31\x42", $firstTwo)
            && !hash_equals("\x31\x41", $firstTwo)
        ) {
            throw new InvalidMessage('Invalid version tag');
        }
        $major = Util::chrToInt($header[2]);
        $minor = Util::chrToInt($header[3]);
        if ($mode === 'encrypt') {
            return new Config(
                self::getConfigEncrypt($major, $minor)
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
     * @return array
     * @throws InvalidMessage
     */
    public static function getConfigEncrypt(int $major, int $minor): array
    {
        if ($major !== 6 || $minor !== 0) {
            throw new InvalidMessage('Invalid version tag');
        }
        return [
            'ENCODING' => Halite::ENCODE_BASE64URLSAFE,
            'KEM' => 'XWing',
            'SIGNATURE' => 'ML-DSA-44',
        ];
    }
}
