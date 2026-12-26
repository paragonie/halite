<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Symmetric;

use ParagonIE\Halite\Alerts\InvalidKey;
use const SODIUM_CRYPTO_AUTH_KEYBYTES;
use function sprintf;

/**
 * Class AuthenticationKey
 * @package ParagonIE\Halite\Symmetric
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/en-US/MPL/2.0/.
 */
final class AuthenticationKey extends SecretKey
{
    #[\Override]
    protected bool $isSigningKey = true;

    #[\Override]
    protected function validateKeyLength(int $length): void
    {
        if ($length !== SODIUM_CRYPTO_AUTH_KEYBYTES) {
            throw new InvalidKey(
                sprintf(
                    'Authentication key must be CRYPTO_AUTH_KEYBYTES (%d) bytes long',
                    SODIUM_CRYPTO_AUTH_KEYBYTES
                )
            );
        }
    }
}
