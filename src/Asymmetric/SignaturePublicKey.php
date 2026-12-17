<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\ConstantTime\Binary;
use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\HiddenString\HiddenString;
use TypeError;
use ParagonIE_Sodium_Compat as Sodium;
use function
    sprintf;

/**
 * Class SignaturePublicKey
 * @package ParagonIE\Halite\Asymmetric
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/en-US/MPL/2.0/.
 */
final class SignaturePublicKey extends PublicKey
{
    /**
     * SignaturePublicKey constructor.
     *
     * @param HiddenString $keyMaterial - The actual key data
     *
     * @throws InvalidKey
     * @throws TypeError
     */
    public function __construct(HiddenString $keyMaterial)
    {
        if (Binary::safeStrlen($keyMaterial->getString()) !== Sodium::CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES) {
            throw new InvalidKey(
                sprintf(
                    'Signature public key must be CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES (%d) bytes long',
                    Sodium::CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES
                )
            );
        }
        parent::__construct($keyMaterial);
        $this->isSigningKey = true;
    }
}
