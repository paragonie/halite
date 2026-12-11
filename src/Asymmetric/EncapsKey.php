<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE_Sodium_Compat as Sodium;

/** XWing encapsulation public key. @license MPL-2.0 */
final class EncapsKey extends PublicKey
{
    /** @throws InvalidKey */
    public function __construct(HiddenString $keyMaterial)
    {
        if (strlen($keyMaterial->getString()) !== Sodium::CRYPTO_KEM_XWING_PUBLICKEYBYTES) {
            throw new InvalidKey('XWing encapsulation key must be 1216 bytes');
        }
        parent::__construct($keyMaterial);
    }
}
