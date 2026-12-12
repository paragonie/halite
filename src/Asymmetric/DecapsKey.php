<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\Halite\Alerts\CannotPerformOperation;
use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\Halite\Util;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE_Sodium_Compat as Sodium;
use SensitiveParameter;
use SodiumException;

/** @api */
final class DecapsKey extends SecretKey
{
    /**
     * @throws InvalidKey
     * @throws CannotPerformOperation
     */
    public function __construct(
        #[SensitiveParameter] HiddenString $keyMaterial,
        ?HiddenString $pk = null
    ) {
        if (strlen($keyMaterial->getString()) !== Sodium::CRYPTO_KEM_XWING_SECRETKEYBYTES) {
            throw new InvalidKey('XWing decapsulation key must be 32 bytes');
        }
        parent::__construct($keyMaterial);
        if ($pk !== null && !hash_equals($this->derivePublicKey()->getRawKeyMaterial(), $pk->getString())) {
            throw new InvalidKey('Public and secret keys do not match');
        }
    }

    /**
     * @throws InvalidKey
     * @throws SodiumException
     */
    public function derivePublicKey(): EncapsKey
    {
        if ($this->cachedPublicKey === null) {
            $pair = Sodium::crypto_kem_xwing_seed_keypair($this->getRawKeyMaterial());
            $this->cachedPublicKey = Sodium::crypto_kem_xwing_publickey($pair);
            Util::memzero($pair);
        }
        return new EncapsKey(new HiddenString($this->cachedPublicKey));
    }
}
