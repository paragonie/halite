<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE_Sodium_Compat as Sodium;
use SensitiveParameter;
use SodiumException;

/**
 * ML-DSA-44 secret container: expanded secret key followed by its public key.
 * The public key is retained because the upstream API cannot recover it.
 */
final class SignatureSecretKey extends SecretKey
{
    /**
     * @throws InvalidKey
     */
    public function __construct(
        #[SensitiveParameter] HiddenString $keyMaterial,
        ?HiddenString $pk = null
    ) {
        $material = $keyMaterial->getString();
        if (strlen($material) === Sodium::CRYPTO_SIGN_MLDSA44_SECRETKEYBYTES && $pk !== null) {
            $material .= $pk->getString();
        }
        if (strlen($material) !== Sodium::CRYPTO_SIGN_MLDSA44_KEYPAIRBYTES) {
            throw new InvalidKey('ML-DSA-44 secret container must include its public key (3872 bytes)');
        }
        parent::__construct(new HiddenString($material));
        $this->isSigningKey = true;
    }

    /**
     * @throws InvalidKey
     * @throws SodiumException
     */
    public function derivePublicKey(): SignaturePublicKey
    {
        return new SignaturePublicKey(new HiddenString(
            Sodium::crypto_sign_mldsa44_publickey($this->getRawKeyMaterial())
        ));
    }

    /**
     * @throws SodiumException
     */
    public function getExpandedSecretKey(): HiddenString
    {
        return new HiddenString(Sodium::crypto_sign_mldsa44_secretkey($this->getRawKeyMaterial()));
    }
}
