<?php
declare(strict_types=1);
namespace ParagonIE\Halite;

use InvalidArgumentException;
use ParagonIE\Halite\Alerts\CannotPerformOperation;
use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\Halite\Asymmetric\{
    SignatureSecretKey,
    SignaturePublicKey
};
use SodiumException;

/** @license MPL-2.0 */
final class SignatureKeyPair extends KeyPair
{
    /** @var SignatureSecretKey */
    protected Asymmetric\SecretKey $secretKey;
    /** @var SignaturePublicKey */
    protected Asymmetric\PublicKey $publicKey;

    /**
     * @throws InvalidKey
     * @throws SodiumException
     */
    public function __construct(Key ...$keys)
    {
        if (count($keys) < 1 || count($keys) > 2) {
            throw new InvalidArgumentException(
                'Expected a secret key and optional matching public key'
            );
        }
        $secret = null;
        $public = null;
        foreach ($keys as $key) {
            if ($key instanceof SignatureSecretKey && $secret === null) {
                $secret = $key;
            } elseif ($key instanceof SignaturePublicKey && $public === null) {
                $public = $key;
            } else {
                throw new InvalidKey('Incorrect key type or duplicate key');
            }
        }
        if ($secret === null) {
            throw new InvalidKey('A secret key is required');
        }
        $derived = $secret->derivePublicKey();
        if ($public !== null && !hash_equals($derived->getRawKeyMaterial(), $public->getRawKeyMaterial())) {
            throw new InvalidKey('Public and secret keys do not match');
        }
        $this->secretKey = $secret;
        $this->publicKey = $derived;
    }

    public function getPublicKey(): SignaturePublicKey
    {
        return $this->publicKey;
    }

    public function getSecretKey(): SignatureSecretKey
    {
        return $this->secretKey;
    }
}
