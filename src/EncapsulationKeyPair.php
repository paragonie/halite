<?php
declare(strict_types=1);
namespace ParagonIE\Halite;

use InvalidArgumentException;
use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\Halite\Asymmetric\{
    DecapsKey,
    EncapsKey
};
use SodiumException;

final class EncapsulationKeyPair extends KeyPair
{
    /** @var DecapsKey */
    protected Asymmetric\SecretKey $secretKey;
    /** @var EncapsKey */
    protected Asymmetric\PublicKey $publicKey;

    /**
     * @throws InvalidArgumentException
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
            if ($key instanceof DecapsKey && $secret === null) {
                $secret = $key;
            } elseif ($key instanceof EncapsKey && $public === null) {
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

    public function getPublicKey(): EncapsKey
    {
        return $this->publicKey;
    }

    public function getSecretKey(): DecapsKey
    {
        return $this->secretKey;
    }
}
