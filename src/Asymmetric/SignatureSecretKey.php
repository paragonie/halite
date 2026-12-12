<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE_Sodium_Compat as Sodium;
use ParagonIE_Sodium_Core_MLDSA_Operations as MLDSA;
use ParagonIE_Sodium_Core_MLDSA_Params as Parameters;
use ParagonIE_Sodium_Core_MLDSA_Ring as Polynomial;
use ParagonIE_Sodium_Core_Util as SodiumUtil;
use SensitiveParameter;
use SodiumException;

/**
 * @api
 *
 * ML-DSA-44 secret container: expanded secret key followed by its public key.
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
        $publicKey = Sodium::crypto_sign_mldsa44_publickey($material);
        if ($pk !== null && !hash_equals($publicKey, $pk->getString())) {
            throw new InvalidKey('Public and secret keys do not match');
        }
        self::validateKeyPair(Sodium::crypto_sign_mldsa44_secretkey($material), $publicKey);
        parent::__construct(new HiddenString($material));
        $this->isSigningKey = true;
    }

    /**
     * Reconstruct the public key and check the redundant fields in the
     * FIPS 204 expanded secret (rho, K, tr, s1, s2, t0).
     */
    private static function validateKeyPair(#[SensitiveParameter] string $secret, string $public): void
    {
        $rho = substr($secret, 0, 32);
        if (!hash_equals(substr($secret, 64, 64), MLDSA::H($public, 64))) {
            throw new InvalidKey('Public and secret keys do not match');
        }

        $params = new Parameters();
        $offset = 128;
        $s1 = self::decodeSecretVector($secret, $offset, $params->l());
        $s2 = self::decodeSecretVector($secret, $offset, $params->k());
        $product = MLDSA::matrixVectorNtt($params, MLDSA::expandA($params, $rho), MLDSA::nttVec($s1));
        [$t1, $t0] = MLDSA::power2roundVec(MLDSA::addVector(MLDSA::invNttVec($product), $s2));

        $lowBits = '';
        foreach ($t0 as $polynomial) {
            $lowBits .= SodiumUtil::intArrayToString(MLDSA::bitPack($polynomial, 12));
        }
        if (!hash_equals(substr($secret, $offset), $lowBits) ||
            !hash_equals($public, MLDSA::pkEncode($params, $rho, $t1))) {
            throw new InvalidKey('Public and secret keys do not match');
        }
    }

    /** @return list<Polynomial> */
    private static function decodeSecretVector(#[SensitiveParameter] string $secret, int &$offset, int $size): array
    {
        // ML-DSA-44 packs each polynomial as 256 three-bit coefficients (eta = 2).
        $vector = [];
        for ($i = 0; $i < $size; ++$i) {
            $bytes = SodiumUtil::stringToIntArray(substr($secret, $offset, 96));
            $offset += 96;
            $poly = MLDSA::simpleBitUnpack($bytes, 3);
            for ($j = 0; $j < 256; ++$j) {
                $coefficient = $poly[$j];
                if ($coefficient > 4) {
                    throw new InvalidKey('Invalid ML-DSA-44 secret coefficient');
                }
                $poly[$j] = 2 - $coefficient;
            }
            $vector[] = Polynomial::fromSymmetric($poly);
        }
        return $vector;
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
