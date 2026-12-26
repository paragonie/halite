<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Asymmetric;

use ParagonIE\ConstantTime\Hex;
use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    InvalidDigestLength,
    InvalidKey,
    InvalidMessage,
    InvalidSignature,
    InvalidType
};
use Error;
use ParagonIE\Halite\{
    Halite,
    Util
};
use ParagonIE\Halite\Symmetric\{
    Config as SymmetricConfig,
    EncryptionKey
};
use ParagonIE\HiddenString\HiddenString;
use ParagonIE_Sodium_Compat as Sodium;
use Random\RandomException;
use SensitiveParameter;
use SodiumException;

final class Crypto
{
    private function __construct()
    {
        throw new Error('Do not instantiate');
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public static function encrypt(
        #[SensitiveParameter] HiddenString       $plaintext,
        #[SensitiveParameter] SignatureSecretKey $ourPrivateKey,
        EncapsKey                                $theirPublicKey,
        string|bool                              $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        return self::encryptWithAD(
            $plaintext,
            $ourPrivateKey,
            $theirPublicKey,
            '',
            $encoding
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public static function encryptWithAD(
        #[SensitiveParameter] HiddenString       $plaintext,
        #[SensitiveParameter] SignatureSecretKey $ourPrivateKey,
        EncapsKey                                $theirPublicKey,
        #[SensitiveParameter] string             $additionalData = '',
        string|bool                              $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        $message = $plaintext->getString();
        $signature = Sodium::crypto_sign_mldsa44_detached(
            Util::PAE(
                'Halite|v6|AuthenticatedEncryption',
                $theirPublicKey->getRawKeyMaterial(),
                $additionalData,
                $message
            ),
            $ourPrivateKey->getExpandedSecretKey()->getString()
        );
        return self::sealWithAD(
            new HiddenString($signature . $message),
            $theirPublicKey,
            $additionalData,
            $encoding
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function decrypt(
        string                          $ciphertext,
        #[SensitiveParameter] DecapsKey $ourPrivateKey,
        SignaturePublicKey              $theirPublicKey,
        string|bool                     $encoding = Halite::ENCODE_BASE64URLSAFE
    ): HiddenString {
        return self::decryptWithAD(
            $ciphertext,
            $ourPrivateKey,
            $theirPublicKey,
            '',
            $encoding
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function decryptWithAD(
        string                          $ciphertext,
        #[SensitiveParameter] DecapsKey $ourPrivateKey,
        SignaturePublicKey              $theirPublicKey,
        #[SensitiveParameter] string    $additionalData = '',
        string|bool                     $encoding = Halite::ENCODE_BASE64URLSAFE
    ): HiddenString {
        $plaintext = self::unsealWithAD(
            $ciphertext,
            $ourPrivateKey,
            $additionalData,
            $encoding
        );
        $payload = $plaintext->getString();
        if (strlen($payload) < Sodium::CRYPTO_SIGN_MLDSA44_BYTES) {
            throw new InvalidSignature('Missing sender signature');
        }
        $signature = substr($payload, 0, Sodium::CRYPTO_SIGN_MLDSA44_BYTES);
        $message = substr($payload, Sodium::CRYPTO_SIGN_MLDSA44_BYTES);
        if (!Sodium::crypto_sign_mldsa44_verify_detached(
            $signature,
            Util::PAE(
                'Halite|v6|AuthenticatedEncryption',
                $ourPrivateKey->derivePublicKey()->getRawKeyMaterial(),
                $additionalData,
                $message
            ),
            $theirPublicKey->getRawKeyMaterial()
        )) {
            throw new InvalidSignature('Invalid sender signature');
        }
        return new HiddenString($message);
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public static function seal(
        #[SensitiveParameter] HiddenString $plaintext,
        EncapsKey                          $publicKey,
        string|bool                        $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        return self::sealWithAD(
            $plaintext,
            $publicKey,
            '',
            $encoding
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public static function sealWithAD(
        #[SensitiveParameter] HiddenString $plaintext,
        EncapsKey                          $publicKey,
        #[SensitiveParameter] string       $additionalData = '',
        string|bool                        $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        [$encapsulation, $shared] = Sodium::crypto_kem_xwing_enc($publicKey->getRawKeyMaterial());
        $salt = random_bytes(32);
        $nonce = random_bytes(24);
        $config = SymmetricConfig::getConfig(Halite::HALITE_VERSION);
        try {
            [$encKey, $authKey] = Util::splitKeys(
                new EncryptionKey(new HiddenString($shared)),
                $salt,
                $config
            );
            $encrypted = sodium_crypto_stream_xchacha20_xor($plaintext->getString(), $nonce, $encKey);
            $header = Halite::HALITE_VERSION . $encapsulation . $salt . $nonce;
            $tag = sodium_crypto_generichash(
                Util::PAE(
                    Halite::HALITE_VERSION,
                    $encapsulation,
                    $salt,
                    $nonce,
                    $additionalData,
                    $encrypted
                ),
                $authKey,
                64
            );
            return self::encode($header . $encrypted . $tag, $encoding);
        } finally {
            Util::memzero($shared);
            if (isset($encKey)) { Util::memzero($encKey); }
            if (isset($authKey)) { Util::memzero($authKey); }
        }
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     */
    public static function unseal(
        string                          $ciphertext,
        #[SensitiveParameter] DecapsKey $privateKey,
        string|bool                     $encoding = Halite::ENCODE_BASE64URLSAFE
    ): HiddenString {
        return self::unsealWithAD(
            $ciphertext,
            $privateKey,
            '',
            $encoding
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     */
    public static function unsealWithAD(
        string                          $ciphertext,
        #[SensitiveParameter] DecapsKey $privateKey,
        #[SensitiveParameter] string    $additionalData = '',
        string|bool                     $encoding = Halite::ENCODE_BASE64URLSAFE
    ): HiddenString {
        $raw = self::decode($ciphertext, $encoding);
        $headerLength = 4 + Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES + 32 + 24;
        $version = substr($raw, 0, 4);
        if (strlen($raw) < $headerLength + 64 || !hash_equals($version, Halite::HALITE_VERSION)) {
            throw new InvalidMessage('Invalid v6 encapsulated message');
        }
        $encapsulation = substr($raw, 4, Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES);
        $saltOffset = 4 + Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES;
        $salt = substr($raw, $saltOffset, 32);
        $nonce = substr($raw, $saltOffset + 32, 24);
        $encrypted = substr($raw, $headerLength, -64);
        try {
            $shared = Sodium::crypto_kem_xwing_dec($encapsulation, $privateKey->getRawKeyMaterial());
            [$encKey, $authKey] = Util::splitKeys(
                new EncryptionKey(new HiddenString($shared)),
                $salt,
                SymmetricConfig::getConfig(Halite::HALITE_VERSION)
            );
            $tag = sodium_crypto_generichash(
                Util::PAE(
                    Halite::HALITE_VERSION,
                    $encapsulation,
                    $salt,
                    $nonce,
                    $additionalData,
                    $encrypted
                ),
                $authKey,
                64
            );
            if (!hash_equals($tag, substr($raw, -64))) {
                throw new InvalidMessage('Invalid message authentication code');
            }
            return new HiddenString(sodium_crypto_stream_xchacha20_xor($encrypted, $nonce, $encKey));
        } catch (SodiumException $ex) {
            throw new InvalidMessage('Invalid encapsulated message', 0, $ex);
        } finally {
            if (isset($shared)) { Util::memzero($shared); }
            if (isset($encKey)) { Util::memzero($encKey); }
            if (isset($authKey)) { Util::memzero($authKey); }
        }
    }

    /**
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function sign(
        string                                   $message,
        #[SensitiveParameter] SignatureSecretKey $privateKey,
        string|bool                              $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        return self::encode(Sodium::crypto_sign_mldsa44_detached(
            Util::PAE('Halite|v6|Signature', $message),
            $privateKey->getExpandedSecretKey()->getString()
        ), $encoding);
    }

    /**
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     */
    public static function verify(
        string $message,
        SignaturePublicKey $publicKey,
        string $signature,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): bool {
        $raw = self::decode($signature, $encoding);
        if (strlen($raw) !== Sodium::CRYPTO_SIGN_MLDSA44_BYTES) {
            throw new InvalidSignature('Signature is not the correct length; is it encoded?');
        }
        return Sodium::crypto_sign_mldsa44_verify_detached(
            $raw,
            Util::PAE('Halite|v6|Signature', $message),
            $publicKey->getRawKeyMaterial()
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public static function signAndEncrypt(
        #[SensitiveParameter] HiddenString       $message,
        #[SensitiveParameter] SignatureSecretKey $secretKey,
        EncapsKey                                $recipientPublicKey,
        string|bool                              $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        return self::encrypt($message, $secretKey, $recipientPublicKey, $encoding);
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function verifyAndDecrypt(
        string                          $ciphertext,
        SignaturePublicKey              $senderPublicKey,
        #[SensitiveParameter] DecapsKey $givenSecretKey,
        string|bool                     $encoding = Halite::ENCODE_BASE64URLSAFE
    ): HiddenString {
        return self::decrypt($ciphertext, $givenSecretKey, $senderPublicKey, $encoding);
    }

    /**
     * @throws InvalidMessage
     * @throws InvalidType
     */
    public static function getAsymmetricConfig(
        string $ciphertext,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): Config {
        return Config::getConfig(substr(self::decode($ciphertext, $encoding), 0, 4));
    }

    /**
     * @throws InvalidType
     */
    private static function encode(string $raw, string|bool $encoding): string
    {
        $encoder = Halite::chooseEncoder($encoding);
        return $encoder ? (string) $encoder($raw) : $raw;
    }

    /**
     * @throws InvalidMessage
     * @throws InvalidType
     */
    private static function decode(string $encoded, string|bool $encoding): string
    {
        try {
            if ($encoding === false || $encoding === Halite::ENCODE_HEX) {
                // Strict padding enables native sodium decoding. Keep implicit padding for odd lengths.
                return Hex::decode($encoded, (strlen($encoded) & 1) === 0);
            }
            $decoder = Halite::chooseEncoder($encoding, true);
            return $decoder ? (string) $decoder($encoded) : $encoded;
        } catch (\RangeException $ex) {
            throw new InvalidMessage('Invalid character encoding', 0, $ex);
        }
    }
}
