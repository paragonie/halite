<?php
declare(strict_types=1);
namespace ParagonIE\Halite;

use ParagonIE\ConstantTime\{
    Binary,
    Hex
};
use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    InvalidKey,
    InvalidSalt,
    InvalidType
};
use ParagonIE\Halite\{
    Asymmetric\EncapsKey,
    Asymmetric\DecapsKey,
    Asymmetric\SignaturePublicKey,
    Asymmetric\SignatureSecretKey,
    Symmetric\AuthenticationKey,
    Symmetric\EncryptionKey
};
use ParagonIE\HiddenString\HiddenString;
use SodiumException;
use ParagonIE_Sodium_Compat as Sodium;
use Throwable;
use TypeError;
use const
    SODIUM_CRYPTO_AUTH_KEYBYTES,
    SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
    SODIUM_CRYPTO_PWHASH_SALTBYTES,
    SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
    SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE,
    SODIUM_CRYPTO_PWHASH_MEMLIMIT_SENSITIVE,
    SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
    SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE,
    SODIUM_CRYPTO_PWHASH_OPSLIMIT_SENSITIVE,
    SODIUM_CRYPTO_STREAM_KEYBYTES;
use function
    file_get_contents,
    file_put_contents,
    hash_equals,
    is_readable,
    random_bytes,
    sodium_crypto_generichash,
    sodium_crypto_pwhash;

/**
 * Class KeyFactory
 *
 * Class for generating specific key types
 *
 * This library makes heavy use of return-type declarations,
 * which are a PHP 7 only feature. Read more about them here:
 *
 * @ref https://www.php.net/manual/en/functions.returning-values.php#functions.returning-values.type-declaration
 *
 * @package ParagonIE\Halite
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/en-US/MPL/2.0/.
 */
final class KeyFactory
{
    // For key derivation security levels:
    const string INTERACTIVE = 'interactive';
    const string MODERATE = 'moderate';
    const string SENSITIVE = 'sensitive';

    /**
     * Generate an authentication key (symmetric-key cryptography)
     *
     * @return AuthenticationKey
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws \TypeError
     */
    public static function generateAuthenticationKey(): AuthenticationKey
    {
        // @codeCoverageIgnoreStart
        try {
            $secretKey = random_bytes(SODIUM_CRYPTO_AUTH_KEYBYTES);
        } catch (Throwable $ex) {
            throw new CannotPerformOperation($ex->getMessage());
        }
        // @codeCoverageIgnoreEnd
        return new AuthenticationKey(
            new HiddenString($secretKey)
        );
    }
    
    /**
     * Generate an encryption key (symmetric-key cryptography)
     *
     * @return EncryptionKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws TypeError
     */
    public static function generateEncryptionKey(): EncryptionKey
    {
        // @codeCoverageIgnoreStart
        try {
            $secretKey = random_bytes(SODIUM_CRYPTO_STREAM_KEYBYTES);
        } catch (Throwable $ex) {
            throw new CannotPerformOperation($ex->getMessage());
        }
        // @codeCoverageIgnoreEnd
        return new EncryptionKey(
            new HiddenString($secretKey)
        );
    }

    /**
     * Generate a key pair for public key encryption
     *
     * @return EncapsulationKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     */
    public static function generateEncapsulationKeyPair(): EncapsulationKeyPair
    {
        // Encryption keypair
        $kp = Sodium::crypto_kem_xwing_keypair();
        $secretKey = Sodium::crypto_kem_xwing_secretkey($kp);
        $publicKey = Sodium::crypto_kem_xwing_publickey($kp);
        
        // Let's wipe our $kp variable
        Util::memzero($kp);
        return new EncapsulationKeyPair(
            new DecapsKey(
                new HiddenString($secretKey),
                new HiddenString($publicKey)
            )
        );
    }
    
    /**
     * Generate a key pair for public key digital signatures
     *
     * @return SignatureKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function generateSignatureKeyPair(): SignatureKeyPair
    {
        // Encryption keypair
        $kp = Sodium::crypto_sign_mldsa44_keypair();
        $secretKey = Sodium::crypto_sign_mldsa44_secretkey($kp);
        $publicKey = Sodium::crypto_sign_mldsa44_publickey($kp);
        
        // Let's wipe our $kp variable
        Util::memzero($kp);
        return new SignatureKeyPair(
            new SignatureSecretKey(
                new HiddenString($secretKey),
                new HiddenString($publicKey)
            )
        );
    }

    /**
     * Derive an authentication key (symmetric) from a password and salt
     *
     * @param HiddenString $password
     * @param string $salt
     * @param string $level Security level for KDF
     * @param int $alg      Which Argon2 variant to use?
     *                      (You can safely use the default)
     *
     * @return AuthenticationKey
     *
     * @throws InvalidKey
     * @throws InvalidSalt
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function deriveAuthenticationKey(
        HiddenString $password,
        string $salt,
        string $level = self::INTERACTIVE,
        int $alg = SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    ): AuthenticationKey {
        $kdfLimits = self::getSecurityLevels($level, $alg);
        // VERSION 2+ (argon2)
        if (Binary::safeStrlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            // @codeCoverageIgnoreStart
            throw new InvalidSalt(
                'Expected ' . SODIUM_CRYPTO_PWHASH_SALTBYTES . ' bytes, got ' . Binary::safeStrlen($salt)
            );
            // @codeCoverageIgnoreEnd
        }
        $secretKey = sodium_crypto_pwhash(
            SODIUM_CRYPTO_AUTH_KEYBYTES,
            $password->getString(),
            $salt,
            $kdfLimits[0],
            $kdfLimits[1],
            $alg
        );
        return new AuthenticationKey(
            new HiddenString($secretKey)
        );
    }
    
    /**
     * Derive an encryption key (symmetric-key cryptography) from a password
     * and salt
     *
     * @param HiddenString $password
     * @param string $salt
     * @param string $level Security level for KDF
     * @param int $alg      Which Argon2 variant to use?
     *                      (You can safely use the default)
     * 
     * @return EncryptionKey
     *
     * @throws InvalidKey
     * @throws InvalidSalt
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function deriveEncryptionKey(
        HiddenString $password,
        string $salt,
        string $level = self::INTERACTIVE,
        int $alg = SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    ): EncryptionKey {
        $kdfLimits = self::getSecurityLevels($level, $alg);
        // VERSION 2+ (argon2)
        if (Binary::safeStrlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            // @codeCoverageIgnoreStart
            throw new InvalidSalt(
                'Expected ' . SODIUM_CRYPTO_PWHASH_SALTBYTES . ' bytes, got ' . Binary::safeStrlen($salt)
            );
            // @codeCoverageIgnoreEnd
        }
        $secretKey = sodium_crypto_pwhash(
            SODIUM_CRYPTO_STREAM_KEYBYTES,
            $password->getString(),
            $salt,
            $kdfLimits[0],
            $kdfLimits[1],
            $alg
        );
        return new EncryptionKey(
            new HiddenString($secretKey)
        );
    }

    /**
     * Derive a key pair for public key encryption from a password and salt
     *
     * @param HiddenString $password
     * @param string $salt
     * @param string $level Security level for KDF
     * @param int $alg      Which Argon2 variant to use?
     *                      (You can safely use the default)
     *
     * @return EncapsulationKeyPair
     *
     * @throws InvalidKey
     * @throws InvalidSalt
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function deriveEncapsulationKeyPair(
        HiddenString $password,
        string $salt,
        string $level = self::INTERACTIVE,
        int $alg = SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    ): EncapsulationKeyPair {
        $kdfLimits = self::getSecurityLevels($level, $alg);
        // VERSION 2+ (argon2)
        if (Binary::safeStrlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            // @codeCoverageIgnoreStart
            throw new InvalidSalt(
                'Expected ' . SODIUM_CRYPTO_PWHASH_SALTBYTES . ' bytes, got ' . Binary::safeStrlen($salt)
            );
            // @codeCoverageIgnoreEnd
        }
        // XWing encapsulation key pair
        $seed = sodium_crypto_pwhash(
            Sodium::CRYPTO_KEM_XWING_SEEDBYTES,
            Util::PAE('Halite|v6|XWing|Seed', $password->getString()),
            $salt,
            $kdfLimits[0],
            $kdfLimits[1],
            $alg
        );
        $keyPair = Sodium::crypto_kem_xwing_seed_keypair($seed);
        $secretKey = Sodium::crypto_kem_xwing_secretkey($keyPair);
        $publicKey = Sodium::crypto_kem_xwing_publickey($keyPair);
        
        // Let's wipe our $kp variable
        Util::memzero($keyPair);
        return new EncapsulationKeyPair(
            new DecapsKey(
                new HiddenString($secretKey),
                new HiddenString($publicKey)
            )
        );
    }
    
    /**
     * Derive a key pair for public key signatures from a password and salt
     * 
     * @param HiddenString $password
     * @param string $salt
     * @param string $level Security level for KDF
     * @param int $alg      Which Argon2 variant to use?
     *                      (You can safely use the default)
     *
     * @return SignatureKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws InvalidSalt
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function deriveSignatureKeyPair(
        HiddenString $password,
        string $salt,
        string $level = self::INTERACTIVE,
        int $alg = SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    ): SignatureKeyPair {
        $kdfLimits = self::getSecurityLevels($level, $alg);
        // VERSION 2+ (argon2)
        if (Binary::safeStrlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            // @codeCoverageIgnoreStart
            throw new InvalidSalt(
                'Expected ' . SODIUM_CRYPTO_PWHASH_SALTBYTES . ' bytes, got ' . Binary::safeStrlen($salt)
            );
            // @codeCoverageIgnoreEnd
        }
        // Digital signature keypair
        $seed = sodium_crypto_pwhash(
            Sodium::CRYPTO_SIGN_MLDSA44_SEEDBYTES,
            Util::PAE('Halite|v6|ML-DSA-44|Seed', $password->getString()),
            $salt,
            $kdfLimits[0],
            $kdfLimits[1],
            $alg
        );
        $keyPair = Sodium::crypto_sign_mldsa44_seed_keypair($seed);
        $secretKey = Sodium::crypto_sign_mldsa44_secretkey($keyPair);
        $publicKey = Sodium::crypto_sign_mldsa44_publickey($keyPair);
        
        // Let's wipe our $kp variable
        Util::memzero($keyPair);
        return new SignatureKeyPair(
            new SignatureSecretKey(
                new HiddenString($secretKey),
                new HiddenString($publicKey)
            )
        );
    }

    /**
     * Returns a 2D array [OPSLIMIT, MEMLIMIT] for the appropriate security level.
     *
     * @param string $level
     * @param int $alg
     *
     * @return int[]
     *
     * @throws InvalidType
     * @codeCoverageIgnore
     */
    public static function getSecurityLevels(
        string $level = self::INTERACTIVE,
        int $alg = SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    ): array {
        switch ($level) {
            case self::INTERACTIVE:
                if ($alg === SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13) {
                    // legacy opslimit and memlimit
                    return [4, 33554432];
                }
                return [
                    SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
                    SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE
                ];
            case self::MODERATE:
                if ($alg === SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13) {
                    // legacy opslimit and memlimit
                    return [6, 134217728];
                }
                return [
                    SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE,
                    SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE
                ];
            case self::SENSITIVE:
                if ($alg === SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13) {
                    // legacy opslimit and memlimit
                    return [8, 536870912];
                }
                return [
                    SODIUM_CRYPTO_PWHASH_OPSLIMIT_SENSITIVE,
                    SODIUM_CRYPTO_PWHASH_MEMLIMIT_SENSITIVE
                ];
            default:
                throw new InvalidType(
                    'Invalid security level for Argon2i'
                );
        }
    }

    /**
     * Load a symmetric authentication key from a string
     *
     * @param HiddenString $keyData
     *
     * @return AuthenticationKey
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importAuthenticationKey(HiddenString $keyData): AuthenticationKey
    {
        return new AuthenticationKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    1
                )
            )
        );
    }

    /**
     * Load a symmetric encryption key from a string
     *
     * @param HiddenString $keyData
     *
     * @return EncryptionKey
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importEncryptionKey(HiddenString $keyData): EncryptionKey
    {
        return new EncryptionKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    2
                )
            )
        );
    }

    /**
     * Load, specifically, an encryption public key from a string
     *
     * @param HiddenString $keyData
     *
     * @return EncapsKey
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importEncapsKey(HiddenString $keyData): EncapsKey
    {
        return new EncapsKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    3
                )
            )
        );
    }

    /**
     * Load, specifically, an encryption secret key from a string
     *
     * @param HiddenString $keyData
     *
     * @return DecapsKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     */
    public static function importDecapsKey(HiddenString $keyData): DecapsKey
    {
        return new DecapsKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    4
                )
            )
        );
    }

    /**
     * Load, specifically, a signature public key from a string
     *
     * @param HiddenString $keyData
     *
     * @return SignaturePublicKey
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importSignaturePublicKey(HiddenString $keyData): SignaturePublicKey
    {
        return new SignaturePublicKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    5
                )
            )
        );
    }

    /**
     * Load, specifically, a signature secret key from a string
     *
     * @param HiddenString $keyData
     *
     * @return SignatureSecretKey
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importSignatureSecretKey(HiddenString $keyData): SignatureSecretKey
    {
        return new SignatureSecretKey(
            new HiddenString(
                self::getKeyDataFromString(
                    Hex::decode($keyData->getString()),
                    6
                )
            )
        );
    }

    /**
     * Load an asymmetric encryption key pair from a string
     *
     * @param HiddenString $keyData
     *
     * @return EncapsulationKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     */
    public static function importEncapsulationKeyPair(HiddenString $keyData): EncapsulationKeyPair
    {
        return new EncapsulationKeyPair(
            new DecapsKey(
                new HiddenString(
                    self::getKeyDataFromString(
                        Hex::decode($keyData->getString()
                        ),
                        4
                    )
                )
            )
        );
    }

    /**
     * Load an asymmetric signature key pair from a string
     *
     * @param HiddenString $keyData
     * @return SignatureKeyPair
     *
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     */
    public static function importSignatureKeyPair(HiddenString $keyData): SignatureKeyPair
    {
        return new SignatureKeyPair(
            new SignatureSecretKey(
                new HiddenString(
                    self::getKeyDataFromString(
                        Hex::decode($keyData->getString()),
                        6
                    )
                )
            )
        );
    }
    
    /**
     * Load a symmetric authentication key from a file
     * 
     * @param string $filePath
     *
     * @return AuthenticationKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadAuthenticationKey(string $filePath): AuthenticationKey
    {
        return new AuthenticationKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    1
                )
            )
        );
    }
    
    /**
     * Load a symmetric encryption key from a file
     * 
     * @param string $filePath
     *
     * @return EncryptionKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadEncryptionKey(string $filePath): EncryptionKey
    {
        return new EncryptionKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    2
                )
            )
        );
    }
    
    /**
     * Load, specifically, an encryption public key from a file
     * 
     * @param string $filePath
     *
     * @return EncapsKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadEncapsKey(string $filePath): EncapsKey
    {
        return new EncapsKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    3
                )
            )
        );
    }
    
    /**
     * Load, specifically, an encryption public key from a file
     * 
     * @param string $filePath
     *
     * @return DecapsKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadDecapsKey(string $filePath): DecapsKey
    {
        return new DecapsKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    4
                )
            )
        );
    }
    
    /**
     * Load, specifically, a signature public key from a file
     * 
     * @param string $filePath
     *
     * @return SignaturePublicKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadSignaturePublicKey(string $filePath): SignaturePublicKey
    {
        return new SignaturePublicKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    5
                )
            )
        );
    }
    
    /**
     * Load, specifically, a signature secret key from a file
     * 
     * @param string $filePath
     *
     * @return SignatureSecretKey
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadSignatureSecretKey(string $filePath): SignatureSecretKey
    {
        return new SignatureSecretKey(
            new HiddenString(
                self::getKeyDataFromString(
                    self::readKeyFile($filePath),
                    6
                )
            )
        );
    }

    /**
     * Load an asymmetric encryption key pair from a file
     *
     * @param string $filePath
     *
     * @return EncapsulationKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadEncapsulationKeyPair(string $filePath): EncapsulationKeyPair
    {
        return new EncapsulationKeyPair(
            new DecapsKey(
                new HiddenString(
                    self::getKeyDataFromString(
                        self::readKeyFile($filePath),
                        4
                    )
                )
            )
        );
    }
    
    /**
     * Load an asymmetric signature key pair from a file
     * 
     * @param string $filePath
     *
     * @return SignatureKeyPair
     *
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     * @throws TypeError
     * @codeCoverageIgnore
     */
    public static function loadSignatureKeyPair(string $filePath): SignatureKeyPair
    {
        return new SignatureKeyPair(
            new SignatureSecretKey(
                new HiddenString(
                    self::getKeyDataFromString(
                        self::readKeyFile($filePath),
                        6
                    )
                )
            )
        );
    }

    /**
     * Export a cryptography key to a string (with a checksum)
     *
     * @param Key|KeyPair $key
     *
     * @return HiddenString
     *
     * @throws InvalidKey
     * @throws SodiumException
     */
    public static function export(Key|KeyPair $key): HiddenString
    {
        if ($key instanceof KeyPair) {
            $key = $key->getSecretKey();
        }
        $type = match (true) {
            $key instanceof AuthenticationKey => 1,
            $key instanceof EncryptionKey => 2,
            $key instanceof EncapsKey => 3,
            $key instanceof DecapsKey => 4,
            $key instanceof SignaturePublicKey => 5,
            $key instanceof SignatureSecretKey => 6,
            default => throw new InvalidKey('Unsupported key type')
        };
        $body = Halite::HALITE_VERSION_KEYS . chr($type) . $key->getRawKeyMaterial();
        return new HiddenString(Hex::encode($body . sodium_crypto_generichash($body, '', 64)));
    }

    /**
     * Save a key to a file
     *
     * @param Key|KeyPair $key
     * @param string $filename
     *
     * @return bool
     *
     * @throws CannotPerformOperation
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function save(Key|KeyPair $key, string $filename = ''): bool
    {
        if ($filename === '') {
            return false;
        }
        $encoded = self::export($key)->getString();
        return file_put_contents($filename, $encoded) === strlen($encoded);
    }
    
    /**
     * Read a key from a file, verify its checksum
     * 
     * @param string $filePath
     *
     * @return string
     *
     * @throws CannotPerformOperation
     * @throws TypeError
     */
    private static function readKeyFile(string $filePath): string
    {
        if (!is_readable($filePath)) {
            throw new CannotPerformOperation('Cannot read keyfile: ' . $filePath);
        }
        $data = file_get_contents($filePath);
        if ($data === false) {
            throw new CannotPerformOperation('Cannot read keyfile: ' . $filePath);
        }
        return Hex::decode($data);
    }

    /**
     * Take a stored key string, get the derived key (after verifying the
     * checksum)
     *
     * @param string $data
     * @param int|null $expectedType
     * @return string
     *
     * @throws InvalidKey
     * @throws SodiumException
     */
    public static function getKeyDataFromString(string $data, ?int $expectedType = null): string
    {
        if (strlen($data) < 68) {
            throw new InvalidKey('Truncated key export');
        }
        $version = substr($data, 0, 4);
        $body = substr($data, 0, -64);
        if (!hash_equals(sodium_crypto_generichash($body, '', 64), substr($data, -64))) {
            throw new InvalidKey('Checksum validation fail');
        }
        if ($version === Halite::HALITE_VERSION_KEYS) {
            $type = ord($data[4]);
            $lengths = [1 => 32, 2 => 32, 3 => 1216, 4 => 32, 5 => 1312, 6 => 3872];
            if (!isset($lengths[$type]) || strlen($body) !== 5 + $lengths[$type] ||
                ($expectedType !== null && $expectedType !== $type)) {
                throw new InvalidKey('Incorrect key type or length');
            }
            return substr($body, 5);
        }
        $validHeaders = [
            "\x31\x40\x03\x00",
            "\x31\x40\x04\x00",
            "\x31\x40\x05\x00",
            "\x31\x40\x05\x01"
        ];

        // Legacy exports have no role tag. Only raw reads and symmetric importers can use them:
        if (($expectedType === null || $expectedType === 1 || $expectedType === 2) &&
            in_array($version, $validHeaders, true) &&
            strlen($body) === 36) {
            return substr($body, 4);
        }
        throw new InvalidKey('Unsupported key version');
    }
}
