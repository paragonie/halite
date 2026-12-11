<?php
declare(strict_types=1);
namespace ParagonIE\Halite;

use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    FileAccessDenied,
    FileError,
    FileModified,
    InvalidDigestLength,
    InvalidKey,
    InvalidMessage,
    InvalidSignature,
    InvalidType
};
use ParagonIE\Halite\{
    Asymmetric\EncapsKey,
    Asymmetric\DecapsKey,
    Asymmetric\SignaturePublicKey,
    Asymmetric\SignatureSecretKey,
    Contract\StreamInterface,
    Stream\MutableFile,
    Stream\ReadOnlyFile,
    Symmetric\AuthenticationKey,
    Symmetric\Config as SymmetricConfig,
    Symmetric\EncryptionKey
};
use ParagonIE\ConstantTime\Binary;
use ParagonIE\HiddenString\HiddenString;
use Exception;
use Error;
use Throwable;
use TypeError;
use SodiumException;
use ParagonIE_Sodium_Compat as Sodium;
use const
    SODIUM_CRYPTO_GENERICHASH_BYTES_MAX,
    SODIUM_CRYPTO_STREAM_NONCEBYTES;
use function
    array_shift,
    hash_equals,
    is_string,
    pack,
    random_bytes,
    sodium_crypto_generichash_init,
    sodium_crypto_generichash_update,
    sodium_crypto_generichash_final,
    sodium_increment;

/**
 * Class File
 *
 * Cryptography operations for the filesystem.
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
final class File
{
    /**
     * Don't allow this to be instantiated.
     *
     * @throws Error
     * @codeCoverageIgnore
     */
    private function __construct()
    {
        throw new Error('Do not instantiate');
    }

    /**
     * Calculate the BLAKE2b-512 checksum of a file. This method doesn't load
     * the entire file into memory. You may optionally supply a key to use in
     * the BLAKE2b hash.
     *
     * @param string|ReadOnlyFile $filePath
     * @param ?Key $key (optional; expects SignaturePublicKey or
     *                  AuthenticationKey)
     * @param bool|string $encoding Which encoding scheme to use for the checksum?
     * @return string         The checksum
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function checksum(
        string|ReadOnlyFile $filePath,
        ?Key $key = null,
        bool|string $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        if ($filePath instanceof ReadOnlyFile) {
            $pos = $filePath->getPos();
            $filePath->reset(0);
            $checksum = self::checksumData(
                $filePath,
                $key,
                $encoding
            );
            $filePath->reset($pos);
            return $checksum;
        }

        $readOnly = new ReadOnlyFile($filePath);
        try {
            return self::checksumData(
                $readOnly,
                $key,
                $encoding
            );
        } finally {
            $readOnly->close();
        }
    }

    /**
     * @param string|ReadOnlyFile $input
     * @param string|MutableFile $output
     * @param EncapsKey $recipientPK
     * @param SignatureSecretKey $senderSK
     * @param string|null $aad
     * @return int
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function asymmetricEncrypt(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        EncapsKey $recipientPK,
        #[\SensitiveParameter] SignatureSecretKey $senderSK,
        ?string $aad = null
    ): int {
        $temporary = self::temporaryFile();
        try {
            $readOnly = $input instanceof ReadOnlyFile ? $input : new ReadOnlyFile($input);
            $start = $readOnly->getPos();
            $initialHash = $readOnly->getHash();
            $digest = self::checksumData($readOnly, $senderSK->derivePublicKey(), true);
            $signature = Sodium::crypto_sign_mldsa44_detached(
                Util::PAE('Halite|v6|AuthenticatedFile', $recipientPK->getRawKeyMaterial(), $aad ?? '', $digest),
                $senderSK->getExpandedSecretKey()->getString()
            );
            $readOnly->reset($start);
            $staging = new MutableFile($temporary);
            $staging->writeBytes($signature);
            while ($readOnly->getPos() < $readOnly->getSize()) {
                min(1048576, $readOnly->remainingBytes())
                    |> $readOnly->readBytes(...)
                    |> $staging->writeBytes(...);
            }
            if (!hash_equals($initialHash, $readOnly->getHash())) {
                throw new FileModified('Input changed while signing');
            }
            $staging->close();
            return self::seal($temporary, $output, $recipientPK, $aad);
        } finally {
            if (isset($staging)) { $staging->close(); }
            if (isset($readOnly)) { $readOnly->close(); }
            unlink($temporary);
        }
    }

    /**
     * @param string|ReadOnlyFile $input
     * @param string|MutableFile $output
     * @param DecapsKey $recipientSK
     * @param SignaturePublicKey $senderPK
     * @param string|null $aad
     * @return bool
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function asymmetricDecrypt(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        #[\SensitiveParameter] DecapsKey $recipientSK,
        SignaturePublicKey $senderPK,
        ?string $aad = null
    ): bool {
        $temporary = self::temporaryFile();
        try {
            self::unseal($input, $temporary, $recipientSK, $aad);
            $readOnly = new ReadOnlyFile($temporary);
            if ($readOnly->remainingBytes() < Sodium::CRYPTO_SIGN_MLDSA44_BYTES) {
                throw new InvalidSignature('Missing file signature');
            }
            $signature = $readOnly->readBytes(Sodium::CRYPTO_SIGN_MLDSA44_BYTES);
            $digest = self::checksumData($readOnly, $senderPK, true);
            if (!Sodium::crypto_sign_mldsa44_verify_detached(
                $signature,
                Util::PAE(
                    'Halite|v6|AuthenticatedFile',
                    $recipientSK->derivePublicKey()->getRawKeyMaterial(),
                        $aad ?? '',
                    $digest
                ),
                $senderPK->getRawKeyMaterial()
            )) {
                throw new InvalidSignature('Invalid sender signature');
            }
            $readOnly->reset(Sodium::CRYPTO_SIGN_MLDSA44_BYTES);
            $mutable = $output instanceof MutableFile ? $output : new MutableFile($output);
            while ($readOnly->getPos() < $readOnly->getSize()) {
                min(1048576, $readOnly->remainingBytes())
                    |> $readOnly->readBytes(...)
                    |> $mutable->writeBytes(...);
            }
            return true;
        } finally {
            if (isset($readOnly)) { $readOnly->close(); }
            if (isset($mutable)) { $mutable->close(); }
            unlink($temporary);
        }
    }

    /**
     * @throws CannotPerformOperation
     */
    private static function temporaryFile(): string
    {
        $path = tempnam(sys_get_temp_dir(), 'halite-v6-');
        if ($path === false) {
            throw new CannotPerformOperation('Cannot create temporary file');
        }
        if (!chmod($path, 0600)) {
            unlink($path);
            throw new CannotPerformOperation('Cannot secure temporary file');
        }
        return $path;
    }

    /**
     * Encrypt a file using symmetric authenticated encryption.
     *
     * @param string|ReadOnlyFile $input Input file
     * @param string|MutableFile $output Output file
     * @param EncryptionKey $key         Symmetric encryption key
     * @param string|null $aad           Additional authenticated data
     * @return int                       Number of bytes written
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function encrypt(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        EncryptionKey $key,
        ?string $aad = null
    ): int {
        try {
            if ($input instanceof ReadOnlyFile) {
                $readOnly = $input;
            } else {
                $readOnly = new ReadOnlyFile($input);
            }
            if ($output instanceof MutableFile) {
                $mutable = $output;
            } else {
                $mutable = new MutableFile($output);
            }
            return self::encryptData(
                $readOnly,
                $mutable,
                $key,
                $aad
            );
        } finally {
            if (isset($readOnly)) {
                $readOnly->close();
            }
            if (isset($mutable)) {
                $mutable->close();
            }
        }
    }

    /**
     * Decrypt a file using symmetric-key authenticated encryption.
     *
     * @param string|ReadOnlyFile $input Input file
     * @param string|MutableFile $output Output file
     * @param EncryptionKey $key         Symmetric encryption key
     * @param string|null $aad           Additional authenticated data
     * @return bool                      TRUE if successful
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function decrypt(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        EncryptionKey $key,
        ?string $aad = null
    ): bool {
        try {
            if ($input instanceof ReadOnlyFile) {
                $readOnly = $input;
            } else {
                $readOnly = new ReadOnlyFile($input);
            }
            if ($output instanceof MutableFile) {
                $mutable = $output;
            } else {
                $mutable = new MutableFile($output);
            }
            return self::decryptData(
                $readOnly,
                $mutable,
                $key,
                $aad
            );
        } finally {
            if (isset($readOnly)) {
                $readOnly->close();
            }
            if (isset($mutable)) {
                $mutable->close();
            }
        }
    }

    /**
     * Encrypt a file using anonymous public-key encryption (with ciphertext
     * authentication).
     *
     * @param string|ReadOnlyFile $input     Input file
     * @param string|MutableFile $output     Output file
     * @param EncapsKey $publicKey Recipient's encryption public key
     * @param string|null $aad               Additional authenticated data
     * @return int
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public static function seal(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        EncapsKey $publicKey,
        ?string $aad = null
    ): int {
        try {
            if ($input instanceof ReadOnlyFile) {
                $readOnly = $input;
            } else {
                $readOnly = new ReadOnlyFile($input);
            }
            if ($output instanceof MutableFile) {
                $mutable = $output;
            } else {
                $mutable = new MutableFile($output);
            }
            return self::sealData(
                $readOnly,
                $mutable,
                $publicKey,
                $aad
            );
        } finally {
            if (isset($readOnly)) {
                $readOnly->close();
            }
            if (isset($mutable)) {
                $mutable->close();
            }
        }
    }

    /**
     * Decrypt a file using anonymous public-key encryption. Ciphertext
     * integrity is still assured thanks to the Encrypt-then-MAC construction.
     *
     * @param string|ReadOnlyFile $input  Input file
     * @param string|MutableFile $output  Output file
     * @param DecapsKey $secretKey        Recipient's encryption secret key
     * @param string|null $aad            Additional authenticated data
     * @return bool                       TRUE on success
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function unseal(
        string|ReadOnlyFile $input,
        string|MutableFile $output,
        DecapsKey $secretKey,
        ?string $aad = null
    ): bool {
        try {
            if ($input instanceof ReadOnlyFile) {
                $readOnly = $input;
            } else {
                $readOnly = new ReadOnlyFile($input);
            }
            if ($output instanceof MutableFile) {
                $mutable = $output;
            } else {
                $mutable = new MutableFile($output);
            }
            return self::unsealData(
                $readOnly,
                $mutable,
                $secretKey,
                $aad
            );
        } finally {
            if (isset($readOnly)) {
                $readOnly->close();
            }
            if (isset($mutable)) {
                $mutable->close();
            }
        }
    }

    /**
     * Calculate an ML-DSA-44 signature of a domain-separated file digest.
     * The public key is included as a framed hash prefix, not as a BLAKE2b key.
     *
     * @param string|ReadOnlyFile $filename File name or ReadOnlyFile object
     * @param SignatureSecretKey $secretKey Secret key for digital signatures
     * @param string|bool $encoding         Which encoding scheme to use for the signature?
     * @return string                       Detached signature for the file
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public static function sign(
        string|ReadOnlyFile $filename,
        SignatureSecretKey $secretKey,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        if ($filename instanceof ReadOnlyFile) {
            $pos = $filename->getPos();
            $filename->reset(0);
            $signature = self::signData(
                $filename,
                $secretKey,
                $encoding
            );
            $filename->reset($pos);
            return $signature;
        } else {
            $readOnly = new ReadOnlyFile($filename);
            try {
                return self::signData(
                    $readOnly,
                    $secretKey,
                    $encoding
                );
            } finally {
                $readOnly->close();
            }
        }
    }

    /**
     * Verify a digital signature for a file.
     *
     * @param string|ReadOnlyFile $filename File name or ReadOnlyFile object
     * @param SignaturePublicKey $publicKey Other party's signature public key
     * @param string $signature             The signature we received
     * @param string|bool $encoding         Which encoding scheme to use for the signature?
     *
     * @return bool
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public static function verify(
        string|ReadOnlyFile $filename,
        SignaturePublicKey $publicKey,
        string $signature,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): bool {
        if ($filename instanceof ReadOnlyFile) {
            $pos = $filename->getPos();
            $filename->reset(0);
            $verified = self::verifyData(
                $filename,
                $publicKey,
                $signature,
                $encoding
            );
            $filename->reset($pos);
            return $verified;
        } else {
            $readOnly = new ReadOnlyFile($filename);
            try {
                return self::verifyData(
                    $readOnly,
                    $publicKey,
                    $signature,
                    $encoding
                );
            } finally {
                $readOnly->close();
            }
        }
    }

    /**
     * Calculate the BLAKE2b checksum of the contents of a file
     *
     * @param StreamInterface $fileStream
     * @param ?Key $key
     * @param string|bool $encoding Which encoding scheme to use for the checksum?
     *
     * @return string
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws TypeError
     * @throws SodiumException
     */
    protected static function checksumData(
        StreamInterface $fileStream,
        ?Key $key = null,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        $config = self::getConfig(
            Halite::HALITE_VERSION_FILE,
            'checksum'
        );

        // 1. Initialize the hash context
        if ($key instanceof AuthenticationKey) {
            // AuthenticationKey is for HMAC, but we can use it for keyed hashes too
            $state = sodium_crypto_generichash_init(
                $key->getRawKeyMaterial(),
                (int) $config->HASH_LEN
            );
        } elseif($config->CHECKSUM_PUBKEY && ($key instanceof SignaturePublicKey)) {
            // In version 2, we use the public key as a hash key
            $state = sodium_crypto_generichash_init('', (int) $config->HASH_LEN);
            sodium_crypto_generichash_update(
                $state,
                Util::PAE('Halite|v6|FileDigest', $key->getRawKeyMaterial())
            );
        // @codeCoverageIgnoreStart
        } elseif (isset($key)) {
        // @codeCoverageIgnoreEnd
            throw new InvalidKey(
                'Argument 2: Expected an instance of AuthenticationKey or SignaturePublicKey'
            );
        } else {
            $state = sodium_crypto_generichash_init(
                '',
                (int) $config->HASH_LEN
            );
        }

        // 2. Calculate the hash
        $size = $fileStream->getSize();
        while ($fileStream->remainingBytes() > 0) {
            // Don't go past the file size even if $config->BUFFER is not an even multiple of it:
            if (($fileStream->getPos() + (int) $config->BUFFER) > $size) {
                $amount_to_read = ($size - $fileStream->getPos());
            } else {
                // @codeCoverageIgnoreStart
                $amount_to_read = (int) $config->BUFFER;
                // @codeCoverageIgnoreEnd
            }
            $read = $fileStream->readBytes($amount_to_read);
            sodium_crypto_generichash_update($state, $read);
        }

        // 3. Do we want a raw checksum?
        $encoder = Halite::chooseEncoder($encoding);
        if ($encoder) {
            return (string) $encoder(
                sodium_crypto_generichash_final(
                    // @codeCoverageIgnoreStart
                    $state,
                    // @codeCoverageIgnoreEnd
                    (int) $config->HASH_LEN
                )
            );
        }
        return (string) sodium_crypto_generichash_final(
            // @codeCoverageIgnoreStart
            $state,
            // @codeCoverageIgnoreEnd
            (int) $config->HASH_LEN
        );
    }

    /**
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param EncryptionKey $key
     * @param string|null $aad    Additional authenticated data
     *
     * @return int
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws TypeError
     * @throws SodiumException
     */
    protected static function encryptData(
        ReadOnlyFile $input,
        MutableFile $output,
        EncryptionKey $key,
        ?string $aad = null
    ): int {
        /** @var SymmetricConfig $config */
        $config = self::getConfig(Halite::HALITE_VERSION_FILE, 'encrypt');
        $aad ??= '';

        // Generate a nonce and HKDF salt
        // @codeCoverageIgnoreStart
        try {
            $firstNonce = random_bytes((int) $config->NONCE_BYTES);
            $hkdfSalt = random_bytes((int) $config->HKDF_SALT_LEN);
        } catch (Throwable $ex) {
            throw new CannotPerformOperation($ex->getMessage());
        }
        // @codeCoverageIgnoreEnd

        // Let's split our key
        list ($encKey, $authKey) = Util::splitKeys($key, $hkdfSalt, $config);

        // Write the header
        $output->writeBytes(
            Halite::HALITE_VERSION_FILE,
            Halite::VERSION_TAG_LEN
        );
        $output->writeBytes(
            $firstNonce,
            SODIUM_CRYPTO_STREAM_NONCEBYTES
        );
        $output->writeBytes(
            $hkdfSalt,
            (int) $config->HKDF_SALT_LEN
        );

        // VERSION 2+ uses BMAC
        $mac = sodium_crypto_generichash_init($authKey, (int) $config->MAC_SIZE);
        // Number of pieces that go into MAC (header, first nonce, salt, ciphertext) -> 4
        if ($config->USE_PAE) {
            // Number of pieces:
            sodium_crypto_generichash_update($mac, pack('P', 5));

            // Length followed by piece:
            sodium_crypto_generichash_update($mac, pack('P', Halite::VERSION_TAG_LEN));
            sodium_crypto_generichash_update($mac, Halite::HALITE_VERSION_FILE);
            sodium_crypto_generichash_update($mac, pack('P', SODIUM_CRYPTO_STREAM_NONCEBYTES));
            sodium_crypto_generichash_update($mac, $firstNonce);
            sodium_crypto_generichash_update($mac, pack('P', $config->HKDF_SALT_LEN));
            sodium_crypto_generichash_update($mac, $hkdfSalt);
            sodium_crypto_generichash_update($mac, pack('P', Binary::safeStrlen($aad)));
            sodium_crypto_generichash_update($mac, $aad);
            sodium_crypto_generichash_update($mac, pack('P', $input->remainingBytes()));
        } else {
            // Legacy version: No PAE
            sodium_crypto_generichash_update($mac, Halite::HALITE_VERSION_FILE);
            sodium_crypto_generichash_update($mac, $firstNonce);
            sodium_crypto_generichash_update($mac, $hkdfSalt);
        }
        if (!is_string($mac)) {
            throw new CannotPerformOperation('Internal error with BLAKE2b implementation');
        }

        Util::memzero($authKey);
        Util::memzero($hkdfSalt);

        return self::streamEncrypt(
            $input,
            $output,
            new EncryptionKey(
                new HiddenString($encKey)
            ),
            $firstNonce,
            (string) $mac,
            $config
        );
    }

    /**
     * Decrypt the contents of a file.
     *
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param EncryptionKey $key
     * @param string|null $aad    Additional authenticated data
     * @return bool
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    protected static function decryptData(
        ReadOnlyFile $input,
        MutableFile $output,
        EncryptionKey $key,
        ?string $aad = null
    ): bool {
        // Rewind
        $input->reset(0);

        // Make sure it's large enough to even read a version tag
        if ($input->getSize() < Halite::VERSION_TAG_LEN) {
            throw new InvalidMessage(
                "Input file is too small to have been encrypted by Halite."
            );
        }
        // Parse the header, ensuring we get 4 bytes
        $header = $input->readBytes(Halite::VERSION_TAG_LEN);

        // Load the config
        /** @var SymmetricConfig $config */
        $config = self::getConfig($header, 'encrypt');
        if ($header === Halite::HALITE_VERSION_FILE) {
            $aad ??= '';
        }

        // Is this shorter than an encrypted empty string?
        if ($input->getSize() < $config->SHORTEST_CIPHERTEXT_LENGTH) {
            throw new InvalidMessage(
                "Input file is too small to have been encrypted by Halite."
            );
        }

        // Let's grab the first nonce and salt
        $firstNonce = $input->readBytes((int) $config->NONCE_BYTES);
        $hkdfSalt = $input->readBytes((int) $config->HKDF_SALT_LEN);

        // Split our keys, begin the HMAC instance
        list ($encKey, $authKey) = Util::splitKeys($key, $hkdfSalt, $config);

        // VERSION 2+ uses BMAC
        $mac = sodium_crypto_generichash_init($authKey, (int) $config->MAC_SIZE);
        if ($config->USE_PAE) {
            // Number of pieces:
            sodium_crypto_generichash_update($mac, pack('P', is_null($aad) ? 4 : 5));

            // Length followed by piece:
            sodium_crypto_generichash_update($mac, pack('P', Halite::VERSION_TAG_LEN));
            sodium_crypto_generichash_update($mac, $header);
            sodium_crypto_generichash_update($mac, pack('P', SODIUM_CRYPTO_STREAM_NONCEBYTES));
            sodium_crypto_generichash_update($mac, $firstNonce);
            sodium_crypto_generichash_update($mac, pack('P', $config->HKDF_SALT_LEN));
            sodium_crypto_generichash_update($mac, $hkdfSalt);

            if (!is_null($aad)) {
                sodium_crypto_generichash_update($mac, pack('P', Binary::safeStrlen($aad)));
                if ($config->HALITE_5_AAD_COMPAT) {
                    // Legacy AAD behavior, retained for reading old files:
                    trigger_error(
                        'Please re-encrypt this to ensure it is properly bound to AAD',
                        E_USER_WARNING
                    );
                    sodium_crypto_generichash_update($mac, pack('P', $aad));
                } else {
                    // correct and secure behavior:
                    sodium_crypto_generichash_update($mac, $aad);
                }
            }
            sodium_crypto_generichash_update(
                $mac,
                pack('P', $input->remainingBytes() - ((int) $config->MAC_SIZE))
            );
        } else {
            // Legacy version: No PAE
            sodium_crypto_generichash_update($mac, $header);
            sodium_crypto_generichash_update($mac, $firstNonce);
            sodium_crypto_generichash_update($mac, $hkdfSalt);
        }
        if (!is_string($mac)) {
            throw new CannotPerformOperation('Internal error with BLAKE2b implementation');
        }
        $old_macs = self::streamVerify($input, Util::safeStrcpy($mac), $config);

        Util::memzero($authKey);
        Util::memzero($hkdfSalt);

        $ret = self::streamDecrypt(
            $input,
            $output,
            new EncryptionKey(
                new HiddenString($encKey)
            ),
            (string) $firstNonce,
            (string) $mac,
            $config,
            $old_macs
        );

        Util::memzero($encKey);
        unset($encKey);
        unset($authKey);
        unset($firstNonce);
        unset($mac);
        unset($config);
        unset($old_macs);

        return $ret;
    }

    /**
     * Seal the contents of a file.
     *
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param EncapsKey $publicKey
     * @param ?string $aad
     * @return int
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws Exception
     * @throws TypeError
     */
    protected static function sealData(
        ReadOnlyFile $input,
        MutableFile $output,
        EncapsKey $publicKey,
        ?string $aad = null
    ): int {
        [$encapsulation, $shared] = Sodium::crypto_kem_xwing_enc($publicKey->getRawKeyMaterial());
        $config = self::getConfig(Halite::HALITE_VERSION_FILE, 'seal');
        $nonce = random_bytes(24);
        $salt = random_bytes(32);
        try {
            [$encKey, $authKey] = Util::splitKeys(new EncryptionKey(new HiddenString($shared)), $salt, $config);
            $header = Halite::HALITE_VERSION_FILE . $nonce . $salt . $encapsulation;
            $output->writeBytes($header);
            $mac = sodium_crypto_generichash_init($authKey, 64);
            // Six PAE pieces: five header/AAD pieces followed by streamed ciphertext.
            sodium_crypto_generichash_update(
                $mac,
                pack('P', 6) .
                    substr(Util::PAE(
                        Halite::HALITE_VERSION_FILE,
                        $nonce,
                        $salt,
                        $encapsulation,
                        $aad ?? ''
                    ), 8) .
                pack('P', $input->remainingBytes())
            );
            return self::streamEncrypt(
                $input,
                $output,
                new EncryptionKey(new HiddenString($encKey)),
                $nonce,
                $mac,
                $config
            );
        } finally {
            Util::memzero($shared);
            if (isset($encKey)) { Util::memzero($encKey); }
            if (isset($authKey)) { Util::memzero($authKey); }
        }
    }

    /**
     * Unseal the contents of a file.
     *
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param DecapsKey $secretKey
     * @param ?string $aad
     * @return bool
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     */
    protected static function unsealData(
        ReadOnlyFile $input,
        MutableFile $output,
        DecapsKey $secretKey,
        ?string $aad = null
    ): bool {
        $input->reset(0);
        if ($input->remainingBytes() < 4) {
            throw new InvalidMessage('Input file is too small to have been encrypted by Halite.');
        }
        $version = $input->readBytes(4);
        $config = self::getConfig($version, 'seal');
        if ($input->getSize() < $config->SHORTEST_CIPHERTEXT_LENGTH) {
            throw new InvalidMessage('Input file is too small to have been encrypted by Halite.');
        }
        $nonce = $input->readBytes(24);
        $salt = $input->readBytes(32);
        $encapsulation = $input->readBytes(Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES);
        try {
            $shared = Sodium::crypto_kem_xwing_dec($encapsulation, $secretKey->getRawKeyMaterial());
            [$encKey, $authKey] = Util::splitKeys(new EncryptionKey(new HiddenString($shared)), $salt, $config);
            $mac = sodium_crypto_generichash_init($authKey, 64);
            // Six PAE pieces: five header/AAD pieces followed by streamed ciphertext.
            sodium_crypto_generichash_update($mac,
                pack('P', 6) .
                    substr(
                        Util::PAE(
                            $version,
                            $nonce,
                            $salt,
                            $encapsulation,
                                $aad ?? ''
                        ),
                        8
                    ) .
                    pack('P', $input->remainingBytes() - 64)
            );
            $chunks = self::streamVerify($input, Util::safeStrcpy($mac), $config);
            return self::streamDecrypt(
                $input,
                $output,
                new EncryptionKey(new HiddenString($encKey)),
                $nonce,
                $mac,
                $config,
                $chunks
            );
        } catch (SodiumException $ex) {
            throw new InvalidMessage('Invalid encapsulated file', 0, $ex);
        } finally {
            if (isset($shared)) { Util::memzero($shared); }
            if (isset($encKey)) { Util::memzero($encKey); }
            if (isset($authKey)) { Util::memzero($authKey); }
        }
    }

    /**
     * Sign the contents of a file
     *
     * @param ReadOnlyFile $input
     * @param SignatureSecretKey $secretKey
     * @param string|bool $encoding Which encoding scheme to use for the signature?
     * @return string
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    protected static function signData(
        ReadOnlyFile $input,
        SignatureSecretKey $secretKey,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): string {
        $checksum = self::checksumData(
            $input,
            $secretKey->derivePublicKey(),
            true
        );
        $signature = Sodium::crypto_sign_mldsa44_detached(
            Util::PAE('Halite|v6|FileSignature', $checksum),
            $secretKey->getExpandedSecretKey()->getString()
        );
        $encoder = Halite::chooseEncoder($encoding);
        return $encoder ? (string) $encoder($signature) : $signature;
    }

    /**
     * Verify the contents of a file
     *
     * @param $input (file handle)
     * @param SignaturePublicKey $publicKey
     * @param string $signature
     * @param string|bool $encoding Which encoding scheme to use for the signature?
     *
     * @return bool
     *
     * @throws InvalidSignature
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    protected static function verifyData(
        ReadOnlyFile $input,
        SignaturePublicKey $publicKey,
        string $signature,
        string|bool $encoding = Halite::ENCODE_BASE64URLSAFE
    ): bool {
        $checksum = self::checksumData($input, $publicKey, true);
        $decoder = Halite::chooseEncoder($encoding, true);
        $raw = $decoder ? (string) $decoder($signature) : $signature;
        if (strlen($raw) !== Sodium::CRYPTO_SIGN_MLDSA44_BYTES) {
            throw new InvalidSignature('Invalid file signature length');
        }
        return Sodium::crypto_sign_mldsa44_verify_detached(
            $raw, Util::PAE('Halite|v6|FileSignature', $checksum), $publicKey->getRawKeyMaterial()
        );
    }

    /**
     * Get the configuration
     *
     * @param string $header
     * @param string $mode
     * @return Config
     * @throws InvalidMessage
     * @throws InvalidType
     */
    protected static function getConfig(
        string $header,
        string $mode = 'encrypt'
    ): Config {
        if (Util::chrToInt($header[0]) !== 49 || Util::chrToInt($header[1]) !== 65) {
            // @codeCoverageIgnoreStart
            throw new InvalidMessage(
                'Invalid version tag'
            );
            // @codeCoverageIgnoreEnd
        }
        $major = Util::chrToInt($header[2]);
        $minor = Util::chrToInt($header[3]);
        if ($mode === 'encrypt') {
            return new SymmetricConfig(
                self::getConfigEncrypt($major, $minor)
            );
        } elseif ($mode === 'seal') {
            return new SymmetricConfig(
                self::getConfigSeal($major, $minor)
            );
        } elseif ($mode === 'checksum') {
            return new SymmetricConfig(
                self::getConfigChecksum($major, $minor)
            );
        }
        // @codeCoverageIgnoreStart
        throw new InvalidType(
            'Invalid configuration mode'
        );
        // @codeCoverageIgnoreEnd
    }

    /**
     * Get the configuration for encrypt operations
     *
     * @param int $major
     * @param int $minor
     * @return array
     * @throws InvalidMessage
     */
    protected static function getConfigEncrypt(int $major, int $minor): array
    {
        if ($major === 6 && $minor === 0) {
            $config = self::getConfigEncrypt(5, 1);
            $config['USE_PAE'] = true;
            $config['MAC_SIZE'] = 64;
            $config['SHORTEST_CIPHERTEXT_LENGTH'] = 124;
            return $config;
        }
        if ($major === 5) {
            return [
                'SHORTEST_CIPHERTEXT_LENGTH' => 92,
                'BUFFER' => 1048576,
                'NONCE_BYTES' => SODIUM_CRYPTO_STREAM_NONCEBYTES,
                'HALITE_5_AAD_COMPAT' => ($minor < 1),
                'HKDF_SALT_LEN' => 32,
                'MAC_SIZE' => 32,
                'ENC_ALGO' => 'XChaCha20',
                'USE_PAE' => true,
                'HKDF_USE_INFO' => true,
                'HKDF_SBOX' => 'Halite|EncryptionKey',
                'HKDF_AUTH' => 'AuthenticationKeyFor_|Halite'
            ];
        } elseif ($major === 4) {
            return [
                'SHORTEST_CIPHERTEXT_LENGTH' => 92,
                'BUFFER' => 1048576,
                'NONCE_BYTES' => SODIUM_CRYPTO_STREAM_NONCEBYTES,
                'HALITE_5_AAD_COMPAT' => false,
                'HKDF_SALT_LEN' => 32,
                'MAC_SIZE' => 32,
                'ENC_ALGO' => 'XSalsa20',
                'USE_PAE' => false,
                'HKDF_USE_INFO' => false,
                'HKDF_SBOX' => 'Halite|EncryptionKey',
                'HKDF_AUTH' => 'AuthenticationKeyFor_|Halite'
            ];
        }
        // If we reach here, we've got an invalid version tag:
        // @codeCoverageIgnoreStart
        throw new InvalidMessage(
            'Invalid version tag'
        );
        // @codeCoverageIgnoreEnd
    }

    /**
     * Get the configuration for seal operations
     *
     * @param int $major
     * @param int $minor
     * @return array
     * @throws InvalidMessage
     */
    protected static function getConfigSeal(int $major, int $minor): array
    {
        if ($major !== 6 || $minor !== 0) {
            throw new InvalidMessage('Invalid version tag');
        }
        $config = self::getConfigEncrypt(6, 0);
        $config['PUBLICKEY_BYTES'] = Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES;
        $config['SHORTEST_CIPHERTEXT_LENGTH'] += Sodium::CRYPTO_KEM_XWING_CIPHERTEXTBYTES;
        return $config;
    }

    /**
     * Get the configuration for encrypt operations
     *
     * @param int $major
     * @param int $minor
     * @return array
     * @throws InvalidMessage
     */
    protected static function getConfigChecksum(int $major, int $minor): array
    {
        if ($major === 6 && $minor === 0) {
            return [
                'CHECKSUM_PUBKEY' => true,
                'BUFFER' => 1048576,
                'HASH_LEN' => 64,
                'HALITE_5_AAD_COMPAT' => false
            ];
        }
        if ($major === 5) {
            return [
                'CHECKSUM_PUBKEY' => true,
                'HALITE_5_AAD_COMPAT' => ($minor < 1),
                'BUFFER' => 1048576,
                'HASH_LEN' => SODIUM_CRYPTO_GENERICHASH_BYTES_MAX
            ];
        } elseif ($major === 3 || $major === 4) {
            return [
                'CHECKSUM_PUBKEY' => true,
                'HALITE_5_AAD_COMPAT' => false,
                'BUFFER' => 1048576,
                'HASH_LEN' => SODIUM_CRYPTO_GENERICHASH_BYTES_MAX
            ];
        }
        // @codeCoverageIgnoreStart
        throw new InvalidMessage(
            'Invalid version tag'
        );
        // @codeCoverageIgnoreEnd
    }

    /**
     * Stream encryption - Do not call directly
     *
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param EncryptionKey $encKey
     * @param string $nonce
     * @param string $mac (hash context for BLAKE2b)
     * @param Config $config
     *
     * @return int (number of bytes)
     *
     * @throws FileError
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     * @throws SodiumException
     * @throws TypeError
     */
    private static function streamEncrypt(
        ReadOnlyFile $input,
        MutableFile $output,
        EncryptionKey $encKey,
        string $nonce,
        string $mac,
        Config $config
    ): int {
        $initHash = $input->getHash();
        // Begin the streaming decryption
        $size = $input->getSize();
        $written = 0;
        while ($input->remainingBytes() > 0) {
            $read = $input->readBytes(
                ($input->getPos() + (int) $config->BUFFER) > $size
                    ? ($size - $input->getPos())
                    : (int) $config->BUFFER
            );

            if ($config->ENC_ALGO === 'XChaCha20') {
                $encrypted = sodium_crypto_stream_xchacha20_xor(
                    $read,
                    (string)$nonce,
                    $encKey->getRawKeyMaterial()
                );
            } else {
                $encrypted = sodium_crypto_stream_xor(
                    $read,
                    (string)$nonce,
                    $encKey->getRawKeyMaterial()
                );
            }
            sodium_crypto_generichash_update($mac, $encrypted);
            $written += $output->writeBytes($encrypted);
            sodium_increment($nonce);
        }
        if (is_string($nonce)) {
            Util::memzero($nonce);
        }

        // Check that our input file was not modified before we MAC it
        if (!hash_equals($input->getHash(), $initHash)) {
            // @codeCoverageIgnoreStart
            throw new FileModified(
                'Read-only file has been modified since it was opened for reading'
            );
            // @codeCoverageIgnoreEnd
        }
        $written += $output->writeBytes(
            sodium_crypto_generichash_final($mac, (int) $config->MAC_SIZE),
            (int) $config->MAC_SIZE
        );
        return $written;
    }

    /**
     * Stream decryption - Do not call directly
     *
     * @param ReadOnlyFile $input
     * @param MutableFile $output
     * @param EncryptionKey $encKey
     * @param string $nonce
     * @param string $mac (hash context for BLAKE2b)
     * @param Config $config
     * @param string[] &$chunk_macs
     *
     * @return bool
     *
     * @throws FileError
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     * @throws InvalidMessage
     * @throws TypeError
     * @throws SodiumException
     */
    private static function streamDecrypt(
        ReadOnlyFile $input,
        MutableFile $output,
        EncryptionKey $encKey,
        string $nonce,
        string $mac,
        Config $config,
        array &$chunk_macs
    ): bool {
        $start = $input->getPos();
        $cipher_end = $input->getSize() - (int) $config->MAC_SIZE;
        // Begin the streaming decryption
        $input->reset($start);

        while ($input->remainingBytes() > (int) $config->MAC_SIZE) {
            /**
             * Would a full BUFFER read put it past the end of the
             * ciphertext? If so, only return a portion of the file.
             */
            if (($input->getPos() + (int) $config->BUFFER) > $cipher_end) {
                $read = $input->readBytes(
                    $cipher_end - $input->getPos()
                );
            } else {
                // @codeCoverageIgnoreStart
                $read = $input->readBytes((int) $config->BUFFER);
                // @codeCoverageIgnoreEnd
            }

            // Version 2+ uses a keyed BLAKE2b hash instead of HMAC
            sodium_crypto_generichash_update($mac, $read);
            if (!is_string($mac)) {
                throw new CannotPerformOperation('Internal error with BLAKE2b implementation');
            }
            $calcMAC = Util::safeStrcpy($mac);
            $calc = sodium_crypto_generichash_final($calcMAC, (int) $config->MAC_SIZE);

            if (empty($chunk_macs)) {
                // @codeCoverageIgnoreStart
                // Someone attempted to add a chunk at the end.
                throw new InvalidMessage(
                    'Invalid message authentication code'
                );
                // @codeCoverageIgnoreEnd
            } else {
                $chunkMAC = array_shift($chunk_macs);
                if (!hash_equals($chunkMAC, $calc)) {
                    // This chunk was altered after the original MAC was verified
                    // @codeCoverageIgnoreStart
                    throw new InvalidMessage(
                        'Invalid message authentication code'
                    );
                    // @codeCoverageIgnoreEnd
                }
            }

            // This is where the decryption actually occurs:
            if ($config->ENC_ALGO === 'XChaCha20') {
                $decrypted = sodium_crypto_stream_xchacha20_xor(
                    $read,
                    (string)$nonce,
                    $encKey->getRawKeyMaterial()
                );
            } else {
                $decrypted = sodium_crypto_stream_xor(
                    $read,
                    (string)$nonce,
                    $encKey->getRawKeyMaterial()
                );
            }
            $output->writeBytes($decrypted);
            sodium_increment($nonce);
        }
        if (is_string($nonce)) {
            Util::memzero($nonce);
        }
        return true;
    }

    /**
     * Recalculate and verify the HMAC of the input file
     *
     * @param ReadOnlyFile $input  The file we are verifying
     * @param string $mac          (hash context)
     * @param Config $config       Version-specific settings
     *
     * @return string[]            Hashes of various chunks
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     * @throws InvalidMessage
     * @throws TypeError
     * @throws SodiumException
     */
    private static function streamVerify(
        ReadOnlyFile $input,
        string $mac,
        Config $config
    ): array {
        $start = $input->getPos();

        // Grab the stored MAC:
        $cipher_end = $input->getSize() - (int) $config->MAC_SIZE;
        $input->reset($cipher_end);
        $stored_mac = $input->readBytes((int) $config->MAC_SIZE);
        $input->reset($start);

        $chunkMACs = [];

        $break = false;
        while (!$break && $input->getPos() < $cipher_end) {
            /**
             * Would a full BUFFER read put it past the end of the
             * ciphertext? If so, only return a portion of the file.
             */
            if (($input->getPos() + (int) $config->BUFFER) >= $cipher_end) {
                $break = true;
                $read = $input->readBytes($cipher_end - $input->getPos());
            } else {
                // @codeCoverageIgnoreStart
                $read = $input->readBytes((int) $config->BUFFER);
                // @codeCoverageIgnoreEnd
            }

            /**
             * We're updating our HMAC and nothing else
             */
            sodium_crypto_generichash_update($mac, $read);
            if (!is_string($mac)) {
                throw new CannotPerformOperation('Internal error with BLAKE2b implementation');
            }
            // Copy the hash state then store the MAC of this chunk
            $chunkMAC = Util::safeStrcpy($mac);
            $chunkMACs []= sodium_crypto_generichash_final(
                // @codeCoverageIgnoreStart
                $chunkMAC,
                // @codeCoverageIgnoreEnd
                (int) $config->MAC_SIZE
            );
        }

        /**
         * We should now have enough data to generate an identical MAC
         */
        $finalHMAC = sodium_crypto_generichash_final(
            // @codeCoverageIgnoreStart
            $mac,
            // @codeCoverageIgnoreEnd
            (int) $config->MAC_SIZE
        );

        /**
         * Use hash_equals() to be timing-invariant
         */
        if (!hash_equals($finalHMAC, $stored_mac)) {
            throw new InvalidMessage(
                'Invalid message authentication code'
            );
        }
        $input->reset($start);
        return $chunkMACs;
    }
}
