<?php
declare(strict_types=1);

use ParagonIE\Halite\Alerts as CryptoException;
use ParagonIE\Halite\Alerts\InvalidKey;
use ParagonIE\Halite\Alerts\InvalidType;
use ParagonIE\Halite\Asymmetric\DecapsKey;
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Asymmetric\Crypto as Asymmetric;
use ParagonIE\Halite\Asymmetric\EncapsKey;
use ParagonIE\Halite\Asymmetric\SignaturePublicKey;
use ParagonIE\Halite\Asymmetric\SignatureSecretKey;
use ParagonIE\Halite\Symmetric\AuthenticationKey;
use ParagonIE\Halite\Symmetric\EncryptionKey;
use ParagonIE\Halite\Util;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Halite\SignatureKeyPair;
use ParagonIE\Halite\Asymmetric\SecretKey;
use ParagonIE\Halite\Key;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * @backupGlobals disabled
 * @backupStaticAttributes disabled
 */
class KeyTest extends TestCase
{
    public function testImportUppercaseKeyHex(): void
    {
        $key = KeyFactory::generateEncryptionKey();
        $hex = strtoupper(KeyFactory::export($key)->getString());
        $imported = KeyFactory::importEncryptionKey(new HiddenString($hex));
        $this->assertSame($key->getRawKeyMaterial(), $imported->getRawKeyMaterial());
    }

    public function testOddLengthHexReachesKeyValidation(): void
    {
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Truncated key export');
        KeyFactory::importEncryptionKey(new HiddenString('abc'));
    }

    public function testImportRejectsInvalidEvenLengthHex(): void
    {
        $this->expectException(RangeException::class);
        KeyFactory::importEncryptionKey(new HiddenString('zz'));
    }

    public function testSymmetricKeysOwnIndependentCopies(): void
    {
        $bytes = random_bytes(32);
        $source = new HiddenString($bytes);
        $encryption = new EncryptionKey($source);
        $authentication = new AuthenticationKey($source);

        unset($encryption);
        $this->assertSame($bytes, $source->getString());
        unset($source);
        $copy = $authentication->getRawKeyMaterial();
        Util::memzero($copy);
        $this->assertSame($bytes, $authentication->getRawKeyMaterial());
        $this->assertTrue($authentication->isSigningKey());
    }

    public function testDerivedEncapsulationKeyHasItsOwnDomain(): void
    {
        $password = new HiddenString('apple');
        $salt = hex2bin('000102030405060708090a0b0c0d0e0f');
        $key = KeyFactory::deriveEncapsulationKeyPair($password, $salt)->getSecretKey()->getRawKeyMaterial();
        $this->assertNotSame(KeyFactory::deriveEncryptionKey($password, $salt)->getRawKeyMaterial(), $key);
        $this->assertSame(sodium_crypto_pwhash(
            32,
            Util::PAE('Halite|v6|XWing|Seed', 'apple'),
            $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
        ), $key);
    }

    public function testRejectMismatchedSigningPublicKey(): void
    {
        $one = KeyFactory::generateSignatureKeyPair();
        $two = KeyFactory::generateSignatureKeyPair();
        $this->expectException(InvalidKey::class);
        new SignatureSecretKey(
            $one->getSecretKey()->getExpandedSecretKey(),
            new HiddenString($two->getPublicKey()->getRawKeyMaterial())
        );
    }

    public function testSigningKeyImportChecksExpandedSecret(): void
    {
        $export = KeyFactory::export(KeyFactory::generateSignatureKeyPair());
        $body = substr(hex2bin($export->getString()), 0, -64);
        // Change the last byte of t0 while preserving the public key and its hash.
        $offset = 5 + ParagonIE_Sodium_Compat::CRYPTO_SIGN_MLDSA44_SECRETKEYBYTES - 1;
        $body[$offset] = $body[$offset] ^ "\x01";
        $encoded = bin2hex($body . sodium_crypto_generichash($body, '', 64));
        $this->expectException(InvalidKey::class);
        KeyFactory::importSignatureSecretKey(new HiddenString($encoded));
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testDerive()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::INTERACTIVE
        );
        $this->assertSame(
            $key->getRawKeyMaterial(),
            "\x3a\x16\x68\xc1\x45\x8a\x4f\x59\x9c\x36\x4e\xa4\x7f\xae\xfa\xe1" .
            "\xee\xa3\xa6\xd0\x34\x26\x35\xc9\xb4\x79\xee\xab\xf4\x71\x86\xaa"
        );
        $salt = sodium_hex2bin(
            '762ce4cabd543065172236de1027536a'
        );

        // Issue #10
        $enc_secret = KeyFactory::deriveEncryptionKey(
            new HiddenString('correct horse battery staple'),
            $salt
        );
        $this->assertTrue(
            $enc_secret->isEncryptionKey()
        );

        $key = KeyFactory::deriveAuthenticationKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::INTERACTIVE
        );
        $this->assertSame(
            $key->getRawKeyMaterial(),
            "\x3a\x16\x68\xc1\x45\x8a\x4f\x59\x9c\x36\x4e\xa4\x7f\xae\xfa\xe1" .
            "\xee\xa3\xa6\xd0\x34\x26\x35\xc9\xb4\x79\xee\xab\xf4\x71\x86\xaa"
        );
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testDeriveOldArgon2i()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13
        );
        $this->assertSame(
            $key->getRawKeyMaterial(),
            "\x79\x12\x36\xc1\xf0\x6b\x73\xbd\xaa\x88\x89\x80\xe3\x2c\x4b\xdb".
            "\x25\xd1\xf9\x39\xe5\xf7\x13\x30\x5c\xd8\x4c\x50\x22\xcc\x96\x6e"
        );
        $salt = sodium_hex2bin(
            '762ce4cabd543065172236de1027536a'
        );

        // Issue #10
        $enc_secret = KeyFactory::deriveEncryptionKey(
            new HiddenString('correct horse battery staple'),
            $salt
        );
        $this->assertTrue(
            $enc_secret->isEncryptionKey()
        );
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     * @throws CryptoException\InvalidSignature
     */
    public function testDeriveSigningKey()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $keypair = KeyFactory::deriveSignatureKeyPair(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
        );
        $sign_secret = $keypair->getSecretKey();
        $sign_public = $keypair->getPublicKey();

        $this->assertInstanceOf(SignatureSecretKey::class, $sign_secret);
        $this->assertInstanceOf(SignaturePublicKey::class, $sign_public);

        // Can this be used?
        $message = 'This is a test message';
        $signed = Asymmetric::sign(
            $message,
            $sign_secret
        );
        $this->assertTrue(
            Asymmetric::verify($message, $sign_public, $signed)
        );

        $seed = sodium_crypto_pwhash(32, Util::PAE('Halite|v6|ML-DSA-44|Seed', 'apple'),
            hex2bin('000102030405060708090a0b0c0d0e0f'),
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $expected = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_seed_keypair($seed);
        $this->assertSame(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_publickey($expected), $sign_public->getRawKeyMaterial());
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     * @throws CryptoException\InvalidSignature
     */
    public function testDeriveSigningKeyOldArgon2i()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $keypair = KeyFactory::deriveSignatureKeyPair(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13
        );
        $sign_secret = $keypair->getSecretKey();
        $sign_public = $keypair->getPublicKey();

        $this->assertInstanceOf(SignatureSecretKey::class, $sign_secret);
        $this->assertInstanceOf(SignaturePublicKey::class, $sign_public);

        // Can this be used?        
        $message = 'This is a test message';
        $signed = Asymmetric::sign(
            $message,
            $sign_secret
        );
        $this->assertTrue(
            Asymmetric::verify($message, $sign_public, $signed)
        );

        $seed = sodium_crypto_pwhash(32, Util::PAE('Halite|v6|ML-DSA-44|Seed', 'apple'),
            hex2bin('000102030405060708090a0b0c0d0e0f'),
            4, 33554432,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13);
        $expected = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_seed_keypair($seed);
        $this->assertSame(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_publickey($expected), $sign_public->getRawKeyMaterial());
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws InvalidKey
     */
    public function testImport()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::generateAuthenticationKey();
        $export = KeyFactory::export($key);
        $import = KeyFactory::importAuthenticationKey($export);

        $this->assertSame(
            bin2hex($key->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $key = KeyFactory::generateEncryptionKey();
        $export = KeyFactory::export($key);
        $import = KeyFactory::importEncryptionKey($export);

        $this->assertSame(
            bin2hex($key->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $signKeypair = KeyFactory::generateSignatureKeyPair();

        $export = KeyFactory::export($signKeypair);
        $import = KeyFactory::importSignatureKeyPair($export);
        $this->assertSame(
            bin2hex($signKeypair->getSecretKey()->getRawKeyMaterial()),
            bin2hex($import->getSecretKey()->getRawKeyMaterial())
        );
        $this->assertSame(
            bin2hex($signKeypair->getPublicKey()->getRawKeyMaterial()),
            bin2hex($import->getPublicKey()->getRawKeyMaterial())
        );

        $export = KeyFactory::export($signKeypair->getSecretKey());
        $import = KeyFactory::importSignatureSecretKey($export);
        $this->assertSame(
            bin2hex($signKeypair->getSecretKey()->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $export = KeyFactory::export($signKeypair->getPublicKey());
        $import = KeyFactory::importSignaturePublicKey($export);
        $this->assertSame(
            bin2hex($signKeypair->getPublicKey()->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $encKeypair = KeyFactory::generateEncapsulationKeyPair();

        $export = KeyFactory::export($encKeypair);
        $import = KeyFactory::importEncapsulationKeyPair($export);
        $this->assertSame(
            bin2hex($encKeypair->getSecretKey()->getRawKeyMaterial()),
            bin2hex($import->getSecretKey()->getRawKeyMaterial())
        );
        $this->assertSame(
            bin2hex($encKeypair->getPublicKey()->getRawKeyMaterial()),
            bin2hex($import->getPublicKey()->getRawKeyMaterial())
        );

        $export = KeyFactory::export($encKeypair->getSecretKey());
        $import = KeyFactory::importDecapsKey($export);
        $this->assertSame(
            bin2hex($encKeypair->getSecretKey()->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $export = KeyFactory::export($encKeypair->getPublicKey());
        $import = KeyFactory::importEncapsKey($export);
        $this->assertSame(
            bin2hex($encKeypair->getPublicKey()->getRawKeyMaterial()),
            bin2hex($import->getRawKeyMaterial())
        );

        $this->expectException(TypeError::class);
        KeyFactory::export(new stdClass());
    }

    /**
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws InvalidKey
     */
    public function testKeyTypes()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::generateAuthenticationKey();
            $this->assertFalse($key->isAsymmetricKey());
            $this->assertFalse($key->isEncryptionKey());
            $this->assertTrue($key->isSecretKey());
            $this->assertTrue($key->isSigningKey());
            $this->assertFalse($key->isPublicKey());
        
        $key = KeyFactory::generateEncryptionKey();
            $this->assertFalse($key->isAsymmetricKey());
            $this->assertTrue($key->isEncryptionKey());
            $this->assertTrue($key->isSecretKey());
            $this->assertFalse($key->isSigningKey());
            $this->assertFalse($key->isPublicKey());
        
        $keypair = KeyFactory::generateEncapsulationKeyPair();
            $enc_secret = $keypair->getSecretKey();
            $enc_public = $keypair->getPublicKey();
            $this->assertTrue($enc_secret->isAsymmetricKey());
            $this->assertTrue($enc_secret->isEncryptionKey());
            $this->assertTrue($enc_secret->isSecretKey());
            $this->assertFalse($enc_secret->isSigningKey());
            $this->assertFalse($enc_secret->isPublicKey());
            
            $this->assertTrue($enc_public->isAsymmetricKey());
            $this->assertTrue($enc_public->isEncryptionKey());
            $this->assertFalse($enc_public->isSecretKey());
            $this->assertFalse($enc_public->isSigningKey());
            $this->assertTrue($enc_public->isPublicKey());
            
        $keypair = KeyFactory::generateSignatureKeyPair();
            $sign_secret = $keypair->getSecretKey();
            $sign_public = $keypair->getPublicKey();
            $this->assertTrue($sign_secret->isAsymmetricKey());
            $this->assertFalse($sign_secret->isEncryptionKey());
            $this->assertTrue($sign_secret->isSecretKey());
            $this->assertTrue($sign_public->isSigningKey());
            $this->assertFalse($sign_secret->isPublicKey());
            
            $this->assertTrue($sign_public->isAsymmetricKey());
            $this->assertFalse($sign_public->isEncryptionKey());
            $this->assertFalse($sign_public->isSecretKey());
            $this->assertTrue($sign_public->isSigningKey());
            $this->assertTrue($sign_public->isPublicKey());
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidSalt
     * @throws InvalidKey
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testEncKeyStorage()
    {
        $this->assertFalse(KeyFactory::save(KeyFactory::generateEncryptionKey(), ''));
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $enc_keypair = KeyFactory::deriveEncapsulationKeyPair(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
        );
        $enc_secret = $enc_keypair->getSecretKey();
        $enc_public = $enc_keypair->getPublicKey();
        
        $file_secret = \tempnam(__DIR__.'/tmp', 'key');
        $file_public = \tempnam(__DIR__.'/tmp', 'key');
        
        $this->assertTrue(
            KeyFactory::save($enc_secret, $file_secret) !== false
        );
        $this->assertTrue(
            KeyFactory::save($enc_public, $file_public) !== false
        );
        
        $load_public = KeyFactory::loadEncapsKey($file_public);
        $this->assertInstanceOf(EncapsKey::class, $load_public);
        $this->assertTrue(
            \hash_equals($enc_public->getRawKeyMaterial(), $load_public->getRawKeyMaterial())
        );

        $encoded = KeyFactory::export($enc_secret);
        $imported = KeyFactory::importDecapsKey($encoded);

        $this->assertSame(
            $enc_secret->getRawKeyMaterial(),
            $imported->getRawKeyMaterial()
        );
        
        \unlink($file_secret);
        \unlink($file_public);
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testSignKeyStorage()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $sign_keypair = KeyFactory::deriveSignatureKeyPair(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
        );
        $sign_secret = $sign_keypair->getSecretKey();
        $sign_public = $sign_keypair->getPublicKey();
        
        $file_secret = \tempnam(__DIR__.'/tmp', 'key');
        $file_public = \tempnam(__DIR__.'/tmp', 'key');
        
        $this->assertTrue(
            KeyFactory::save($sign_secret, $file_secret) !== false
        );
        $this->assertTrue(
            KeyFactory::save($sign_public, $file_public) !== false
        );
        
        $load_public = KeyFactory::loadSignaturePublicKey($file_public);
        $this->assertInstanceOf(SignaturePublicKey::class, $load_public);
        $this->assertTrue(
            \hash_equals($sign_public->getRawKeyMaterial(), $load_public->getRawKeyMaterial())
        );

        $encoded = KeyFactory::export($sign_secret);
        $imported = KeyFactory::importSignatureSecretKey($encoded);

        $this->assertSame(
            $sign_secret->getRawKeyMaterial(),
            $imported->getRawKeyMaterial()
        );
        
        \unlink($file_secret);
        \unlink($file_public);
    }

    /**
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testInvalidKeyLevels()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        try {
            KeyFactory::deriveEncryptionKey(
                new HiddenString('apple'),
                "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
                'INVALID SECURITY LEVEL IDENTIFIER SHOULD HAVE USED A CONSTANT INSTEAD'
            );
            $this->fail('Argon2 should fail on invalid');
        } catch (InvalidType $ex) {
            $this->assertSame(
                'Invalid security level for Argon2i',
                $ex->getMessage()
            );
        }
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testKeyLevels()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::MODERATE
        );
        $this->assertSame(
            'b5b21bb729b14cecca8e9d8e5811a09f0b4cb3fd4271ebf6f416ec855b6cd286',
            sodium_bin2hex($key->getRawKeyMaterial())
        );

        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::SENSITIVE
        );
        $this->assertSame(
            'd2d76bb8f27dadcc2820515dee41e2e3946f489e5e0635c987815c06c3baee95',
            sodium_bin2hex($key->getRawKeyMaterial())
        );
    }

    /**
     * @throws InvalidType
     * @throws TypeError
     * @throws InvalidKey
     * @throws CryptoException\InvalidSalt
     */
    public function testKeyLevelsOldArgon2i()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::MODERATE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13
        );
        $this->assertSame(
            '227817a188e55a679ddc8b1ca51f7aba4d1086f0512f9e3eb547c2392d49bde9',
            sodium_bin2hex($key->getRawKeyMaterial())
        );

        $key = KeyFactory::deriveEncryptionKey(
            new HiddenString('apple'),
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
            KeyFactory::SENSITIVE
        );
        $this->assertSame(
            'd2d76bb8f27dadcc2820515dee41e2e3946f489e5e0635c987815c06c3baee95',
            sodium_bin2hex($key->getRawKeyMaterial())

        );
    }

    /**
     * @throws TypeError
     */
    public function testInvalidSizes()
    {
        try {
            new AuthenticationKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame('Authentication key must be CRYPTO_AUTH_KEYBYTES (32) bytes long', $ex->getMessage());
        }
        try {
            new EncryptionKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame('Encryption key must be CRYPTO_STREAM_KEYBYTES (32) bytes long', $ex->getMessage());
        }
        try {
            new DecapsKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame('XWing decapsulation key must be 32 bytes', $ex->getMessage());
        }
        try {
            new EncapsKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame('XWing encapsulation key must be 1216 bytes', $ex->getMessage());
        }
        try {
            new SignatureSecretKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame('ML-DSA-44 secret container must include its public key (3872 bytes)', $ex->getMessage());
        }
        try {
            new SignaturePublicKey(new HiddenString(''));
            $this->fail('Invalid key size accepted');
        } catch (InvalidKey $ex) {
            $this->assertSame(
                'Signature public key must be CRYPTO_SIGN_MLDSA44_PUBLICKEYBYTES (1312) bytes long',
                $ex->getMessage()
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testEncapsulationKeyMismatch(): void
    {
        $secret = KeyFactory::generateEncapsulationKeyPair()->getSecretKey();
        $other = KeyFactory::generateEncapsulationKeyPair()->getPublicKey();
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Public and secret keys do not match');
        new DecapsKey(new HiddenString($secret->getRawKeyMaterial()), new HiddenString($other->getRawKeyMaterial()));
    }

    /**
     * @throws Exception
     */
    public function testSignatureContainerMismatch(): void
    {
        $secret = KeyFactory::generateSignatureKeyPair()->getSecretKey();
        $other = KeyFactory::generateSignatureKeyPair()->getPublicKey();
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Public and secret keys do not match');
        new SignatureSecretKey(
            new HiddenString($secret->getRawKeyMaterial()),
            new HiddenString($other->getRawKeyMaterial())
        );
    }

    /**
     * @throws Exception
     */
    public function testSignaturePairMismatch(): void
    {
        $secret = KeyFactory::generateSignatureKeyPair()->getSecretKey();
        $other = KeyFactory::generateSignatureKeyPair()->getPublicKey();
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Public and secret keys do not match');
        new SignatureKeyPair($secret, $other);
    }

    /**
     * @throws Exception
     */
    #[TestWith(['deriveAuthenticationKey', 15])]
    #[TestWith(['deriveEncryptionKey', 17])]
    #[TestWith(['deriveEncapsulationKeyPair', 15])]
    #[TestWith(['deriveSignatureKeyPair', 17])]
    public function testRejectInvalidSaltLength(string $method, int $length): void
    {
        if (!extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $this->expectException(CryptoException\InvalidSalt::class);
        $this->expectExceptionMessage("Expected 16 bytes, got $length");
        KeyFactory::$method(new HiddenString('example'), str_repeat('s', $length));
    }

    /**
     * @throws Exception
     */
    public function testLegacyArgon2iSensitiveLimits(): void
    {
        if (!extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $this->assertSame(
            [8, 536870912],
            KeyFactory::getSecurityLevels(KeyFactory::SENSITIVE, SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13)
        );
    }

    /**
     * @throws Exception
     */
    public function testSymmetricKeyFilesRetainTheirRoles(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'halite-key-');
        try {
            $auth = KeyFactory::generateAuthenticationKey();
            $this->assertTrue(KeyFactory::save($auth, $path));
            $this->assertSame(
                $auth->getRawKeyMaterial(),
                KeyFactory::loadAuthenticationKey($path)->getRawKeyMaterial()
            );

            $enc = KeyFactory::generateEncryptionKey();
            $this->assertTrue(KeyFactory::save($enc, $path));
            $this->assertSame($enc->getRawKeyMaterial(), KeyFactory::loadEncryptionKey($path)->getRawKeyMaterial());
            $this->expectException(InvalidKey::class);
            KeyFactory::loadAuthenticationKey($path);
        } finally {
            unlink($path);
        }
    }

    /**
     * @throws Exception
     */
    public function testSecretKeyFilesReconstructPublicKeys(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'halite-key-');
        try {
            $recipient = KeyFactory::generateEncapsulationKeyPair();
            $this->assertTrue(KeyFactory::save($recipient, $path));
            $this->assertSame(
                $recipient->getPublicKey()->getRawKeyMaterial(),
                KeyFactory::loadDecapsKey($path)->derivePublicKey()->getRawKeyMaterial()
            );
            $sender = KeyFactory::generateSignatureKeyPair();
            $this->assertTrue(KeyFactory::save($sender, $path));
            $this->assertSame(
                $sender->getPublicKey()->getRawKeyMaterial(),
                KeyFactory::loadSignatureSecretKey($path)->derivePublicKey()->getRawKeyMaterial()
            );
            $this->assertSame(
                $sender->getSecretKey()->getRawKeyMaterial(),
                KeyFactory::loadSignatureKeyPair($path)->getSecretKey()->getRawKeyMaterial()
            );
        } finally {
            unlink($path);
        }
    }

    /**
     * @throws Exception
     */
    public function testRejectUntypedExport(): void
    {
        $this->expectException(InvalidKey::class);
        KeyFactory::export(new Key(new HiddenString('untyped')));
    }

    public function testBaseSecretKeyCannotDerivePublicKey(): void
    {
        $key = new SecretKey(new HiddenString('secret'), new HiddenString('public'));
        $this->expectException(CryptoException\CannotPerformOperation::class);
        $key->derivePublicKey();
    }

    /**
     * @throws Exception
     */
    public function testKeyDisplay(): void
    {
        $pair = KeyFactory::generateEncapsulationKeyPair();
        $this->assertSame('', (string) $pair->getSecretKey());
        $this->assertSame($pair->getPublicKey()->getRawKeyMaterial(), (string) $pair->getPublicKey());
        $this->assertSame(
            ['isAsymmetricKey' => true, 'isPublicKey' => false, 'isSigningKey' => false],
            $pair->getSecretKey()->__debugInfo()
        );
        $this->assertSame(
            ['privateKey' => '**protected**', 'publicKey' => '**protected**'],
            $pair->__debugInfo()
        );
    }

    public function testCannotCloneKey(): void
    {
        $key = KeyFactory::generateEncryptionKey();
        $this->expectException(CryptoException\CannotCloneKey::class);
        $copy = clone $key;
    }

    /**
     * @throws Exception
     */
    public function testCannotSerializeKey(): void
    {
        $this->expectException(CryptoException\CannotSerializeKey::class);
        serialize(KeyFactory::generateEncryptionKey());
    }

    /**
     * @throws Exception
     */
    public function testCannotRestoreKeyFromSerializedData(): void
    {
        $this->expectException(CryptoException\CannotSerializeKey::class);
        KeyFactory::generateEncryptionKey()->__unserialize([]);
    }
}
