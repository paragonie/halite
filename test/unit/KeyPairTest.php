<?php
declare(strict_types=1);

use ParagonIE\ConstantTime\Hex;
use ParagonIE\Halite\{
    Alerts as CryptoException,
    EncapsulationKeyPair,
    KeyFactory,
    SignatureKeyPair
};
use ParagonIE\Halite\Asymmetric\{
    Crypto as Asymmetric,
    SignatureSecretKey,
    SignaturePublicKey
};
use ParagonIE\Halite\Util;
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\TestCase;

final class KeyPairTest extends TestCase
{
    /**
     * @throws TypeError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSalt
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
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
            Asymmetric::verify(
                $message,
                $sign_public,
                $signed
            )
        );

        $seed = sodium_crypto_pwhash(32, Util::PAE('Halite|v6|ML-DSA-44|Seed', 'apple'),
            hex2bin('000102030405060708090a0b0c0d0e0f'),
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $expected = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_seed_keypair($seed);
        $this->assertSame(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_publickey($expected), $sign_public->getRawKeyMaterial());
    }

    /**
     * @throws TypeError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSalt
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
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
            Asymmetric::verify(
                $message,
                $sign_public,
                $signed
            )
        );
        
        $seed = sodium_crypto_pwhash(32, Util::PAE('Halite|v6|ML-DSA-44|Seed', 'apple'),
            hex2bin('000102030405060708090a0b0c0d0e0f'),
            4, 33554432,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13);
        $expected = ParagonIE_Sodium_Compat::crypto_sign_mldsa44_seed_keypair($seed);
        $this->assertSame(ParagonIE_Sodium_Compat::crypto_sign_mldsa44_publickey($expected), $sign_public->getRawKeyMaterial());
    }

    /**
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidKey
     */
    public function testEncapsulationKeyPair()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $boxKeypair = KeyFactory::generateEncapsulationKeyPair();
        $boxSecret = $boxKeypair->getSecretKey();
        $boxPublic = $boxKeypair->getPublicKey();
        $this->assertInstanceOf(\ParagonIE\Halite\Asymmetric\SecretKey::class, $boxSecret);
        $this->assertInstanceOf(\ParagonIE\Halite\Asymmetric\PublicKey::class, $boxPublic);

        $second = new EncapsulationKeyPair(
            $boxPublic,
            $boxSecret
        );
        $this->assertSame(
            Hex::encode($boxSecret->getRawKeyMaterial()),
            Hex::encode($second->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($boxPublic->getRawKeyMaterial()),
            Hex::encode($second->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );

        $third = new EncapsulationKeyPair(
            $boxSecret,
            $boxPublic
        );
        $this->assertSame(
            Hex::encode($boxSecret->getRawKeyMaterial()),
            Hex::encode($third->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($boxPublic->getRawKeyMaterial()),
            Hex::encode($third->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );
        $fourth = new EncapsulationKeyPair(
            $boxSecret
        );
        $this->assertSame(
            Hex::encode($boxSecret->getRawKeyMaterial()),
            Hex::encode($fourth->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($boxPublic->getRawKeyMaterial()),
            Hex::encode($fourth->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );

        try {
            new EncapsulationKeyPair(
                $boxSecret,
                $boxPublic,
                $boxPublic
            );
            $this->fail('More than two public keys was erroneously accepted');
        } catch (\InvalidArgumentException $ex) {
        }
        try {
            new EncapsulationKeyPair(
                $boxPublic
            );
            $this->fail('Two public keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
        try {
            new EncapsulationKeyPair(
                KeyFactory::generateEncryptionKey()
            );
            $this->fail('Symmetric key was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
        try {
            new EncapsulationKeyPair(
                $boxSecret,
                KeyFactory::generateEncryptionKey()
            );
            $this->fail('Symmetric key was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }

        try {
            new EncapsulationKeyPair(
                $boxSecret,
                $boxSecret
            );
            $this->fail('Two secret keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }

        try {
            new EncapsulationKeyPair(
                $boxPublic,
                $boxPublic
            );
            $this->fail('Two public keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
    }

    /**
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidKey
     */
    public function testFileStorage()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $filename = tempnam(__DIR__.'/tmp/', 'key');
        $key = KeyFactory::generateEncapsulationKeyPair();
        KeyFactory::save($key, $filename);
        
        $copy = KeyFactory::loadEncapsulationKeyPair($filename);
        
        $this->assertSame(
            $key->getPublicKey()->getRawKeyMaterial(),
            $copy->getPublicKey()->getRawKeyMaterial()
        );
        unlink($filename);
    }

    /**
     * @throws TypeError
     * @throws CryptoException\InvalidKey
     */
    public function testIndependentKeyRoles(): void
    {
        $sign = KeyFactory::generateSignatureKeyPair();
        $this->assertTrue($sign->getSecretKey()->isSigningKey());
        $enc = KeyFactory::generateEncapsulationKeyPair();
        $other = KeyFactory::generateEncapsulationKeyPair();
        $this->expectException(CryptoException\InvalidKey::class);
        new EncapsulationKeyPair($enc->getSecretKey(), $other->getPublicKey());
    }

    /**
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidKey
     */
    public function testSignatureKeyPair()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $signKeypair = KeyFactory::generateSignatureKeyPair();
        $signSecret = $signKeypair->getSecretKey();
        $signPublic = $signKeypair->getPublicKey();
        $this->assertInstanceOf(\ParagonIE\Halite\Asymmetric\SecretKey::class, $signSecret);
        $this->assertInstanceOf(\ParagonIE\Halite\Asymmetric\PublicKey::class, $signPublic);

        $second = new SignatureKeyPair(
            $signPublic,
            $signSecret
        );
        $this->assertSame(
            Hex::encode($signSecret->getRawKeyMaterial()),
            Hex::encode($second->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($signPublic->getRawKeyMaterial()),
            Hex::encode($second->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );

        $third = new SignatureKeyPair(
            $signSecret,
            $signPublic
        );
        $this->assertSame(
            Hex::encode($signSecret->getRawKeyMaterial()),
            Hex::encode($third->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($signPublic->getRawKeyMaterial()),
            Hex::encode($third->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );
        $fourth = new SignatureKeyPair(
            $signSecret
        );
        $this->assertSame(
            Hex::encode($signSecret->getRawKeyMaterial()),
            Hex::encode($fourth->getSecretKey()->getRawKeyMaterial()),
            'Secret keys differ'
        );
        $this->assertSame(
            Hex::encode($signPublic->getRawKeyMaterial()),
            Hex::encode($fourth->getPublicKey()->getRawKeyMaterial()),
            'Public keys differ'
        );

        try {
            new SignatureKeyPair(
                $signSecret,
                $signPublic,
                $signPublic
            );
            $this->fail('More than two public keys was erroneously accepted');
        } catch (\InvalidArgumentException $ex) {
        }
        try {
            new SignatureKeyPair(
                $signPublic
            );
            $this->fail('Two public keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
        try {
            new SignatureKeyPair(
                KeyFactory::generateAuthenticationKey()
            );
            $this->fail('Symmetric key was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
        try {
            new SignatureKeyPair(
                $signSecret,
                KeyFactory::generateAuthenticationKey()
            );
            $this->fail('Symmetric key was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }

        try {
            new SignatureKeyPair(
                $signSecret,
                $signSecret
            );
            $this->fail('Two secret keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }

        try {
            new SignatureKeyPair(
                $signPublic,
                $signPublic
            );
            $this->fail('Two public keys was erroneously accepted');
        } catch (\ParagonIE\Halite\Alerts\InvalidKey $ex) {
        }
    }

    /**
     * @throws TypeError
     * @throws CryptoException\InvalidKey
     */
    public function testPublicDerivation()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $enc_kp = KeyFactory::generateEncapsulationKeyPair();
        $enc_secret = $enc_kp->getSecretKey();
        $enc_public = $enc_kp->getPublicKey();
        
        $this->assertSame(
            $enc_secret->derivePublicKey()->getRawKeyMaterial(),
            $enc_public->getRawKeyMaterial()
        );
        
        $sign_kp = KeyFactory::generateSignatureKeyPair();
        $sign_secret = $sign_kp->getSecretKey();
        $sign_public = $sign_kp->getPublicKey();
        $this->assertSame(
            $sign_secret->derivePublicKey()->getRawKeyMaterial(),
            $sign_public->getRawKeyMaterial()
        );
    }
}
