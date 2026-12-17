<?php
declare(strict_types=1);

use ParagonIE\Halite\Password;
use ParagonIE\Halite\Symmetric\EncryptionKey;
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Alerts as CryptoException;
use ParagonIE\Halite\Alerts\InvalidMessage;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Halite\Symmetric\Crypto;
use PHPUnit\Framework\TestCase;

final class PasswordTest extends TestCase
{
    /**
     * @throws InvalidMessage
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testEncrypt()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));

        $hash = Password::hash(new HiddenString('test password'), $key);
        $this->assertIsString($hash);

        $this->assertTrue(
            Password::verify(
                new HiddenString('test password'),
                $hash,
                $key
            )
        );

        $this->assertFalse(
            Password::verify(
                new HiddenString('wrong password'),
                $hash,
                $key
            )
        );
    }

    /**
     * @throws Exception
     * @throws InvalidMessage
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     */
    public function testEncryptWithAd()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $aad = '{"userid":12}';

        $hash = Password::hash(
            new HiddenString('test password'),
            $key,
            KeyFactory::INTERACTIVE,
            $aad
        );
        $this->assertIsString($hash);

        $this->assertTrue(
            Password::verify(
                new HiddenString('test password'),
                $hash,
                $key,
                $aad
            )
        );
        try {
            Password::verify(
                new HiddenString('test password'),
                $hash,
                $key
            );
            $this->fail('AD did not change MAC');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }

        $this->assertFalse(
            Password::verify(
                new HiddenString('wrong password'),
                $hash,
                $key,
                $aad
            )
        );

        $passwd = new HiddenString('test' . random_bytes(32));
        try {
            $hash = 'MUIGA';
            Password::verify($passwd, $hash, $key);
            $this->fail('Truncated password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Encrypted password hash is way too short.',
                $ex->getMessage()
            );
        }
        try {
            $hash = 'MUIGAPHyUoOjV7zXTOF7nPRJP5KQTw_xOge4F9ytBnm_nqz-oKQ-yjxMRhrRLdM0XoPyB==';
            Password::verify($passwd, $hash, $key);
            $this->fail('Truncated password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Encrypted password hash is too short.',
                $ex->getMessage()
            );
        }
    }

    /**
     * @throws InvalidMessage
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testKeyLevels()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $aad = '{"userid":12}';

        $passwd = new HiddenString('test password');
        foreach ([KeyFactory::INTERACTIVE, KeyFactory::MODERATE, KeyFactory::SENSITIVE] as $level) {
            $hash = Password::hash($passwd, $key, $level, $aad);
            $this->assertIsString($hash);
            $this->assertFalse(Password::needsRehash($hash, $key, $level, $aad));
            $this->assertTrue(Password::verify($passwd, $hash, $key, $aad));
        }
    }

    /**
     * @throws InvalidMessage
     * @throws TypeError
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testRehash()
    {
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));

        // A v4 encrypted password hash must be migrated before upgrading.
        $legacyHash = 'MUIEAM8F9xoJSz0yBWtA8_DWq0tJM7RuTYPxehbgJ-CW0e-TnJz3-TrZI1ID8gujH' .
            '5pQNzejQZEeMwaWlbIgHbpz0OUrITw5Urlv-_RxI4Ih-80uXieWfq0cOp9QqnX9uCO56OsczuPL' .
            '5nDCUcTfnG-GnfvH6FkINGBLMkWfzUzaEBNS1zJVcszqle5GEAp6rm9S-BwnCmbKgdigq2rw-Lu' .
            'N_lfcC4Gijx88EwW4D7L7B3r4zyVh4eFjsaU6Djqv5XIxKvH1gJPUToE_Hukd-5dV4wOI9PKtUL' .
            'ZG0w==';
        try {
            Password::needsRehash($legacyHash, $key);
            $this->fail('Version 4 password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame('Invalid version tag', $ex->getMessage());
        }
        try {
            $invalidHash = 'MUIGAPHyUoOjV7zXTOF7nPRJP5KQTw_xOge4F9ytBnm_nqz-oKQ-yjxMRhrRLdM0X' .
                'oPyB==';
            Password::needsRehash($invalidHash, $key);
            $this->fail('Invalid password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Encrypted password hash is too short.',
                $ex->getMessage()
            );
        }
        try {
            $invalidHash = 'MUIGAPH';
            Password::needsRehash($invalidHash, $key);
            $this->fail('Invalid password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Encrypted password hash is way too short.',
                $ex->getMessage()
            );
        }

        try {
            $invalidHash = 'MUIGAM8F9xoJSz0yBWtA8_DWq0tJM7RuTYPxehbgJ-CW0e-TnJz3-TrZI1ID8gujH' .
                '5pQNzejQZEeMwaWlbIgHbpz0OUrITw5Urlv-_RxI4Ih-80uXieWfq0cOp9QqnX9uCO56OsczuPL' .
                '5nDCUcTfnG-GnfvH6FkINGBLMkWfzUzaEBNS1zJVcszqle5GEAp6rm9S-BwnCmbKgdigq2rw-Lu' .
                'N_lfcC4Gijx88EwW4D7L7B3r4zyVh4eFjsaU6Djqv5XIxKvH1gJPUToE_Hukd-5dV4wOI9PKtUL' .
                'ZG0w==';
            Password::needsRehash($invalidHash, $key);
            $this->fail('Invalid password hash accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }

        $hash = Password::hash(new HiddenString('test password'), $key);
        $this->assertFalse(
            Password::needsRehash($hash, $key),
            'Failure: Password always needs a rehash'
        );
        $this->assertTrue(
            Password::needsRehash($hash, $key, KeyFactory::SENSITIVE)
        );
        $this->assertTrue(
            Password::needsRehash($hash, $key, 'anything')
        );
    }

    /**
     * @throws Exception
     */
    public function testOlderPasswordRecordNeedsRehash(): void
    {
        if (!extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
        $key = KeyFactory::generateEncryptionKey();
        $record = Crypto::encrypt(new HiddenString('$argon2i$v=19$'), $key);
        self::assertTrue(Password::needsRehash($record, $key));
    }
}
