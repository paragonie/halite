<?php
declare(strict_types=1);

use ParagonIE\ConstantTime\Binary;
use ParagonIE\Halite\Symmetric\Crypto as Symmetric;
use ParagonIE\Halite\Symmetric\AuthenticationKey;
use ParagonIE\Halite\Symmetric\EncryptionKey;
use ParagonIE\Halite\Alerts as CryptoException;
use ParagonIE\Halite\Halite;
use ParagonIE\Halite\Symmetric\Config;
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\TestCase;

final class SymmetricTest extends TestCase
{
    public function testHexDecoding(): void
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('E', 32)));
        $auth = new AuthenticationKey(new HiddenString(str_repeat('A', 32)));
        $message = new HiddenString("test\x00message");
        $ciphertext = strtoupper(bin2hex(Symmetric::encrypt($message, $key, true)));
        $mac = strtoupper(bin2hex(Symmetric::authenticate($message->getString(), $auth, true)));
        foreach ([false, Halite::ENCODE_HEX] as $encoding) {
            $this->assertSame(
                $message->getString(),
                Symmetric::decrypt($ciphertext, $key, $encoding)->getString()
            );
            $this->assertTrue(Symmetric::verify($message->getString(), $auth, $mac, $encoding));
            $this->assertFalse(Symmetric::verify('changed', $auth, $mac, $encoding));
        }
    }

    public function testOddLengthHexMacUsesImplicitPadding(): void
    {
        $key = new AuthenticationKey(new HiddenString(str_repeat('A', 32)));
        $this->assertFalse(Symmetric::verify('message', $key, str_repeat('0', 127), Halite::ENCODE_HEX));
    }

    public function testInvalidHexCiphertext(): void
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('E', 32)));
        $this->expectException(CryptoException\InvalidMessage::class);
        $this->expectExceptionMessage('Invalid character encoding');
        Symmetric::decrypt('zz', $key, false);
    }

    /**
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testAuthenticate()
    {
        $key = new AuthenticationKey(new HiddenString(str_repeat('A', 32)));
        $message = 'test message';
        $mac = Symmetric::authenticate($message, $key);
        $this->assertTrue(
            Symmetric::verify($message, $key, $mac)
        );
    }

    /**
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testAuthenticateFail()
    {
        $key = new AuthenticationKey(new HiddenString(str_repeat('A', 32), true));
        $message = 'test message';
        $mac = Symmetric::authenticate($message, $key, true);
        
        // Test invalid message
        $this->assertFalse(
            Symmetric::verify('othermessage', $key, $mac, true)
        );
        
        $r = random_int(0, mb_strlen($mac, '8bit') - 1);
        
        $_mac = $mac;
        $_mac[$r] = chr(
            ord($_mac[$r])
                ^
            1 << random_int(0, 7)
        );
        
        // Test invalid signature
        $this->assertFalse(
            Symmetric::verify(
                $message,
                $key,
                $_mac,
                true
            )
        );
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testEncrypt()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encrypt(
            new HiddenString('test message'),
            $key
        );
        $this->assertSame(
            strpos($message, Halite::VERSION_PREFIX),
            0
        );

        $plain = Symmetric::decrypt($message, $key);
        $this->assertSame($plain->getString(), 'test message');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testEncryptLarge()
    {
        $msg = str_repeat("\xff", 1 << 17);
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encrypt(
            new HiddenString($msg),
            $key
        );
        $this->assertSame(
            strpos($message, Halite::VERSION_PREFIX),
            0
        );

        $plain = Symmetric::decrypt($message, $key);
        $this->assertSame($plain->getString(), $msg);
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testEncryptWithAd()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encryptWithAd(
            new HiddenString('test message'),
            $key,
            'test'
        );
        $this->assertSame(
            strpos($message, Halite::VERSION_PREFIX),
            0
        );

        $plain = Symmetric::decryptWithAd($message, $key, 'test');
        $this->assertSame($plain->getString(), 'test message');

        try {
            Symmetric::decryptWithAd($message, $key, 'wrong');
            $this->fail('AD did not change MAC');
        } catch (CryptoException\InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testEncryptEmpty()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encrypt(new HiddenString(''), $key);
        $this->assertSame(
            strpos($message, Halite::VERSION_PREFIX),
            0
        );

        $plain = Symmetric::decrypt($message, $key);
        $this->assertSame($plain->getString(), '');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testRawEncrypt()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encrypt(new HiddenString('test message'), $key, true);
        $this->assertTrue(strpos($message, Halite::HALITE_VERSION) === 0);
        
        $plain = Symmetric::decrypt($message, $key, true);
        $this->assertSame($plain->getString(), 'test message');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testEncryptFail()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $message = Symmetric::encrypt(
            new HiddenString('test message'),
            $key,
            true
        );

        $r = random_int(0, mb_strlen($message, '8bit') - 1);
        $message[$r] = chr(
            ord($message[$r])
                ^
            1 << random_int(0, 7)
        );
        try {
            $plain = Symmetric::decrypt($message, $key, true);
            $this->assertSame($plain, $message);
            $this->fail(
                'This should have thrown an InvalidMessage exception!'
            );
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertInstanceOf(CryptoException\InvalidMessage::class, $e);
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testUnpack()
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        
        // Randomly sized plaintext
        $size = random_int(1, 1024);
        $plaintext = random_bytes($size);
        $message = Symmetric::encrypt(
            new HiddenString($plaintext),
            $key,
            true
        );
        
        // Let's unpack our message
        $unpacked = Symmetric::unpackMessageForDecryption($message);
        
        // Now to test our expected results!
        $this->assertSame(Binary::safeStrlen($unpacked[0]), Halite::VERSION_TAG_LEN);
        $this->assertTrue($unpacked[1] instanceof Config);
        $config = $unpacked[1];
        $this->assertSame(Binary::safeStrlen($unpacked[2]), $config->HKDF_SALT_LEN);
        $this->assertSame(Binary::safeStrlen($unpacked[3]), SODIUM_CRYPTO_STREAM_NONCEBYTES);
        $this->assertSame(
            Binary::safeStrlen($unpacked[4]),
            Binary::safeStrlen($message) - (
                Halite::VERSION_TAG_LEN +
                $config->HKDF_SALT_LEN +
                SODIUM_CRYPTO_STREAM_NONCEBYTES +
                $config->MAC_SIZE
            )
        );
        $this->assertSame(Binary::safeStrlen($unpacked[5]), $config->MAC_SIZE);
    }

    /**
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidType
     * @throws CryptoException\InvalidMessage
     * @throws SodiumException
     */
    public function testInvalidMac(): void
    {
        $key = new AuthenticationKey(new HiddenString(str_repeat('A', 32)));
        try {
            Symmetric::verify('test', $key, 'invalid');
            $this->fail('Invalid MAC was accepted');
        } catch (CryptoException\InvalidSignature $ex) {
            $this->assertInstanceOf(CryptoException\InvalidSignature::class, $ex);
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testInvalidEncodedCiphertext(): void
    {
        $this->expectException(CryptoException\InvalidMessage::class);
        Symmetric::decrypt('invalid', new EncryptionKey(new HiddenString(str_repeat('A', 32))));
    }

    /**
     * @throws Exception
     */
    public function testTruncatedCurrentMessage(): void
    {
        $this->expectException(CryptoException\InvalidMessage::class);
        $this->expectExceptionMessage('Message is too short');
        Symmetric::unpackMessageForDecryption(Halite::HALITE_VERSION . str_repeat("\0", 119));
    }

    /**
     * @throws Exception
     */
    public function testUnsupportedMacAlgorithmFailsVerification(): void
    {
        $config = new Config(['MAC_ALGO' => 'unknown', 'MAC_SIZE' => 64]);
        $key = new AuthenticationKey(new HiddenString(str_repeat('a', 32)));
        $this->assertFalse(
            Symmetric::verify(
                'example',
                $key,
                str_repeat('x', 64),
                true,
                $config
            )
        );
    }
}
