<?php
declare(strict_types=1);

use ParagonIE\Halite\Alerts\{InvalidMessage, InvalidSignature};
use ParagonIE\Halite\Asymmetric\{
    Config,
    Crypto
};
use ParagonIE\Halite\{
    EncapsulationKeyPair,
    Halite,
    KeyFactory,
    SignatureKeyPair,
    Util
};
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use ParagonIE_Sodium_Compat as Sodium;

final class AsymmetricTest extends TestCase
{
    private static EncapsulationKeyPair $recipient;
    private static SignatureKeyPair $sender;

    public static function setUpBeforeClass(): void
    {
        self::$recipient = KeyFactory::generateEncapsulationKeyPair();
        self::$sender = KeyFactory::generateSignatureKeyPair();
    }

    /**
     * @throws Exception
     */
    public function testSealAndEncodings(): void
    {
        foreach ([
            true,
            false,
            Halite::ENCODE_HEX,
            Halite::ENCODE_BASE64URLSAFE,
            Halite::ENCODE_BASE64,
            Halite::ENCODE_BASE32
        ] as $encoding) {
            foreach (['', "binary\0message"] as $message) {
                $sealed = Crypto::sealWithAD(
                    new HiddenString($message),
                    self::$recipient->getPublicKey(),
                    "aad\0",
                    $encoding
                );
                $this->assertSame(
                    $message,
                    Crypto::unsealWithAD(
                        $sealed,
                        self::$recipient->getSecretKey(),
                        "aad\0",
                        $encoding
                    )->getString()
                );
            }
        }
        $a = Crypto::seal(new HiddenString('test'), self::$recipient->getPublicKey());
        $b = Crypto::seal(new HiddenString('test'), self::$recipient->getPublicKey());
        $this->assertNotSame($a, $b);
    }

    /**
     * @throws Exception
     */
    public function testAuthenticatedEncryption(): void
    {
        foreach (['', "binary\0message"] as $message) {
            $encrypted = Crypto::encryptWithAD(
                new HiddenString($message),
                self::$sender->getSecretKey(),
                self::$recipient->getPublicKey(),
                "aad\0"
            );
            $this->assertSame(
                $message,
                Crypto::decryptWithAD(
                    $encrypted,
                    self::$recipient->getSecretKey(),
                    self::$sender->getPublicKey(),
                    "aad\0"
                )->getString());
        }
        $encrypted = Crypto::signAndEncrypt(
            new HiddenString('wrapper'),
            self::$sender->getSecretKey(),
            self::$recipient->getPublicKey()
        );
        $this->assertSame(
            'wrapper',
            Crypto::verifyAndDecrypt(
                $encrypted,
                self::$sender->getPublicKey(),
                self::$recipient->getSecretKey()
            )->getString());
    }

    /**
     * @throws Exception
     */
    public function testWrongSender(): void
    {
        $other = KeyFactory::generateSignatureKeyPair();
        $encrypted = Crypto::encrypt(
            new HiddenString('message'),
            self::$sender->getSecretKey(),
            self::$recipient->getPublicKey()
        );
        $this->expectException(InvalidSignature::class);
        Crypto::decrypt($encrypted, self::$recipient->getSecretKey(), $other->getPublicKey());
    }

    /**
     * @throws Exception
     */
    public function testSignatureBindsRecipientAndAad(): void
    {
        $other = KeyFactory::generateEncapsulationKeyPair();
        $ciphertext = Crypto::encryptWithAD(
            new HiddenString('message'),
            self::$sender->getSecretKey(),
            self::$recipient->getPublicKey(),
            'first'
        );
        $signedPayload = Crypto::unsealWithAD($ciphertext, self::$recipient->getSecretKey(), 'first');
        foreach ([[$other, 'first'], [self::$recipient, 'other']] as [$recipient, $aad]) {
            $forwarded = Crypto::sealWithAD($signedPayload, $recipient->getPublicKey(), $aad);
            try {
                Crypto::decryptWithAD($forwarded, $recipient->getSecretKey(), self::$sender->getPublicKey(), $aad);
                $this->fail('Rebound signature accepted');
            } catch (InvalidSignature $ex) {
                $this->assertSame('Invalid sender signature', $ex->getMessage());
            }
        }
    }

    /**
     * @throws Exception
     */
    public function testTamperedEnvelopes(): void
    {
        $raw = Crypto::sealWithAD(
            new HiddenString('message'),
            self::$recipient->getPublicKey(),
            'aad',
            true
        );
        $this->assertSame(Halite::HALITE_VERSION, substr($raw, 0, 4));
        $this->assertSame(1244 + 7, strlen($raw));
        $cases = [substr($raw, 0, -1), substr($raw, 0, 50), $raw . 'x'];
        foreach ([0, 2, 4, 1124, 1156, 1180, strlen($raw) - 1] as $offset) {
            $changed = $raw;
            $changed[$offset] = chr(ord($changed[$offset]) ^ 1);
            $cases[] = $changed;
        }
        foreach ($cases as $changed) {
            try {
                Crypto::unsealWithAD($changed, self::$recipient->getSecretKey(), 'aad', true);
                $this->fail('Tampering accepted');
            } catch (InvalidMessage $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
        $this->expectException(InvalidMessage::class);
        Crypto::unsealWithAD($raw, self::$recipient->getSecretKey(), 'bad', true);
    }

    /**
     * @throws Exception
     */
    public function testWrongRecipient(): void
    {
        $raw = Crypto::seal(new HiddenString('message'), self::$recipient->getPublicKey());
        $other = KeyFactory::generateEncapsulationKeyPair();
        $this->expectException(InvalidMessage::class);
        Crypto::unseal($raw, $other->getSecretKey());
    }

    /**
     * @throws Exception
     */
    public function testSignaturesAndUpstreamInterop(): void
    {
        $signature = Crypto::sign('message', self::$sender->getSecretKey(), true);
        $this->assertSame(Sodium::CRYPTO_SIGN_MLDSA44_BYTES, strlen($signature));
        $this->assertTrue(Crypto::verify('message', self::$sender->getPublicKey(), $signature, true));
        $this->assertFalse(Crypto::verify('changed', self::$sender->getPublicKey(), $signature, true));
        $this->assertTrue(Sodium::crypto_sign_mldsa44_verify_detached(
            $signature,
            Util::PAE('Halite|v6|Signature', 'message'),
            self::$sender->getPublicKey()->getRawKeyMaterial(),
            true
        ));
        $upstream = Sodium::crypto_sign_mldsa44_detached(
            Util::PAE('Halite|v6|Signature', 'message'),
            self::$sender->getSecretKey()->getExpandedSecretKey()->getString(),
            true
        );
        $this->assertTrue(Crypto::verify('message', self::$sender->getPublicKey(), $upstream, true));
        $this->assertFalse(
            Sodium::crypto_sign_mldsa44_verify_detached(
                $signature,
                'message',
                self::$sender->getPublicKey()->getRawKeyMaterial(), true
            )
        );
        $signature[10] = chr(ord($signature[10]) ^ 1);
        $this->assertFalse(Crypto::verify('message', self::$sender->getPublicKey(), $signature, true));
    }

    public function testInvalidSignatureLength(): void
    {
        $this->expectException(InvalidSignature::class);
        Crypto::verify('message', self::$sender->getPublicKey(), 'short', true);
    }

    public function testUppercaseHexSignature(): void
    {
        $signature = Crypto::sign('message', self::$sender->getSecretKey(), true);
        $hex = strtoupper(bin2hex($signature));
        foreach ([false, Halite::ENCODE_HEX] as $encoding) {
            $this->assertTrue(Crypto::verify('message', self::$sender->getPublicKey(), $hex, $encoding));
        }
    }

    public function testOddLengthHexReachesSignatureLengthCheck(): void
    {
        $this->expectException(InvalidSignature::class);
        Crypto::verify('message', self::$sender->getPublicKey(), 'abc', false);
    }

    public function testInvalidHexEncoding(): void
    {
        $this->expectException(InvalidMessage::class);
        $this->expectExceptionMessage('Invalid character encoding');
        Crypto::unseal('zz', self::$recipient->getSecretKey(), Halite::ENCODE_HEX);
    }

    public function testInvalidEncoding(): void
    {
        $this->expectException(InvalidMessage::class);
        Crypto::unseal('!!!', self::$recipient->getSecretKey());
    }

    public function testMissingSenderSignature(): void
    {
        $sealed = Crypto::seal(new HiddenString('short'), self::$recipient->getPublicKey());
        $this->expectException(InvalidSignature::class);
        Crypto::decrypt($sealed, self::$recipient->getSecretKey(), self::$sender->getPublicKey());
    }

    /**
     * @throws Exception
     */
    public function testConfig(): void
    {
        $this->assertSame('XWing', Crypto::getAsymmetricConfig(Halite::HALITE_VERSION, true)->KEM);
        $this->expectException(InvalidMessage::class);
        Crypto::getAsymmetricConfig("\x31\x42\x05\x01", true);
    }

    /**
     * @throws Exception
     */
    #[TestWith(['abc', 'encrypt'])]
    #[TestWith(['abcd', 'encrypt'])]
    #[TestWith([Halite::HALITE_VERSION, 'unknown'])]
    public function testAsymmetricHeaderErrors(string $header, string $mode): void
    {
        $this->expectException(InvalidMessage::class);
        Config::getConfig($header, $mode);
    }
}
