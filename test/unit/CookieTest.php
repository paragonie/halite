<?php
declare(strict_types=1);

use ParagonIE\Halite\Alerts\InvalidMessage;
use ParagonIE\Halite\Cookie;
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Password;
use ParagonIE\Halite\Symmetric\Crypto;
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class CookieTest extends TestCase
{
    /**
     * @throws Exception
     */
    public function testFetch(): void
    {
        $key = KeyFactory::generateEncryptionKey();
        $cookie = new Cookie($key);
        $name = 'halite-test';
        $original = $_COOKIE;
        try {
            unset($_COOKIE[$name]);
            $this->assertNull($cookie->fetch($name));
            foreach (['short', 'plain text', 'MUIGA!!!', ['array'], base64_encode("\x31\x42\x05\x00old")] as $value) {
                $_COOKIE[$name] = $value;
                $this->assertNull($cookie->fetch($name));
            }
            $_COOKIE[$name] = Crypto::encrypt(new HiddenString('{"item":42}'), $key);
            $this->assertSame(['item' => 42], $cookie->fetch($name));
        } finally {
            $_COOKIE = $original;
        }
    }

    /**
     * @throws Exception
     */
    public function testUnencodableValuesAreRejectedBeforeSendingHeaders(): void
    {
        $cookie = new Cookie(KeyFactory::generateEncryptionKey());
        $this->assertFalse($cookie->store('halite-test', NAN));
        $this->assertFalse($cookie->store('halite-test', "\xff"));
    }

    /**
     * @throws Exception
     */
    public function testMalformedPasswordEncoding(): void
    {
        $this->expectException(InvalidMessage::class);
        Password::needsRehash('MUIGA!!!', KeyFactory::generateEncryptionKey());
    }

    /**
     * @throws Exception
     */
    #[RunInSeparateProcess]
    public function testStoreJsonCookie(): void
    {
        $cookie = new Cookie(KeyFactory::generateEncryptionKey());
        self::assertTrue($cookie->store('example', ['item' => 42]));
        self::assertTrue($cookie->store('options', 'test', sameSite: 'Strict'));
    }

    public function testCookieDebugOutput(): void
    {
        $cookie = new Cookie(KeyFactory::generateEncryptionKey());
        self::assertSame(['key' => 'private'], $cookie->__debugInfo());
    }
}
