<?php
declare(strict_types=1);
namespace ParagonIE\Halite;

use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    InvalidDigestLength,
    InvalidMessage,
    InvalidSignature,
    InvalidType
};
use ParagonIE\Halite\Symmetric\{
    Crypto,
    EncryptionKey
};
use ParagonIE\HiddenString\HiddenString;
use SodiumException;
use TypeError;
use function
    is_string,
    json_decode,
    json_encode,
    setcookie;

/**
 * Class Cookie
 *
 * Secure encrypted cookies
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
final class Cookie 
{
    protected EncryptionKey $key;

    /**
     * Cookie constructor.
     * @param EncryptionKey $key
     */
    public function __construct(EncryptionKey $key)
    {
        $this->key = $key;
    }

    /**
     * Hide this from var_dump(), etc.
     * 
     * @return array
     */
    public function __debugInfo(): array
    {
        return [
            'key' => 'private'
        ];
    }

    /**
     * Fetch a value from an encrypted cookie
     *
     * @param string $name
     *
     * The cookie name is NOT authenticated.
     *
     * @return mixed|null (typically an array)
     *
     * @throws InvalidDigestLength
     * @throws InvalidSignature
     * @throws CannotPerformOperation
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function fetch(
        #[\SensitiveParameter]
        string $name
    ) {
        if (!isset($_COOKIE[$name])) {
            return null;
        }
        try {
            /** @var string|array|int|float|bool $stored */
            $stored = $_COOKIE[$name];
            if (!is_string($stored)) {
                return null;
            }
            $decrypted = Crypto::decrypt($stored, $this->key);
            return json_decode($decrypted->getString(), true);
        } catch (InvalidMessage $e) {
            return null;
        }
    }

    /**
     * Store a value in an encrypted cookie
     *
     * The cookie name is NOT authenticated.
     *
     * @param string $name
     * @param mixed $value
     * @param int $expire    (defaults to 0)
     * @param string $path   (defaults to '/')
     * @param string $domain (defaults to NULL)
     * @param bool $secure   (defaults to TRUE)
     * @param bool $httpOnly (defaults to TRUE)
     * @param string $sameSite (defaults to ''; PHP >= 7.3.0)
     *
     * @return bool False if JSON encoding or setting the cookie fails.
     *
     * @throws InvalidDigestLength
     * @throws CannotPerformOperation
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     *
     * @psalm-suppress InvalidArgument  PHP version incompatibilities
     * @psalm-suppress MixedArgument
     */
    public function store(
        #[\SensitiveParameter]
        string $name,
        #[\SensitiveParameter]
        mixed  $value,
        int    $expire = 0,
        string $path = '/',
        string $domain = '',
        bool   $secure = true,
        bool   $httpOnly = true,
        string $sameSite = ''
    ): bool {
        $json = json_encode($value);
        if ($json === false) {
            return false;
        }
        $val = Crypto::encrypt(new HiddenString($json), $this->key);
        $options = [
            'expires' => (int) $expire,
            'path' => (string) $path,
            'domain' => (string) $domain,
            'secure' => (bool) $secure,
            'httponly' => (bool) $httpOnly,
        ];
        if ($sameSite !== '') {
            $options['samesite'] = (string) $sameSite;
        }
        return setcookie(
            $name,
            $val,
            $options
        );
    }
}
