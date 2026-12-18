# Cookie

**Namespace**: `\ParagonIE\Halite`

Encrypted cookie storage, powered by our [symmetric-key cryptography](Symmetric/Crypto.md).

## Properties

### protected `$key`

Stores the encryption key for this instance of `Cookie`.

## Methods

### Constructor

Arguments:

* [`EncryptionKey $key`](Symmetric/EncryptionKey.md) - The key used for symmetric-key encryption

### `fetch()`

> `public` fetch(`string $name`)

Fetch the decoded value. A missing, malformed or unauthenticated cookie returns `null`.

### `store()`

> `public` store(`string $name`, `mixed $value`, `int $expire = 0`, `string $path = '/'`, `string $domain = ''`, `boolean $secure = true`, `boolean $httpOnly = true`, `string $sameSite = ''`): `bool`

Encode the value as JSON, encrypt it and set the cookie. If JSON encoding fails,
the method returns `false` without sending a cookie header. Check the return value before continuing.

The cookie name is NOT authenticated.
