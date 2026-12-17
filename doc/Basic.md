# Basic Halite Usage

This is the Basic Halite API:

* Encryption
    * Symmetric
        * `Symmetric\Crypto::encrypt`([`HiddenString`](Classes/HiddenString.md), [`EncryptionKey`](Classes/Symmetric/EncryptionKey.md)): `string`
        * `Symmetric\Crypto::encryptWithAD`([`HiddenString`](Classes/HiddenString.md), [`EncryptionKey`](Classes/Symmetric/EncryptionKey.md), `string`): `string`
        * `Symmetric\Crypto::decrypt`(`string`, [`EncryptionKey`](Classes/Symmetric/EncryptionKey.md)): [`HiddenString`](Classes/HiddenString.md)
        * `Symmetric\Crypto::decryptWithAD`(`string`, [`EncryptionKey`](Classes/Symmetric/EncryptionKey.md), `string`): [`HiddenString`](Classes/HiddenString.md)
    * Asymmetric
        * Anonymous
            * `Asymmetric\Crypto::seal`([`HiddenString`](Classes/HiddenString.md), [`EncapsKey`](Classes/Asymmetric/EncapsKey.md)): `string`
            * `Asymmetric\Crypto::unseal`(`string`, [`DecapsKey`](Classes/Asymmetric/DecapsKey.md)): [`HiddenString`](Classes/HiddenString.md)
        * Authenticated
            * `Asymmetric\Crypto::encrypt`([`HiddenString`](Classes/HiddenString.md), [`SignatureSecretKey`](Classes/Asymmetric/SignatureSecretKey.md), [`EncapsKey`](Classes/Asymmetric/EncapsKey.md)): `string`
            * `Asymmetric\Crypto::encryptWithAD`([`HiddenString`](Classes/HiddenString.md), [`SignatureSecretKey`](Classes/Asymmetric/SignatureSecretKey.md), [`EncapsKey`](Classes/Asymmetric/EncapsKey.md), `string`): `string`
            * `Asymmetric\Crypto::decrypt`(`string`, [`DecapsKey`](Classes/Asymmetric/DecapsKey.md), [`SignaturePublicKey`](Classes/Asymmetric/SignaturePublicKey.md)): [`HiddenString`](Classes/HiddenString.md)
            * `Asymmetric\Crypto::decryptWithAD`(`string`, [`DecapsKey`](Classes/Asymmetric/DecapsKey.md), [`SignaturePublicKey`](Classes/Asymmetric/SignaturePublicKey.md), `string`): [`HiddenString`](Classes/HiddenString.md)
* Authentication
    * Symmetric
        * `Symmetric\Crypto::authenticate`(`string`, [`AuthenticationKey`](Classes/Symmetric/AuthenticationKey.md)): `string`
        * `Symmetric\Crypto::verify`(`string`, [`AuthenticationKey`](Classes/Symmetric/AuthenticationKey.md), `string`): `bool`
    * Asymmetric
        * `Asymmetric\Crypto::sign`(`string`, [`SignatureSecretKey`](Classes/Asymmetric/SignatureSecretKey.md)): `string`
        * `Asymmetric\Crypto::verify`(`string`, [`SignaturePublicKey`](Classes/Asymmetric/SignaturePublicKey.md), `string`): `bool`

Most of the other [Halite features](Features.md) build on top of these simple APIs.

## Fundamentals

If you're not sure what any of the terms on this page mean, you might be better
served reading our [guide to cryptography terms and concepts for PHP developers](https://paragonie.com/blog/2015/08/you-wouldnt-base64-a-password-cryptography-decoded).

## Error Handling

Unless stated otherwise, any time Halite encounters invalid data (an attacker
tampered with the ciphertext, you have the wrong decryption key, etc.), Halite
will throw a typed [`Exception`](Classes/Alerts). If you catch one, you should
log the incident and fail closed (i.e. terminate the script gracefully) rather 
than proceeding as if nothing happened.

For authentication functions, Halite will typically just return `false`.

## Encryption

Encryption functions expect your message to be encapsulated in an instance
of the [`HiddenString`](https://github.com/paragonie/hidden-string) class. Decryption functions
will return the decrypted plaintext in a `HiddenString` object.

### Symmetric-Key Encryption

First, you'll need is an encryption key. The easiest way to obtain one is to 
generate it:

```php
use ParagonIE\Halite\KeyFactory;
$enc_key = KeyFactory::generateEncryptionKey();
```

This generates a strong random key. If you'd like to reuse it, you can simply
store it in a file.

```php
if (!KeyFactory::save($enc_key, '/path/to/encryption.key')) {
    throw new RuntimeException('Could not save the encryption key');
}
```

Later, you can load it like so:

```php
$enc_key = KeyFactory::loadEncryptionKey('/path/to/encryption.key');
```

Or if you want to store it in a string, rather than on the filesystem:

```php
$key_hex = KeyFactory::export($enc_key)->getString();
```

and get it back later

```php
$enc_key = KeyFactory::importEncryptionKey(new HiddenString($key_hex));
```

--------------------------------------------------------------------------------

**Encryption** should be rather straightforward:

```php
use ParagonIE\HiddenString\HiddenString;

$ciphertext = \ParagonIE\Halite\Symmetric\Crypto::encrypt(
    new HiddenString(
        "Your message here. Any string content will do just fine."
    ),
    $enc_key
);
```

By default, `Crypto::encrypt()` will return a base64url-encoded string. If you
want raw binary, simply pass `true` as the third argument (similar to the API
used by PHP's `hash()` function).

The inverse operation, **decryption** is congruent:

```php
$plaintext = \ParagonIE\Halite\Symmetric\Crypto::decrypt(
    $ciphertext,
    $enc_key
);
```

The important thing to keep in mind is that `$enc_key` is not a string, it is an
instance of `\ParagonIE\Halite\Symmetric\EncryptionKey`.

If you're attempting to decrypt a raw binary string rather than a hex-encoded
string, pass `true` to the third argument of `Crypto::decrypt`.

#### Additional Associated Data

Sometimes encrypting a message isn't sufficient protection, and you also want to
bind an encrypted message to some context. Usually, this happens when you're concerned
with Confused Deputy Attacks.

The simplest way to accomplish this is to use Halite's `EncryptWithAD()` and `DecryptWithAD()`
methods.

**Note:** The Additional Associated Data is **NOT** stored in the encrypted message.
You must manage these strings yourself to ensure successful decryption.

```php
use ParagonIE\HiddenString\HiddenString;

$ad = 'Additional data that must be passed to both encrypt and decrypt calls';

$ciphertext = \ParagonIE\Halite\Symmetric\Crypto::encryptWithAD(
    new HiddenString(
        "Your message here. Any string content will do just fine."
    ),
    $enc_key,
    $ad
);
```

This string must also be provided in the other direction:

```php
$plaintext = \ParagonIE\Halite\Symmetric\Crypto::decryptWithAD(
    $ciphertext,
    $enc_key,
    $ad
);
```

This will not succeed:

```php
try {
    \ParagonIE\Halite\Symmetric\Crypto::decryptWithAD(
        $ciphertext,
        $enc_key,
        'Incorrect String'
    );
} catch (\ParagonIE\Halite\Alerts\HaliteAlert $ex) {
    var_dump($ex->getMessage());
    exit;
}
```

### Authenticated Asymmetric-Key Encryption (Encrypting)

Alice signs with her ML-DSA-44 secret key and encrypts to Bob's XWing public key.
They exchange the corresponding public keys through an authenticated channel.
Signing and encapsulation keys are independent. Export only the public keys for
exchange. Passing a whole key pair to `KeyFactory::export()` exports its secret key.

```php
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Asymmetric\Crypto;
use ParagonIE\HiddenString\HiddenString;

$alice = KeyFactory::generateSignatureKeyPair();
$bob = KeyFactory::generateEncapsulationKeyPair();

// Exchange these two exports over the authenticated channel
$aliceExport = KeyFactory::export($alice->getPublicKey());
$bobExport = KeyFactory::export($bob->getPublicKey());
$alicePublic = KeyFactory::importSignaturePublicKey($aliceExport);
$bobPublic = KeyFactory::importEncapsKey($bobExport);
$aad = 'conversation identifier';

$ciphertext = Crypto::encryptWithAD(
    new HiddenString('Hello Bob'),
    $alice->getSecretKey(),
    $bobPublic,
    $aad
);

$plaintext = Crypto::decryptWithAD(
    $ciphertext,
    $bob->getSecretKey(),
    $alicePublic,
    $aad
);
```

`encrypt()` and `decrypt()` use empty AAD.

### Anonymous Asymmetric-Key Encryption (Sealing)

A sealing interface is one where you encrypt a message with a public key, such
that only the person possessing the corresponding secret key can decrypt it.

If you wish to seal information, you only need one keypair rather than two:

```php
$seal_keypair = \ParagonIE\Halite\KeyFactory::generateEncapsulationKeyPair();
$seal_secret = $seal_keypair->getSecretKey();
$seal_public = $seal_keypair->getPublicKey();
```

You want to only keep `$seal_public` stored outside of the trusted environment.

--------------------------------------------------------------------------------

**Encrypting** an anonymous message:

```php
use ParagonIE\HiddenString\HiddenString;

$sealed = \ParagonIE\Halite\Asymmetric\Crypto::seal(
    new HiddenString(
        "Your message here. Any string content will do just fine."
    ),
    $seal_public
);
```

This defaults to URL-safe Base64 output. If you desire raw
binary, you can pass an optional `true` as the third argument to
`Crypto::seal()`.

**Decrypting** an anonymous message:

```php
$opened = \ParagonIE\Halite\Asymmetric\Crypto::unseal(
    $sealed,
    $seal_secret
);
```

## Authentication

### Symmetric-Key Authentication

Symmetric-key authentication is useful if you'd like to authenticate, but not
encrypt, some information that you transfer over a network or share with your
end users.

First, you will need an appropriate key. The easiest way to get one is to simply
generate one randomly then store it for reuse (similar to secret-key encryption
above):

```php
$auth_key = \ParagonIE\Halite\KeyFactory::generateAuthenticationKey();
```

--------------------------------------------------------------------------------

**Authenticating** a message:

```php
// MAC stands for Message Authentication Code
$mac = \ParagonIE\Halite\Symmetric\Crypto::authenticate(
    "Your message here. Any string content will do just fine.",
    $auth_key
);
```

**Verifying** a message, given the message and a message authentication code:

```php
$valid = \ParagonIE\Halite\Symmetric\Crypto::verify(
    "Your message here. Any string content will do just fine.",
    $auth_key,
    $mac
);
if ($valid) {
    // Success!
}
```

By default, `$mac` uses URL-safe Base64. If you need a raw binary string, pass
`true` as the third (optional) argument to `Crypto::authenticate()`. You will 
also need to pass `true` as the fourth (optional) argument in `Crypto::verify()`.

### Asymmetric-Key Authentication (Digital Signatures)

As with anonymous asymmetric-key encryption, you only need one keypair and you
only give out your public key.

```php
$sign_keypair = \ParagonIE\Halite\KeyFactory::generateSignatureKeyPair();
$sign_secret = $sign_keypair->getSecretKey();
$sign_public = $sign_keypair->getPublicKey();
```

--------------------------------------------------------------------------------

**Signing** a message with a secret key:

```php
$signature = \ParagonIE\Halite\Asymmetric\Crypto::sign(
    "Your message here. Any string content will do just fine.",
    $sign_secret
);
```

**Verifying** the signature of a message with its corresponding public key:

```php
$valid = \ParagonIE\Halite\Asymmetric\Crypto::verify(
    "Your message here. Any string content will do just fine.",
    $sign_public,
    $signature
);
```

Signatures use URL-safe Base64 by default. Pass `true` for raw bytes or `false` for hexadecimal.
