# KeyFactory (abstract)

**Namespace**: `\ParagonIE\Halite`

A factory class responsible for the creation and persistence of cryptography
keys.

## Methods

### `generateAuthenticationKey()`

> `public static` generateAuthenticationKey(): [`AuthenticationKey`](Symmetric/AuthenticationKey.md)

Generate an authentication key (symmetric-key cryptography).
    
### `generateEncryptionKey()`

> `public static` generateEncryptionKey(): [`EncryptionKey`](Symmetric/EncryptionKey.md)

Generate an encryption key (symmetric-key cryptography).

### `generateEncapsulationKeyPair()`

> `public static` generateEncapsulationKeyPair(): [`EncapsulationKeyPair`](EncapsulationKeyPair.md)

Generate a key pair for public key encryption.

### `generateSignatureKeyPair()`

> `public static` generateSignatureKeyPair(): [`SignatureKeyPair`](SignatureKeyPair.md)

Generate a key pair for public key digital signatures.

### `deriveAuthenticationKey()`

> `public static` deriveAuthenticationKey(`HiddenString $password`, `string $salt`, `string $level`): [`AuthenticationKey`](Symmetric/AuthenticationKey.md)

Derive a symmetric authentication key from a password and salt.

Acceptable values for `$level`:

* `KeyFactory::INTERACTIVE` - default
* `KeyFactory::MODERATE` - takes one to two seconds (depending on hardware)
* `KeyFactory::SENSITIVE` - takes several seconds; recommended for mission critical cryptography keys
    
### `deriveEncryptionKey()`

> `public static` deriveEncryptionKey(`HiddenString $password`, `string $salt`, `string $level`): [`EncryptionKey`](Symmetric/EncryptionKey.md)

Derive a symmetric encryption key from a password and salt.

### `deriveEncapsulationKeyPair()`

> `public static` deriveEncapsulationKeyPair(`HiddenString $password`, `string $salt`, `string $level`): [`EncapsulationKeyPair`](EncapsulationKeyPair.md)

Derive an asymmetric encryption key pair from a password and salt.

### `deriveSignatureKeyPair()`

> `public static` deriveSignatureKeyPair(`HiddenString $password`, `string $salt`, `string $level`): [`SignatureKeyPair`](SignatureKeyPair.md)

Derive an asymmetric signature key pair from a password and salt.

### `loadAuthenticationKey()`

> `public static` loadAuthenticationKey(`string $filePath`): [`AuthenticationKey`](Symmetric/AuthenticationKey.md)

Load an `AuthenticationKey` from a file.

### `loadEncryptionKey()`

> `public static` loadEncryptionKey(`string $filePath`): [`EncryptionKey`](Symmetric/EncryptionKey.md)

Load an `EncryptionKey` from a file.

### `loadEncapsulationKeyPair()`

> `public static` loadEncapsulationKeyPair(`string $filePath`): [`EncapsulationKeyPair`](EncapsulationKeyPair.md)

Load an `EncapsulationKeyPair` from a file.

### `loadSignatureKeyPair()`

> `public static` loadSignatureKeyPair(`string $filePath`): [`SignatureKeyPair`](SignatureKeyPair.md)

Load an `SignatureKeyPair` from a file.

### Exporting and importing keys

`KeyFactory::export($key)` returns a `HiddenString` containing checksummed hexadecimal data.

The checksum does not encrypt the key or authenticate its origin. Keep secret exports in private storage. Passing a key
pair exports the secret key. To share a public key, export `$pair->getPublicKey()` and authenticate the exchange. Use
`importEncapsKey()` or `importSignaturePublicKey()` for public exports, and `loadEncapsKey()` or 
`loadSignaturePublicKey()` for files.

Legacy symmetric exports lack a role tag. Choose `importEncryptionKey()` or `importAuthenticationKey()` according to the
key's original use, then re-export the result to record that role in v6. The low-level `getKeyDataFromString()` accepts 
decoded binary exports and returns raw bytes.

### `save()`

> `public static` save(`Key|KeyPair $key`, `string $filename = ''`): `bool`

Supply a nonempty filename. Check for `true` before using a newly generated key.

> [!IMPORTANT]
> Halite doesn't perform any extraneous steps to change permission bits. You are responsible for filesystem permissions.
> Use [`umask()`](https://www.php.net/umask) to control which bits get set on write, or 
> [`chmod()`](https://www.php.net/chmod) after writing the key file.

```php
<?php
$example = ParagonIE\Halite\KeyFactory::generateEncryptionKey();

// Set umask to restrict access to local user:
umask(0077);
$saved = \ParagonIE\Halite\KeyFactory::save($example, '/path/to/key');
if (!$saved) {
    die('File save was not successful!');
}

// Alternatively, an explicit chmod() call does the trick:
chmod('/path/to/key', 0600);
```

Instead of saving to a filesystem, we recommend [exporting as strings](#exporting-and-importing-keys) and persisting
in a manner that conforms to your own needs and threat models (e.g., encrypting with a KMS wrapping key and storing the
encrypted data key in SQL).
