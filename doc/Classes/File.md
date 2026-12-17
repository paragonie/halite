# File

All methods on `ParagonIE\Halite\File` are static.

Pass a path or a [ReadOnlyFile](Stream/ReadOnlyFile.md) for input and a path or a [MutableFile](Stream/MutableFile.md)
for output. Wrap open handles in the appropriate class before passing them to these methods.

Use separate input and output paths. Encryption and sealing open the destination immediately.

For `decrypt()`, `unseal()` and `asymmetricDecrypt()`, a path destination must be a regular file or a new filename in a
writable directory. Symbolic links are rejected. Halite writes plaintext to a temporary file in that directory and 
renames it into place after verification and writing succeed.

Allow space for the complete plaintext alongside the existing file. The replacement has its own permissions and file
identity.

A caller-supplied `MutableFile` writes directly to its stream. Constructing it from a path can already truncate that 
file. For an open resource, the caller controls its position and lifetime.

For encryption and decryption, supply the same additional authenticated data (`$aad`) on both calls. Halite v6 treats 
`null` and an empty string alike. When reading a file encrypted with Halite 5.2, preserve the original distinction
between omitted AAD and an empty string.

For checksums and signatures, `$encoding` defaults to URL-safe Base64. Pass `true` for raw bytes, `false` for 
hexadecimal, or a `Halite::ENCODE_*` constant. These methods read the whole file and restore the position of a 
user-supplied `ReadOnlyFile`, including when they throw.

## Methods

### `checksum()`

> `checksum($filePath, ?Key $key = null, bool|string $encoding = Halite::ENCODE_BASE64URLSAFE): string`

Calculate a BLAKE2b-512 checksum. The optional key can be an
[AuthenticationKey](Symmetric/AuthenticationKey.md) for a keyed hash or a
[SignaturePublicKey](Asymmetric/SignaturePublicKey.md) for the digest used in file signing.

### `encrypt()`

> `encrypt($input, $output, EncryptionKey $key, ?string $aad = null): int`

Encrypt a file with a shared [EncryptionKey](Symmetric/EncryptionKey.md).
The byte count includes the encrypted payload and authentication tag and excludes the header.

### `decrypt()`

> `decrypt($input, $output, EncryptionKey $key, ?string $aad = null): bool`

Authenticate and decrypt a symmetric file. Returns `true` on success.
Halite v6 accepts the symmetric file formats written by 5.2.0 and 6.0.0.
Version 5.1.5 also wrote the 5.2.0 format.

### `asymmetricEncrypt()`

> `asymmetricEncrypt($input, $output, EncapsKey $recipientPK, SignatureSecretKey $senderSK, ?string $aad = null): int`

Sign with the sender's [SignatureSecretKey](Asymmetric/SignatureSecretKey.md)
and seal to the recipient's [EncapsKey](Asymmetric/EncapsKey.md).
The byte count includes the encrypted signature, encrypted payload and authentication tag.

### `asymmetricDecrypt()`

> `asymmetricDecrypt($input, $output, DecapsKey $recipientSK, SignaturePublicKey $senderPK, ?string $aad = null): bool`

Open the file with the recipient's [DecapsKey](Asymmetric/DecapsKey.md) and
verify the signature with the sender's [SignaturePublicKey](Asymmetric/SignaturePublicKey.md)
before writing the plaintext. Returns `true` on success.

### `seal()`

> `seal($input, $output, EncapsKey $publicKey, ?string $aad = null): int`

Encrypt to the recipient's public key without authenticating a sender.
The byte count includes the encrypted payload and authentication tag and excludes the header.

### `unseal()`

> `unseal($input, $output, DecapsKey $secretKey, ?string $aad = null): bool`

Open a v6 sealed file with the recipient's secret key. Returns `true` on success.
Use `asymmetricDecrypt()` for files created by `asymmetricEncrypt()`.

### `sign()`

> `sign($filename, SignatureSecretKey $secretKey, string|bool $encoding = Halite::ENCODE_BASE64URLSAFE): string`

Create a detached ML-DSA-44 signature over the file digest.

### `verify()`

> `verify($filename, SignaturePublicKey $publicKey, string $signature, string|bool $encoding = Halite::ENCODE_BASE64URLSAFE): bool`

Returns `true` for a valid signature and `false` for a signature that fails
verification. A decoded signature of the wrong length raises `InvalidSignature`.
