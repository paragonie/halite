# Asymmetric Crypto

**Namespace:** `ParagonIE\Halite\Asymmetric`

All methods are static. String output defaults to URL-safe Base64. Pass `true`
for raw bytes or a `Halite::ENCODE_*` constant for another encoding.

| Method | Arguments before optional encoding | Result |
|---|---|---|
| `seal` | `HiddenString $plaintext, EncapsKey $publicKey` | `string` |
| `sealWithAD` | `HiddenString $plaintext, EncapsKey $publicKey, string $additionalData = ''` | `string` |
| `unseal` | `string $ciphertext, DecapsKey $privateKey` | `HiddenString` |
| `unsealWithAD` | `string $ciphertext, DecapsKey $privateKey, string $additionalData = ''` | `HiddenString` |
| `encrypt` | `HiddenString $plaintext, SignatureSecretKey $ourPrivateKey, EncapsKey $theirPublicKey` | `string` |
| `encryptWithAD` | same arguments as `encrypt`, followed by `string $additionalData = ''` | `string` |
| `decrypt` | `string $ciphertext, DecapsKey $ourPrivateKey, SignaturePublicKey $theirPublicKey` | `HiddenString` |
| `decryptWithAD` | same arguments as `decrypt`, followed by `string $additionalData = ''` | `HiddenString` |
| `sign` | `string $message, SignatureSecretKey $privateKey` | `string` |
| `verify` | `string $message, SignaturePublicKey $publicKey, string $signature` | `bool` |
| `signAndEncrypt` | `HiddenString $message, SignatureSecretKey $secretKey, EncapsKey $recipientPublicKey` | `string` |
| `verifyAndDecrypt` | `string $ciphertext, SignaturePublicKey $senderPublicKey, DecapsKey $givenSecretKey` | `HiddenString` |

`signAndEncrypt` and `verifyAndDecrypt` wrap `encrypt` and `decrypt`.
