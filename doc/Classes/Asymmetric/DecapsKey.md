# DecapsKey extends [SecretKey](SecretKey.md)

**Namespace:** `ParagonIE\Halite\Asymmetric`

An XWing decapsulation secret seed (32 bytes), held in `HiddenString`.
`derivePublicKey(): EncapsKey` reconstructs and caches the encapsulation key.
Use it with string/file `unseal` or as the recipient key for authenticated decryption.
Its bytes must never be imported from an old X25519 key export.
