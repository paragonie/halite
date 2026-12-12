# EncapsKey extends [PublicKey](PublicKey.md)

**Namespace:** `ParagonIE\Halite\Asymmetric`

An XWing encapsulation public key (1216 bytes). Construct it from `HiddenString`
or obtain it from `KeyFactory::generateEncapsulationKeyPair()->getPublicKey()`.
Use it with string/file `seal` or as the recipient key for authenticated encryption.
