# EncapsulationKeyPair extends [KeyPair](KeyPair.md)

**Namespace:** `ParagonIE\Halite`

Holds an XWing `DecapsKey` and its `EncapsKey`. The constructor accepts the
secret key alone, or a matching secret/public pair in either order. Incorrect
roles, duplicate keys, and mismatched pairs throw `InvalidKey`.

- `getSecretKey(): DecapsKey`
- `getPublicKey(): EncapsKey`

Use `KeyFactory::generateEncapsulationKeyPair()` or
`KeyFactory::deriveEncapsulationKeyPair()` to create one.
