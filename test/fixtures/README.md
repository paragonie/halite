# Symmetric v6 reference vectors

All values in `symmetric-v6.json` are hex-encoded bytes. The keys and nonces are public test data.

The vectors were calculated independently using libsodium's `crypto_stream_xchacha20_xor`. The tests read the fixed 
outputs directly.

* The master key, salt and standalone authentication key are 32 consecutive bytes starting at `00`, `20` and `80` 
  respectively.
* The extraction step hashes the master key with BLAKE2b-256 keyed by 32 zero bytes. Each expansion uses the result as
  the key for BLAKE2b-256 over the label, salt and byte `01`. The labels are `Halite|EncryptionKey` and
  `AuthenticationKeyFor_|Halite`.
* The two cases cover empty input and a binary payload with binary associated data. Message nonces start at `40` and
  `58`, file nonces at `a0` and `b8`. Each nonce contains 24 consecutive bytes.
* Message headers contain `31420600`, salt and nonce. File headers contain `31410600`, nonce and salt. For both formats,
  append the XChaCha20 ciphertext and the BLAKE2b-512 tag keyed by the authentication subkey. The tag covers the three
  header fields in wire order, associated data and ciphertext. Prefix the field count and each field's byte length as
  unsigned little-endian 64-bit integers.
* The standalone checksum and MAC cover plaintext using unkeyed BLAKE2b-512 and BLAKE2b-512 keyed by the standalone
  authentication key, respectively. Key exports use `31400600`, a one-byte role (`01` for authentication or `02` for
  encryption), the raw key and an unkeyed BLAKE2b-512 checksum of the preceding bytes.
