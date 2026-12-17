# ReadOnlyFile

**Namespace**: `\ParagonIE\Halite\Stream`

This represents a file that we are reading from, which should never be altered
while our cryptography operations are being performed.

## Constants

```php
    const ALLOWED_MODES = ['rb'];
    // PHP's fread() buffer is set to 8192 by default
    const CHUNK = 8192;
```

## Properties

* `$fp` (private) - File pointer
* `int $pos` (private) - Position within the stream (via `ftell()`)
* `array $stat` (private) - Statistics about the file (via `fstat()`)

## Methods

### Constructor

Arguments:

* `$file` - Either a string containing a file location or a resource (file 
  handle opened by `fopen()`)

### `getHash()`

> `public` getHash() : `string`

Reads the current contents from the beginning and returns the 32-byte binary BLAKE2b-256
digest. The stream position is restored. Recompute saved digests when upgrading to v6.

### `readBytes()`

> `public` readBytes(`int $num`) : `string`

Read the desired number of bytes from the internal stream, preventing partial
reads. Also performs runtime checks to prevent TOCTOU attacks (race conditions).

### `remainingBytes()`

> `public` remainingBytes() : `int`

Returns the number of bytes between the current location and the end of the 
stream.

### `reset()`

> `public` reset(`int $i = 0`)

A failed seek leaves the cached cursor unchanged. After a successful seek past EOF,
`remainingBytes()` returns zero.

### `toctouTest()`

> `public` toctouTest()

Verifies that the file location (`ftell($this->fp)`) has not diverged from our
current location (`$this->pos`), and that the file size has not changed.

### `writeBytes()`

> `public `writeBytes(`string $buf`, `int $num = null`)

Throws `FileAccessDenied`.