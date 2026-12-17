<?php
declare(strict_types=1);
namespace ParagonIE\Halite\Stream;

use ParagonIE\ConstantTime\Binary;
use ParagonIE\Halite\Contract\StreamInterface;
use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    FileAccessDenied,
    FileError,
    FileModified,
    InvalidType,
};
use ParagonIE\Halite\Key;
use SodiumException;
use TypeError;
use const
    SEEK_SET,
    SODIUM_CRYPTO_GENERICHASH_BYTES;
use function
    clearstatcache,
    fclose,
    fopen,
    fread,
    fseek,
    fstat,
    ftell,
    in_array,
    is_readable,
    is_resource,
    is_string,
    sodium_crypto_generichash_init,
    sodium_crypto_generichash_update,
    sodium_crypto_generichash_final,
    stream_get_meta_data;

/**
 * Class ReadOnlyFile
 *
 * This library makes heavy use of return-type declarations,
 * which are a PHP 7 only feature. Read more about them here:
 *
 * @ref https://www.php.net/manual/en/functions.returning-values.php#functions.returning-values.type-declaration
 *
 * @package ParagonIE\Halite\Stream
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/en-US/MPL/2.0/.
 */
class ReadOnlyFile implements StreamInterface
{
    const array ALLOWED_MODES = ['rb'];
    const int CHUNK = 8192; // PHP's fread() buffer is set to 8192 by default

    private bool $closeAfter = false;

    /**
     * @var resource
     */
    private $fp;

    private int $pos = 0;
    private string $hashKey;
    private array $stat = [];

    /**
     * ReadOnlyFile constructor.
     *
     * @param string|resource $file
     * @param Key|null $key
     *
     * @throws FileAccessDenied
     * @throws FileError
     * @throws InvalidType
     * @throws SodiumException
     * @throws TypeError
     * @psalm-suppress RedundantConditionGivenDocblockType
     */
    public function __construct($file, ?Key $key = null)
    {
        if (is_string($file)) {
            if (!is_readable($file)) {
                throw new FileAccessDenied(
                    'Could not open file for reading'
                );
            }
            $fp = fopen($file, 'rb');
            // @codeCoverageIgnoreStart
            if (!is_resource($fp)) {
                throw new FileAccessDenied(
                    'Could not open file for reading'
                );
            }
            // @codeCoverageIgnoreEnd
            $this->fp = $fp;

            $this->closeAfter = true;
            $this->pos = 0;
            $this->stat = $this->fstat();
        } elseif (is_resource($file)) {
            /** @var array<string, string> $metadata */
            $metadata = stream_get_meta_data($file);
            if (!in_array($metadata['mode'], (array) static::ALLOWED_MODES, true)) {
                throw new FileAccessDenied(
                    'Resource is in ' . $metadata['mode'] . ' mode, which is not allowed.'
                );
            }
            $this->fp = $file;
            $this->pos = ftell($this->fp);
            $this->stat = $this->fstat();
        } else {
            throw new InvalidType(
                'Argument 1: Expected a filename or resource'
            );
        }
        // @codeCoverageIgnoreStart
        $this->hashKey = !empty($key)
            ? $key->getRawKeyMaterial()
            : '';
        // @codeCoverageIgnoreEnd
    }

    /**
     * Make sure we invoke $this->close()
     */
    public function __destruct()
    {
        $this->close();
    }

    /**
     * Close the file handle.
     * @return void
     *
     * @psalm-suppress InvalidPropertyAssignmentValue
     */
    public function close(): void
    {
        if ($this->closeAfter) {
            $this->closeAfter = false;
            fclose($this->fp);
            clearstatcache();
        }
    }

    /**
     * Calculate a BLAKE2b hash of a file
     *
     * @return string
     *
     * @throws SodiumException
     * @throws FileModified
     * @throws FileError
     */
    public function getHash(): string
    {
        $this->toctouTest();
        $position = $this->pos;
        if (fseek($this->fp, 0, SEEK_SET) !== 0) {
            throw new FileError('Could not rewind file');
        }
        try {
            $h = sodium_crypto_generichash_init($this->hashKey, SODIUM_CRYPTO_GENERICHASH_BYTES);
            $remaining = (int) $this->stat['size'];
            while ($remaining > 0) {
                $chunk = fread($this->fp, min(self::CHUNK, $remaining));
                if ($chunk === false || $chunk === '') {
                    throw new FileError('Could not read file');
                }
                sodium_crypto_generichash_update($h, $chunk);
                $remaining -= Binary::safeStrlen($chunk);
            }
            return sodium_crypto_generichash_final($h, SODIUM_CRYPTO_GENERICHASH_BYTES);
        } finally {
            if (ftell($this->fp) !== $position && fseek($this->fp, $position, SEEK_SET) !== 0) {
                throw new FileError('Could not restore file position');
            }
        }
    }

    /**
     * Where are we in the buffer?
     *
     * @return int
     */
    public function getPos(): int
    {
        return $this->pos;
    }

    /**
     * How big is this buffer?
     *
     * @return int
     */
    public function getSize(): int
    {
        return (int) $this->stat['size'];
    }

    /**
     * Get information about the stream.
     *
     * @return array
     */
    public function getStreamMetadata(): array
    {
        return stream_get_meta_data($this->fp);
    }

    /**
     * Read from a stream; prevent partial reads (also uses run-time testing to
     * prevent partial reads -- you can turn this off if you need performance
     * and aren't concerned about race condition attacks, but this isn't a
     * decision to make lightly!)
     *
     * @param int $num
     * @param bool $skipTests  Only set this to TRUE if you're absolutely sure
     *                         that you don't want to defend against TOCTOU /
     *                         race condition attacks on the filesystem!
     *
     * @return string
     *
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileModified
     */
    public function readBytes(int $num, bool $skipTests = false): string
    {
        // @codeCoverageIgnoreStart
        if ($num < 0) {
            throw new CannotPerformOperation('num < 0');
        } elseif ($num === 0) {
            return '';
        }
        if (($this->pos + $num) > $this->stat['size']) {
            throw new CannotPerformOperation('Out-of-bounds read');
        }
        $buf = '';
        // @codeCoverageIgnoreEnd
        $remaining = $num;
        if (!$skipTests) {
            $this->toctouTest();
        }
        do {
            // @codeCoverageIgnoreStart
            if ($remaining <= 0) {
                break;
            }
            // @codeCoverageIgnoreEnd
            $read = fread($this->fp, $remaining);
            if ($read === false || $read === '') {
                // @codeCoverageIgnoreStart
                throw new FileAccessDenied(
                    'Could not read from the file'
                );
                // @codeCoverageIgnoreEnd
            }
            $buf .= $read;
            $readSize = Binary::safeStrlen($read);
            $this->pos += $readSize;
            $remaining -= $readSize;
        } while ($remaining > 0);
        return $buf;
    }

    /**
     * Get number of bytes remaining
     *
     * @return int
     */
    public function remainingBytes(): int
    {
        return max(0, (int) $this->stat['size'] - $this->pos);
    }

    /**
     * Set the current cursor position to the desired location
     *
     * @param int $position
     *
     * @return bool
     *
     * @throws CannotPerformOperation
     */
    public function reset(int $position = 0): bool
    {
        if ($position >= 0 && fseek($this->fp, $position, SEEK_SET) === 0) {
            $this->pos = $position;
            return true;
        }
        // @codeCoverageIgnoreStart
        throw new CannotPerformOperation(
            'fseek() failed'
        );
        // @codeCoverageIgnoreEnd
    }

    /**
     * Check that the stream position and size have not changed externally.
     *
     * @return void
     *
     * @throws FileModified
     */
    public function toctouTest(): void
    {
        if (ftell($this->fp) !== $this->pos) {
            // @codeCoverageIgnoreStart
            throw new FileModified(
                'Read-only file has been modified since it was opened for reading'
            );
            // @codeCoverageIgnoreEnd
        }
        $stat = $this->fstat();
        if ($stat['size'] !== $this->stat['size']) {
            throw new FileModified(
                'Read-only file has been modified since it was opened for reading'
            );
        }
    }

    /**
     * This is a meaningless operation for a Read-Only File!
     *
     * @param string $buf
     * @param ?int $num (number of bytes)
     *
     * @return int
     *
     * @throws FileAccessDenied
     */
    public function writeBytes(string $buf, ?int $num = null): int
    {
        unset($buf);
        unset($num);
        throw new FileAccessDenied(
            'This is a read-only file handle.'
        );
    }

    /**
     * Wraps fstat to allow calculation of file-size on stream wrappers.
     *
     * @return array
     */
    private function fstat() : array {
      $stat = fstat($this->fp);
      if ($stat) {
        return $stat;
      }
      // The resource is remote or a stream wrapper like php://input
      $stat = [
        'size' => 0,
      ];
      fseek($this->fp, 0);
      while (!feof($this->fp)) {
        $stat['size'] += Binary::safeStrlen(fread($this->fp, self::CHUNK));
      }
      fseek($this->fp, $this->pos);
      return $stat;
    }
}
