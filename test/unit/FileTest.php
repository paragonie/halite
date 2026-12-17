<?php
declare(strict_types=1);

use ParagonIE\Halite\Asymmetric\DecapsKey;
use ParagonIE\Halite\File;
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Stream\{
    MutableFile,
    ReadOnlyFile,
    WeakReadOnlyFile
};
use ParagonIE\Halite\Symmetric\EncryptionKey;
use ParagonIE\Halite\Util;
use ParagonIE\Halite\Alerts as CryptoException;
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Random\RandomException;

final class FileTest extends TestCase
{

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws RandomException
     * @throws SodiumException
     */
    public function testPlaintextPathPublishedOnlyOnSuccess(): void
    {
        $directory = sys_get_temp_dir() . '/halite-' . bin2hex(random_bytes(8));
        mkdir($directory, 0700);
        $ciphertext = $directory . '/ciphertext';
        $output = $directory . '/output';
        $key = KeyFactory::generateEncryptionKey();
        try {
            File::encrypt(__DIR__ . '/tmp/paragon_avatar.png', $ciphertext, $key, 'metadata');
            try {
                File::decrypt($ciphertext, $output, $key, 'wrong');
                $this->fail('Unexpected decryption success');
            } catch (CryptoException\InvalidMessage) {
                $this->assertFileDoesNotExist($output);
                $this->assertSame(['.', '..', 'ciphertext'], scandir($directory));
            }
            File::decrypt($ciphertext, $output, $key, 'metadata');
            $this->assertFileEquals(__DIR__ . '/tmp/paragon_avatar.png', $output);
            $this->assertSame(['.', '..', 'ciphertext', 'output'], scandir($directory));
        } finally {
            if (is_file($output)) { unlink($output); }
            if (is_file($ciphertext)) { unlink($ciphertext); }
            rmdir($directory);
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testAsymmetricEncryptionReadsEachPayloadByteOnce(): void
    {
        $input = new class(__DIR__ . '/tmp/paragon_avatar.png') extends ReadOnlyFile {
            public int $bytesRead = 0;

            public function readBytes(int $num, bool $skipTests = false): string
            {
                $bytes = parent::readBytes($num, $skipTests);
                $this->bytesRead += strlen($bytes);
                return $bytes;
            }
        };
        $input->reset(5);
        $expected = substr(file_get_contents(__DIR__ . '/tmp/paragon_avatar.png'), 5);
        $sender = KeyFactory::generateSignatureKeyPair();
        $recipient = KeyFactory::generateEncapsulationKeyPair();
        $sealed = tmpfile();
        $output = tmpfile();
        try {
            File::asymmetricEncrypt($input, new MutableFile($sealed), $recipient->getPublicKey(), $sender->getSecretKey());
            $this->assertSame(strlen($expected), $input->bytesRead);
            rewind($sealed);
            File::asymmetricDecrypt(
                new WeakReadOnlyFile($sealed),
                new MutableFile($output),
                $recipient->getSecretKey(),
                $sender->getPublicKey()
            );
            rewind($output);
            $this->assertSame($expected, stream_get_contents($output));
        } finally {
            fclose($sealed);
            fclose($output);
        }
    }

    public function setUp(): void
    {
        chmod(__DIR__.'/tmp/', 0777);
        if (!\extension_loaded('sodium')) {
            $this->markTestSkipped('Libsodium not installed');
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testAsymmetricEncrypt(): void
    {
        touch(__DIR__.'/tmp/paragon_avatar.a-encrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.a-encrypted.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.a-encrypted-aad.png');
        chmod(__DIR__.'/tmp/paragon_avatar.a-encrypted-aad.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.a-decrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.a-decrypted.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.a-decrypted-aad.png');
        chmod(__DIR__.'/tmp/paragon_avatar.a-decrypted-aad.png', 0777);

        $alice = KeyFactory::generateSignatureKeyPair();
        $aliceSecret = $alice->getSecretKey();
        $alicePublic = $alice->getPublicKey();
        $bob = KeyFactory::generateEncapsulationKeyPair();
        $bobSecret = $bob->getSecretKey();
        $bobPublic = $bob->getPublicKey();

        File::asymmetricEncrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.a-encrypted.png',
            $bobPublic,
            $aliceSecret
        );
        File::asymmetricDecrypt(
            __DIR__.'/tmp/paragon_avatar.a-encrypted.png',
            __DIR__.'/tmp/paragon_avatar.a-decrypted.png',
            $bobSecret,
            $alicePublic
        );
        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.png'),
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.a-decrypted.png')
        );

        $encrypted = __DIR__.'/tmp/paragon_avatar.a-encrypted-aad.png';
        $output = __DIR__.'/tmp/paragon_avatar.a-decrypted-aad.png';
        $aad = 'Halite v6 test';
        File::asymmetricEncrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            $encrypted,
            $bobPublic,
            $aliceSecret,
            $aad
        );

        try {
            File::asymmetricDecrypt($encrypted, $output, $bobSecret, $alicePublic);
            $this->fail('Decryption succeeded without the required associated data');
        } catch (CryptoException\InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }
        file_put_contents($output, 'original');
        try {
            File::asymmetricDecrypt(
                $encrypted,
                $output,
                $bobSecret,
                KeyFactory::generateSignatureKeyPair()->getPublicKey(),
                $aad
            );
            $this->fail('Decryption succeeded with the wrong sender');
        } catch (CryptoException\InvalidSignature $ex) {
            $this->assertSame('Invalid sender signature', $ex->getMessage());
        }
        $this->assertSame('original', file_get_contents($output));
        File::asymmetricDecrypt($encrypted, $output, $bobSecret, $alicePublic, $aad);
        $this->assertFileEquals(__DIR__.'/tmp/paragon_avatar.png', $output);

        unlink(__DIR__.'/tmp/paragon_avatar.a-encrypted.png');
        unlink(__DIR__.'/tmp/paragon_avatar.a-decrypted.png');
        unlink($encrypted);
        unlink($output);
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testEncrypt(): void
    {
        touch(__DIR__.'/tmp/paragon_avatar.encrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.encrypted.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.decrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.decrypted.png', 0777);

        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.encrypted.png',
            $key
        );

        File::decrypt(
            __DIR__.'/tmp/paragon_avatar.encrypted.png',
            __DIR__.'/tmp/paragon_avatar.decrypted.png',
            $key
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.decrypted.png'
        );
        unlink(__DIR__.'/tmp/paragon_avatar.encrypted.png');
        unlink(__DIR__.'/tmp/paragon_avatar.decrypted.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testEncryptWithAAD()
    {
        touch(__DIR__.'/tmp/paragon_avatar.encrypted-aad.png');
        chmod(__DIR__.'/tmp/paragon_avatar.encrypted-aad.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.decrypted-aad.png');
        chmod(__DIR__.'/tmp/paragon_avatar.decrypted-aad.png', 0777);

        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        $aad = "Additional associated data";

        File::encrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.encrypted-aad.png',
            $key,
            $aad
        );
        file_put_contents(__DIR__.'/tmp/paragon_avatar.decrypted-aad.png', 'preserve');
        try {
            File::decrypt(
                __DIR__.'/tmp/paragon_avatar.encrypted-aad.png',
                __DIR__.'/tmp/paragon_avatar.decrypted-aad.png',
                $key
            );
            $this->fail('Decryption succeeded without the required associated data');
        } catch (CryptoException\InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }
        $this->assertSame('preserve', file_get_contents(__DIR__.'/tmp/paragon_avatar.decrypted-aad.png'));
        File::decrypt(
            __DIR__.'/tmp/paragon_avatar.encrypted-aad.png',
            __DIR__.'/tmp/paragon_avatar.decrypted-aad.png',
            $key,
            $aad
        );
        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.png'),
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.decrypted-aad.png')
        );

        unlink(__DIR__.'/tmp/paragon_avatar.encrypted-aad.png');
        unlink(__DIR__.'/tmp/paragon_avatar.decrypted-aad.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testRejectVersion516FilesWithAAD(): void
    {
        // Generated with the released 5.1.6 write behavior.
        $encrypted = 'MUEFAOoin30gwRdRatoHEvW2y8PccpGllMqGYFppPjLLvK4Npu/aOPoTqhkEGct7xW90YsIFn9/0N3vr2nygDFC1tLuDxNH4fvO+h9awQ7HbQviWSxRQiAsuvd9QqQ4++z8YYozGIuo7TA==';
        $sealed = 'MUEFANjEnNkp5qIQES79S6w3iShfb6CsI8XRAbiINds524Um0yQ91NU2Qc5n99HqZTJtYcE6wiCbIuaaj/g+cWEY4RwmcrbY4RKWNtyRxSUg6SwJPbcUIJ2o9I04aqIMviFl72j3fpNfZg5/gbJuIttE';
        $input = tempnam(sys_get_temp_dir(), 'halite-legacy-');
        $output = tempnam(sys_get_temp_dir(), 'halite-plain-');
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $secret = new DecapsKey(new HiddenString(str_repeat('B', 32)));
        try {
            file_put_contents($output, 'preserve');
            file_put_contents($input, base64_decode($encrypted));
            try {
                File::decrypt($input, $output, $key, 'migration aad');
                $this->fail('Legacy encrypted file accepted');
            } catch (CryptoException\InvalidMessage $ex) {
                $this->assertSame('Invalid version tag', $ex->getMessage());
                $this->assertSame('preserve', file_get_contents($output));
            }

            file_put_contents($input, base64_decode($sealed));
            try {
                File::unseal($input, $output, $secret, 'migration aad');
                $this->fail('Legacy sealed file accepted');
            } catch (CryptoException\InvalidMessage $ex) {
                $this->assertSame('Invalid version tag', $ex->getMessage());
                $this->assertSame('preserve', file_get_contents($output));
            }
        } finally {
            unlink($input);
            unlink($output);
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testEncryptWithAADSameLength()
    {
        // A 5.1.5 fixture verifies the corrected AAD read path.
        $input = tempnam(sys_get_temp_dir(), 'halite-aad-');
        $output = tempnam(sys_get_temp_dir(), 'halite-plain-');
        $ciphertext = 'MUEFAeGN3jBJHGk3UMD6E9BO3vracpKNytfgS3A+EQIbbAioOC0dMo9taH6AG7RhJBabCFaa2unjDQ8O+QFyCv5yEJoijpAPC9wmjD1wwVBVA8zmEPkgSt2WAKoD8x6YzKdrAnu9Qb9JKg==';
        file_put_contents($input, base64_decode($ciphertext));
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        try {
            try {
                File::decrypt($input, $output, $key, 'migration bad');
                $this->fail('Modified AAD was accepted');
            } catch (CryptoException\InvalidMessage $ex) {
                $this->assertSame('Invalid message authentication code', $ex->getMessage());
            }
            File::decrypt($input, $output, $key, 'migration aad');
            $this->assertSame('migration test', file_get_contents($output));
        } finally {
            unlink($input);
            unlink($output);
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testEncryptEmpty()
    {
        file_put_contents(__DIR__.'/tmp/empty.txt', '');
        chmod(__DIR__.'/tmp/empty.txt', 0777);
        touch(__DIR__.'/tmp/empty.encrypted.txt');
        chmod(__DIR__.'/tmp/empty.encrypted.txt', 0777);
        touch(__DIR__.'/tmp/empty.decrypted.txt');
        chmod(__DIR__.'/tmp/empty.decrypted.txt', 0777);

        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            __DIR__.'/tmp/empty.txt',
            __DIR__.'/tmp/empty.encrypted.txt',
            $key
        );

        File::decrypt(
            __DIR__.'/tmp/empty.encrypted.txt',
            __DIR__.'/tmp/empty.decrypted.txt',
            $key
        );

        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/empty.txt'),
            hash_file('sha256', __DIR__.'/tmp/empty.decrypted.txt')
        );
        unlink(__DIR__.'/tmp/empty.txt');
        unlink(__DIR__.'/tmp/empty.encrypted.txt');
        unlink(__DIR__.'/tmp/empty.decrypted.txt');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testEncryptFail()
    {
        touch(__DIR__.'/tmp/paragon_avatar.encrypt_fail.png');
        chmod(__DIR__.'/tmp/paragon_avatar.encrypt_fail.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.decrypt_fail.png');
        chmod(__DIR__.'/tmp/paragon_avatar.decrypt_fail.png', 0777);
        
        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.encrypt_fail.png',
            $key
        );
        
        $fp = fopen(__DIR__.'/tmp/paragon_avatar.encrypt_fail.png', 'ab');
        fwrite($fp, random_bytes(1));
        fclose($fp);
            
        try {
            File::decrypt(
                __DIR__.'/tmp/paragon_avatar.encrypt_fail.png',
                __DIR__.'/tmp/paragon_avatar.decrypt_fail.png',
                $key
            );
            $this->fail(
                'This should have thrown an InvalidMessage exception!'
            );
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertInstanceOf(CryptoException\InvalidMessage::class, $e);
            unlink(__DIR__.'/tmp/paragon_avatar.encrypt_fail.png');
            unlink(__DIR__.'/tmp/paragon_avatar.decrypt_fail.png');
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testEncryptSmallFail()
    {
        touch(__DIR__.'/tmp/empty.encrypted.txt');
        chmod(__DIR__.'/tmp/empty.encrypted.txt', 0777);
        touch(__DIR__.'/tmp/empty.decrypted.txt');
        chmod(__DIR__.'/tmp/empty.decrypted.txt', 0777);

        $msg = 'Input file is too small to have been encrypted by Halite.';
        $key = new EncryptionKey(
            new HiddenString(str_repeat('B', 32))
        );

        file_put_contents(
            __DIR__.'/tmp/empty.encrypted.txt',
            ''
        );
        try {
            File::decrypt(
                __DIR__ . '/tmp/empty.encrypted.txt',
                __DIR__ . '/tmp/empty.decrypted.txt',
                $key
            );
            $this->fail("This should scream bloody murder");
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertSame($msg, $e->getMessage());
        }

        file_put_contents(
            __DIR__.'/tmp/empty.encrypted.txt',
            "\x31\x41\x06\x00\x01"
        );
        try {
            File::decrypt(
                __DIR__ . '/tmp/empty.encrypted.txt',
                __DIR__ . '/tmp/empty.decrypted.txt',
                $key
            );
            $this->fail("This should scream bloody murder");
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertSame($msg, $e->getMessage());
        }


        file_put_contents(
            __DIR__.'/tmp/empty.encrypted.txt',
            "\x31\x41\x05\x01" . \str_repeat("\x00", 87)
        );
        try {
            File::decrypt(
                __DIR__ . '/tmp/empty.encrypted.txt',
                __DIR__ . '/tmp/empty.decrypted.txt',
                $key
            );
            $this->fail("This should scream bloody murder");
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertSame($msg, $e->getMessage());
        }

        unlink(__DIR__.'/tmp/empty.encrypted.txt');
        unlink(__DIR__.'/tmp/empty.decrypted.txt');
    }
    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws TypeError
     */
    public function testEncryptVarious()
    {
        touch(__DIR__.'/tmp/paragon_avatar.encrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.encrypted.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.decrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.decrypted.png', 0777);

        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.encrypted.png'),
            $key
        );

        File::decrypt(
            new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.encrypted.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.decrypted.png'),
            $key
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.decrypted.png'
        );

        File::encrypt(
            new WeakReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.encrypted.png'),
            $key
        );

        File::decrypt(
            new WeakReadOnlyFile(__DIR__.'/tmp/paragon_avatar.encrypted.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.decrypted.png'),
            $key
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.decrypted.png'
        );
        unlink(__DIR__.'/tmp/paragon_avatar.encrypted.png');
        unlink(__DIR__.'/tmp/paragon_avatar.decrypted.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testSeal()
    {
        touch(__DIR__.'/tmp/paragon_avatar.sealed.png');
        chmod(__DIR__.'/tmp/paragon_avatar.sealed.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.opened.png');
        chmod(__DIR__.'/tmp/paragon_avatar.opened.png', 0777);

        $keypair = KeyFactory::generateEncapsulationKeyPair();
        $secretkey = $keypair->getSecretKey();
        $publickey = $keypair->getPublicKey();

        File::seal(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.sealed.png',
            $publickey
        );

        File::unseal(
            __DIR__.'/tmp/paragon_avatar.sealed.png',
            __DIR__.'/tmp/paragon_avatar.opened.png',
            $secretkey
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.opened.png'
        );

        // New: Additional Associated Data tests
        $aad = "Additional associated data";
        File::seal(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.sealed-aad.png',
            $publickey,
            $aad
        );
        file_put_contents(__DIR__.'/tmp/paragon_avatar.opened-aad.png', 'preserve');
        try {
            File::unseal(
                __DIR__.'/tmp/paragon_avatar.sealed-aad.png',
                __DIR__.'/tmp/paragon_avatar.opened-aad.png',
                $secretkey
            );
            $this->fail('Decryption succeeded without the required associated data');
        } catch (CryptoException\InvalidMessage $ex) {
            $this->assertSame(
                'Invalid message authentication code',
                $ex->getMessage()
            );
        }

        $this->assertSame('preserve', file_get_contents(__DIR__.'/tmp/paragon_avatar.opened-aad.png'));
        File::unseal(
            __DIR__.'/tmp/paragon_avatar.sealed-aad.png',
            __DIR__.'/tmp/paragon_avatar.opened-aad.png',
            $secretkey,
            $aad
        );

        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.png'),
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.opened-aad.png')
        );

        unlink(__DIR__.'/tmp/paragon_avatar.sealed.png');
        unlink(__DIR__.'/tmp/paragon_avatar.opened.png');
        unlink(__DIR__.'/tmp/paragon_avatar.sealed-aad.png');
        unlink(__DIR__.'/tmp/paragon_avatar.opened-aad.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testSealFromStreamWrapper()
    {
        require_once __DIR__ . '/RemoteStream.php';
        stream_register_wrapper('haliteTest', RemoteStream::class);
        touch(__DIR__.'/tmp/paragon_avatar.sealed.png');
        chmod(__DIR__.'/tmp/paragon_avatar.sealed.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.opened.png');
        chmod(__DIR__.'/tmp/paragon_avatar.opened.png', 0777);

        $keypair = KeyFactory::generateEncapsulationKeyPair();
        $secretkey = $keypair->getSecretKey();
        $publickey = $keypair->getPublicKey();

        $file = new ReadOnlyFile(fopen('haliteTest://paragon_avatar.png', 'rb'));
        File::seal(
          $file,
            __DIR__.'/tmp/paragon_avatar.sealed.png',
            $publickey
        );

        File::unseal(
            __DIR__.'/tmp/paragon_avatar.sealed.png',
            __DIR__.'/tmp/paragon_avatar.opened.png',
            $secretkey
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.opened.png'
        );

        unlink(__DIR__.'/tmp/paragon_avatar.sealed.png');
        unlink(__DIR__.'/tmp/paragon_avatar.opened.png');
        $this->assertEquals(
            $file->getHash(),
            (new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png'))->getHash()
        );
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testSealEmpty()
    {
        file_put_contents(__DIR__.'/tmp/empty.txt', '');
        chmod(__DIR__.'/tmp/empty.txt', 0777);
        touch(__DIR__.'/tmp/empty.sealed.txt');
        chmod(__DIR__.'/tmp/empty.sealed.txt', 0777);
        touch(__DIR__.'/tmp/empty.unsealed.txt');
        chmod(__DIR__.'/tmp/empty.unsealed.txt', 0777);

        $keypair = KeyFactory::generateEncapsulationKeyPair();
            $secretkey = $keypair->getSecretKey();
            $publickey = $keypair->getPublicKey();

        File::seal(
            __DIR__.'/tmp/empty.txt',
            __DIR__.'/tmp/empty.sealed.txt',
            $publickey
        );

        File::unseal(
            __DIR__.'/tmp/empty.sealed.txt',
            __DIR__.'/tmp/empty.unsealed.txt',
            $secretkey
        );

        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/empty.txt'),
            hash_file('sha256', __DIR__.'/tmp/empty.unsealed.txt')
        );

        unlink(__DIR__.'/tmp/empty.txt');
        unlink(__DIR__.'/tmp/empty.sealed.txt');
        unlink(__DIR__.'/tmp/empty.unsealed.txt');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testSealFail()
    {
        touch(__DIR__.'/tmp/paragon_avatar.seal_fail.png');
        chmod(__DIR__.'/tmp/paragon_avatar.seal_fail.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.open_fail.png');
        chmod(__DIR__.'/tmp/paragon_avatar.open_fail.png', 0777);
        
        $keypair = KeyFactory::generateEncapsulationKeyPair();
            $secretkey = $keypair->getSecretKey();
            $publickey = $keypair->getPublicKey();
        
        File::seal(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.seal_fail.png',
            $publickey
        );
        
        $fp = fopen(__DIR__.'/tmp/paragon_avatar.seal_fail.png', 'ab');
        fwrite($fp, random_bytes(1));
        fclose($fp);
        
        try {
            File::unseal(
                __DIR__.'/tmp/paragon_avatar.seal_fail.png',
                __DIR__.'/tmp/paragon_avatar.open_fail.png',
                $secretkey
            );
            $this->fail(
                'This should have thrown an InvalidMessage exception!'
            );
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertInstanceOf(CryptoException\InvalidMessage::class, $e);
            unlink(__DIR__.'/tmp/paragon_avatar.seal_fail.png');
            unlink(__DIR__.'/tmp/paragon_avatar.open_fail.png');
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testSealSmallFail()
    {
        touch(__DIR__.'/tmp/empty.sealed.txt');
        chmod(__DIR__.'/tmp/empty.sealed.txt', 0777);
        touch(__DIR__.'/tmp/empty.unsealed.txt');
        chmod(__DIR__.'/tmp/empty.unsealed.txt', 0777);

        $msg = 'Input file is too small to have been encrypted by Halite.';
        $keypair = KeyFactory::generateEncapsulationKeyPair();
        $secretkey = $keypair->getSecretKey();

        file_put_contents(__DIR__.'/tmp/empty.sealed.txt', '');

        try {
            File::unseal(
                __DIR__.'/tmp/empty.sealed.txt',
                __DIR__.'/tmp/empty.unsealed.txt',
                $secretkey
            );
            $this->fail("This should scream bloody murder");
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertSame($msg, $e->getMessage());
        }

        file_put_contents(
            __DIR__.'/tmp/empty.sealed.txt',
            "\x31\x41\x06\x00" . \str_repeat("\x00", 95)
        );
        try {
            File::unseal(
                __DIR__.'/tmp/empty.sealed.txt',
                __DIR__.'/tmp/empty.unsealed.txt',
                $secretkey
            );
            $this->fail("This should scream bloody murder");
        } catch (CryptoException\InvalidMessage $e) {
            $this->assertSame($msg, $e->getMessage());
        }

        unlink(__DIR__.'/tmp/empty.sealed.txt');
        unlink(__DIR__.'/tmp/empty.unsealed.txt');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testSealVarious()
    {
        touch(__DIR__.'/tmp/paragon_avatar.sealed.png');
        chmod(__DIR__.'/tmp/paragon_avatar.sealed.png', 0777);
        touch(__DIR__.'/tmp/paragon_avatar.opened.png');
        chmod(__DIR__.'/tmp/paragon_avatar.opened.png', 0777);

        $keypair = KeyFactory::generateEncapsulationKeyPair();
        $secretkey = $keypair->getSecretKey();
        $publickey = $keypair->getPublicKey();

        File::seal(
            new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.sealed.png'),
            $publickey
        );

        File::unseal(
            new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.sealed.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.opened.png'),
            $secretkey
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.opened.png'
        );

        File::seal(
            new WeakReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.sealed.png'),
            $publickey
        );

        File::unseal(
            new WeakReadOnlyFile(__DIR__.'/tmp/paragon_avatar.sealed.png'),
            new MutableFile(__DIR__.'/tmp/paragon_avatar.opened.png'),
            $secretkey
        );

        $this->assertFileEquals(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.opened.png'
        );

        unlink(__DIR__.'/tmp/paragon_avatar.sealed.png');
        unlink(__DIR__.'/tmp/paragon_avatar.opened.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testSign()
    {
        $keypair = KeyFactory::generateSignatureKeyPair();
        $secretkey = $keypair->getSecretKey();
        $publickey = $keypair->getPublicKey();

        $signature = File::sign(
            __DIR__.'/tmp/paragon_avatar.png',
            $secretkey
        );

        $this->assertTrue(
            File::verify(
                __DIR__.'/tmp/paragon_avatar.png',
                $publickey,
                $signature
            )
        );
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     * @throws TypeError
     */
    public function testSignVarious()
    {
        $keypair = KeyFactory::generateSignatureKeyPair();
        $secretkey = $keypair->getSecretKey();
        $publickey = $keypair->getPublicKey();

        $inputFile = new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png');

        $signature = File::sign(
            $inputFile,
            $secretkey
        );

        $this->assertTrue(
            File::verify(
                $inputFile,
                $publickey,
                $signature
            )
        );

        $mutable = new WeakReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png');
        $signature = File::sign(
            $mutable,
            $secretkey
        );

        $this->assertTrue(
            File::verify(
                $mutable,
                $publickey,
                $signature
            )
        );
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testVerifyRestoresPositionOnEveryOutcome(): void
    {
        $file = new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png');
        $pair = KeyFactory::generateSignatureKeyPair();
        $public = $pair->getPublicKey();
        $file->reset(5);
        try {
            $signature = File::sign($file, $pair->getSecretKey(), true);
            $this->assertSame(5, $file->getPos());
            $this->assertTrue(File::verify($file, $public, $signature, true));
            $this->assertSame(5, $file->getPos());
            $signature[0] = $signature[0] ^ "\x01";
            $this->assertFalse(File::verify($file, $public, $signature, true));
            $this->assertSame(5, $file->getPos());
            $this->expectException(CryptoException\InvalidSignature::class);
            $this->expectExceptionMessage('Invalid file signature length');
            File::verify($file, $public, substr($signature, 1), true);
        } finally {
            $this->assertSame(5, $file->getPos());
            $file->close();
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidSignature
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    #[TestWith(['checksum'])]
    #[TestWith(['sign'])]
    #[TestWith(['verify'])]
    public function testInvalidEncodingRestoresPosition(string $operation): void
    {
        $file = new ReadOnlyFile(__DIR__.'/tmp/paragon_avatar.png');
        $file->reset(5);
        try {
            match ($operation) {
                'checksum' => File::checksum($file, null, 'unknown'),
                'sign' => File::sign($file, KeyFactory::generateSignatureKeyPair()->getSecretKey(), 'unknown'),
                'verify' => File::verify($file, KeyFactory::generateSignatureKeyPair()->getPublicKey(), '', 'unknown'),
                default => $this->fail('Unknown file operation: ' . $operation),
            };
            $this->fail('Unsupported encoding accepted');
        } catch (CryptoException\InvalidType $ex) {
            $this->assertSame(5, $file->getPos());
        } finally {
            $file->close();
        }
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws Exception
     * @throws TypeError
     */
    public function testChecksum()
    {
        $csum = File::checksum(__DIR__.'/tmp/paragon_avatar.png', null, false);
        $this->assertSame(
            $csum,
            "09f9f74a0e742d057ca08394db4c2e444be88c0c94fe9a914c3d3758c7eccafb".
            "8dd286e3d6bc37f353e76c0c5aa2036d978ca28ffaccfa59f5dc1f076c5517a0"
        );
        
        $data = random_bytes(32);
        file_put_contents(__DIR__.'/tmp/garbage.dat', $data);
        
        $hash = Util::raw_hash($data, 64);
        $file = File::checksum(__DIR__.'/tmp/garbage.dat', null, true);
        $this->assertSame(
            $hash,
            $file
        );
        $this->assertSame(
            $hash,
            File::checksum(new ReadOnlyFile(__DIR__.'/tmp/garbage.dat'), null, true)
        );
        $this->assertSame(
            $hash,
            File::checksum(new WeakReadOnlyFile(__DIR__.'/tmp/garbage.dat'), null, true)
        );

        // No exceptions:
        File::checksum(__DIR__.'/tmp/garbage.dat', KeyFactory::generateAuthenticationKey(), true);
        File::checksum(__DIR__.'/tmp/garbage.dat', KeyFactory::generateSignatureKeyPair()->getPublicKey(), true);

        try {
            File::checksum(__DIR__.'/tmp/garbage.dat', KeyFactory::generateEncryptionKey());
            $this->fail('Invalid type was accepted.');
        } catch (CryptoException\InvalidKey $ex) {
        }

        unlink(__DIR__.'/tmp/garbage.dat');
    }

    public function testNonExistingOutputFile()
    {
        file_put_contents(__DIR__.'/tmp/empty116.txt', '');
        if (\is_file(__DIR__ . '/tmp/empty116.encrypted.txt')) {
            \unlink(__DIR__ . '/tmp/empty116.encrypted.txt');
            \clearstatcache();
        }
        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            __DIR__.'/tmp/empty116.txt',
            __DIR__.'/tmp/empty116.encrypted.txt',
            $key
        );
        $this->assertTrue(\file_exists(__DIR__.'/tmp/empty116.encrypted.txt'));
    }

    public function testOutputToOutputbuffer()
    {
        $stream = fopen('php://output', 'wb');

        touch(__DIR__.'/tmp/paragon_avatar.encrypted.png');
        chmod(__DIR__.'/tmp/paragon_avatar.encrypted.png', 0777);

        $key = new EncryptionKey(
            new HiddenString(\str_repeat('B', 32))
        );
        File::encrypt(
            __DIR__.'/tmp/paragon_avatar.png',
            __DIR__.'/tmp/paragon_avatar.encrypted.png',
            $key
        );

        ob_start();
        File::decrypt(
            __DIR__.'/tmp/paragon_avatar.encrypted.png',
            new MutableFile($stream),
            $key
        );
        $contents = ob_get_clean();

        $this->assertSame(
            hash_file('sha256', __DIR__.'/tmp/paragon_avatar.png'),
            hash('sha256', $contents)
        );
        unlink(__DIR__.'/tmp/paragon_avatar.encrypted.png');
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testInvalidChecksumKey(): void
    {
        $this->expectException(CryptoException\InvalidKey::class);
        File::checksum(__DIR__.'/tmp/paragon_avatar.png', KeyFactory::generateEncryptionKey());
    }

    /**
     * @throws CryptoException\CannotPerformOperation
     * @throws CryptoException\FileAccessDenied
     * @throws CryptoException\FileError
     * @throws CryptoException\FileModified
     * @throws CryptoException\InvalidDigestLength
     * @throws CryptoException\InvalidKey
     * @throws CryptoException\InvalidMessage
     * @throws CryptoException\InvalidType
     * @throws SodiumException
     */
    public function testInvalidConfigHeader(): void
    {
        touch(__DIR__.'/tmp/invalid.txt');
        chmod(__DIR__.'/tmp/invalid.txt', 0777);
        file_put_contents(__DIR__.'/tmp/invalid.txt', 'invalid');
        touch(__DIR__.'/tmp/invalid-out.txt');
        chmod(__DIR__.'/tmp/invalid-out.txt', 0777);
        $this->expectException(CryptoException\InvalidMessage::class);
        File::decrypt(
            __DIR__.'/tmp/invalid.txt',
            __DIR__.'/tmp/invalid-out.txt',
            KeyFactory::generateEncryptionKey()
        );
        unlink(__DIR__.'/tmp/invalid.txt');
        unlink(__DIR__.'/tmp/invalid-out.txt');
    }

    /**
     * @throws Exception
     */
    public function testMissingSignatureLeavesDestinationIntact(): void
    {
        $recipient = KeyFactory::generateEncapsulationKeyPair();
        $sender = KeyFactory::generateSignatureKeyPair();
        $input = tempnam(sys_get_temp_dir(), 'plain');
        $sealed = tempnam(sys_get_temp_dir(), 'sealed');
        $output = tempnam(sys_get_temp_dir(), 'output');
        try {
            file_put_contents($input, 'unsigned');
            file_put_contents($output, 'previous');
            File::seal($input, $sealed, $recipient->getPublicKey());
            try {
                File::asymmetricDecrypt($sealed, $output, $recipient->getSecretKey(), $sender->getPublicKey());
                self::fail('Expected a signature');
            } catch (CryptoException\InvalidSignature $ex) {
                self::assertSame('Missing file signature', $ex->getMessage());
                self::assertSame('previous', file_get_contents($output));
            }
        } finally {
            unlink($input);
            unlink($sealed);
            unlink($output);
        }
    }

    /**
     * @throws Exception
     */
    public function testDirectoryIsNotAnOutputFile(): void
    {
        $this->expectException(CryptoException\FileAccessDenied::class);
        File::decrypt(__FILE__, __DIR__, KeyFactory::generateEncryptionKey());
    }

    /**
     * @throws Exception
     */
    public function testEncryptionDetectsChangedContents(): void
    {
        $input = tmpfile();
        $output = tmpfile();
        try {
            fwrite($input, 'first');
            rewind($input);
            $reader = new class($input) extends WeakReadOnlyFile {
                public function __construct(private $handle)
                {
                    parent::__construct($handle);
                }

                public function readBytes(int $num, bool $skipTests = false): string
                {
                    $bytes = parent::readBytes($num, $skipTests);
                    rewind($this->handle);
                    fwrite($this->handle, 'other');
                    return $bytes;
                }
            };
            $this->expectException(CryptoException\FileModified::class);
            File::encrypt($reader, new MutableFile($output), KeyFactory::generateEncryptionKey());
        } finally {
            fclose($input);
            fclose($output);
        }
    }
}
