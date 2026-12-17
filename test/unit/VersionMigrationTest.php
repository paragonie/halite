<?php
declare(strict_types=1);

use ParagonIE\ConstantTime\Hex;
use ParagonIE\Halite\Alerts\{
    CannotPerformOperation,
    FileAccessDenied,
    FileError,
    FileModified,
    InvalidDigestLength,
    InvalidKey,
    InvalidMessage,
    InvalidSignature,
    InvalidType
};
use ParagonIE\Halite\Asymmetric\DecapsKey;
use ParagonIE\Halite\{
    File,
    Halite,
    KeyFactory,
    Symmetric\Crypto,
    Symmetric\EncryptionKey,
};
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class VersionMigrationTest extends TestCase
{
    #[TestWith([3, 0])]
    #[TestWith([4, 0])]
    #[TestWith([5, 0])]
    #[TestWith([5, 2])]
    #[TestWith([6, 1])]
    public function testRejectUnsupportedCiphertextVersions(int $major, int $minor): void
    {
        $key = KeyFactory::generateEncryptionKey();
        $version = chr($major) . chr($minor);
        try {
            Crypto::decrypt("\x31\x42" . $version, $key, true);
            $this->fail('Unsupported message version accepted');
        } catch (InvalidMessage $ex) {
            $this->assertSame('Invalid version tag', $ex->getMessage());
        }

        $input = tempnam(sys_get_temp_dir(), 'halite-input-');
        $output = tempnam(sys_get_temp_dir(), 'halite-output-');
        try {
            file_put_contents($input, "\x31\x41" . $version);
            $this->expectException(InvalidMessage::class);
            $this->expectExceptionMessage('Invalid version tag');
            File::decrypt($input, $output, $key);
        } finally {
            unlink($input);
            unlink($output);
        }
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testDefaultWriteVersions(): void
    {
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $ciphertext = Crypto::encryptWithAD(
            new HiddenString('migration test'),
            $key,
            'migration aad',
            true
        );
        $this->assertSame("\x31\x42\x06\x00", substr($ciphertext, 0, 4));
        $this->assertSame(
            'migration test',
            Crypto::decryptWithAD($ciphertext, $key, 'migration aad', true)
                ->getString()
        );
        $this->assertSame('31400600', substr(KeyFactory::export($key)->getString(), 0, 8));

        $this->assertSame("\x31\x41\x06\x00", Halite::HALITE_VERSION_FILE);
    }

    /**
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testDefaultFileWriteVersions(): void
    {
        $input = tempnam(sys_get_temp_dir(), 'halite-input-');
        $output = tempnam(sys_get_temp_dir(), 'halite-output-');
        $plain = tempnam(sys_get_temp_dir(), 'halite-plain-');
        file_put_contents($input, 'migration test');
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $secret = new DecapsKey(new HiddenString(str_repeat('B', 32)));
        try {
            File::encrypt($input, $output, $key, 'migration aad');
            $this->assertSame(
                "\x31\x41\x06\x00",
                file_get_contents($output, false, null, 0, 4)
            );
            try {
                File::decrypt($output, $plain, $key, 'migration bad');
                $this->fail('Modified AAD was accepted');
            } catch (InvalidMessage $ex) {
                $this->assertSame('Invalid message authentication code', $ex->getMessage());
            }
            File::decrypt($output, $plain, $key, 'migration aad');
            $this->assertSame('migration test', file_get_contents($plain));

            File::seal($input, $output, $secret->derivePublicKey(), 'migration aad');
            $this->assertSame(
                "\x31\x41\x06\x00",
                file_get_contents($output, false, null, 0, 4)
            );
            try {
                File::unseal($output, $plain, $secret, 'migration bad');
                $this->fail('Modified AAD was accepted');
            } catch (InvalidMessage $ex) {
                $this->assertSame('Invalid message authentication code', $ex->getMessage());
            }
            File::unseal($output, $plain, $secret, 'migration aad');
            $this->assertSame('migration test', file_get_contents($plain));
        } finally {
            unlink($input);
            unlink($output);
            unlink($plain);
        }
    }

    /**
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testReadVersion520FileWithoutAAD(): void
    {
        $ciphertext = 'MUEFAXu9rha5ZoKGnSy0/UM6qViFuynpwe7ziTBjIblM3c6fTGNFzY0RAKA4hx6uaiRpWXR5hgTbwgSUHiym7k5z7YBICSZRMwUgzq5q/BQzQbSi/GmTzNbpSKR9xb35jGYEbijiyMNdvQ==';
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $input = tempnam(sys_get_temp_dir(), 'halite-input-');
        $output = tempnam(sys_get_temp_dir(), 'halite-plain-');
        try {
            file_put_contents($input, base64_decode($ciphertext, true));
            File::decrypt($input, $output, $key);
            $this->assertSame('migration test', file_get_contents($output));
            $this->expectException(InvalidMessage::class);
            $this->expectExceptionMessage('Invalid message authentication code');
            File::decrypt($input, $output, $key, '');
        } finally {
            unlink($input);
            unlink($output);
        }
    }

    /**
     * @throws CannotPerformOperation
     * @throws FileAccessDenied
     * @throws FileError
     * @throws FileModified
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testRejectVersion515SealedFile(): void
    {
        $input = tempnam(sys_get_temp_dir(), 'halite-sealed-');
        $output = tempnam(sys_get_temp_dir(), 'halite-plain-');
        file_put_contents($input, "\x31\x41\x05\x01" . str_repeat('A', 200));
        try {
            $this->expectException(InvalidMessage::class);
            File::unseal($input, $output, new DecapsKey(new HiddenString(str_repeat('B', 32))));
        } finally {
            unlink($input);
            unlink($output);
        }
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testReadVersion515Ciphertext(): void
    {
        // Generated with Halite 5.1.5, before restoring the default write version.
        $ciphertext = 'MUIFAe0r8tL0atTQQb6N3MOqKf3K4HGEQLHl4HwbN3QsJnqODIefO-D_lt7u9LOmovAX_4P-eA_L2jhAOTD21wKBlZ5izc1Nzxp_Ophu4wq-OlKNuzDdAmQgIEjG1aUxkaeQWWg_vOSZhRBXouqYUUsHWXrAXyeQxRzkcTY2bY-dHtGruxxgFoGw';
        $key = new EncryptionKey(new HiddenString(str_repeat('A', 32)));
        $this->assertSame(
            'migration test',
            Crypto::decryptWithAD($ciphertext, $key, 'migration aad')
                ->getString()
        );
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidDigestLength
     * @throws InvalidKey
     * @throws InvalidMessage
     * @throws InvalidSignature
     * @throws InvalidType
     * @throws SodiumException
     */
    public function testRejectVersion514Ciphertext(): void
    {
        // Generated independently using the v5.1.4 source tree.
        $ciphertext = 'MUIFAB4TXM4eRJIlWfxQXXmN4hwbh0qns7XtQ5YjtuZgtra_yuRS2eSKk8CHpat89x_qMk9CWDHeXwfoNib8i2YerPPngWKCM_QDzcHxq6eNZkR5ehCjV56s1mo7Nsu5XntzLOLnaXkv7cUAIRfF2htKlJhMuYD6jzn8A7OIUkfWFMPEljTuzi9h';
        $key = new EncryptionKey(
            new HiddenString(str_repeat('A', 32))
        );
        $this->expectException(InvalidMessage::class);
        $this->expectExceptionMessage('Invalid version tag');
        Crypto::decryptWithAD($ciphertext, $key, 'migration aad');
    }

    /**
     * @throws CannotPerformOperation
     * @throws InvalidKey
     * @throws SodiumException
     */
    public function testRejectWrongExportRole(): void
    {
        $key = KeyFactory::generateEncryptionKey();
        $this->expectException(InvalidKey::class);
        KeyFactory::importAuthenticationKey(KeyFactory::export($key));
    }

    /**
     * @throws InvalidKey
     * @throws SodiumException
     */
    public function testReadBothKeyVersions(): void
    {
        $keyMaterial = str_repeat('A', 32);
        foreach (["\x31\x40\x05\x00", "\x31\x40\x05\x01"] as $header) {
            $data = $header . $keyMaterial;
            $encoded = Hex::encode($data . sodium_crypto_generichash($data, '', 64));
            $this->assertSame($keyMaterial, KeyFactory::getKeyDataFromString(Hex::decode($encoded)));
            $auth = KeyFactory::importAuthenticationKey(new HiddenString($encoded));
            $this->assertSame($keyMaterial, $auth->getRawKeyMaterial());
            $key = KeyFactory::importEncryptionKey(new HiddenString($encoded));
            $this->assertSame($keyMaterial, $key->getRawKeyMaterial());
        }
    }

    /**
     * @throws Exception
     */
    public function testTruncatedExport(): void
    {
        $this->expectException(InvalidKey::class);
        KeyFactory::getKeyDataFromString('short');
    }

    /**
     * @throws Exception
     */
    public function testBadChecksum(): void
    {
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Checksum validation fail');
        KeyFactory::getKeyDataFromString(str_repeat('x', 101));
    }

    /**
     * @throws Exception
     */
    public function testUnsupportedKeyVersion(): void
    {
        $body = "\x31\x40\x07\x00" . str_repeat('x', 32);
        $this->expectException(InvalidKey::class);
        $this->expectExceptionMessage('Unsupported key version');
        KeyFactory::getKeyDataFromString($body . sodium_crypto_generichash($body, '', 64));
    }

    /**
     * @throws Exception
     */
    public function testMissingKeyFile(): void
    {
        $this->expectException(CannotPerformOperation::class);
        KeyFactory::loadEncryptionKey(__DIR__ . '/missing/key');
    }
}
