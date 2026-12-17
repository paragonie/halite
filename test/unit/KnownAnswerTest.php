<?php
declare(strict_types=1);

use ParagonIE\Halite\{
    File,
    Halite,
    KeyFactory,
    Util
};
use ParagonIE\Halite\Stream\{
    MutableFile,
    WeakReadOnlyFile
};
use ParagonIE\Halite\Symmetric\{
    AuthenticationKey,
    Config,
    Crypto,
    EncryptionKey
};
use ParagonIE\HiddenString\HiddenString;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class KnownAnswerTest extends TestCase
{
    private static array $vectors;
    private static EncryptionKey $master;
    private static AuthenticationKey $auth;

    /**
     * @throws Exception
     */
    public static function setUpBeforeClass(): void
    {
        self::$vectors = json_decode(
            file_get_contents(__DIR__ . '/../fixtures/symmetric-v6.json'),
            true,
            flags: JSON_THROW_ON_ERROR
        );
        self::$master = new EncryptionKey(new HiddenString(hex2bin(self::$vectors['master'])));
        self::$auth = new AuthenticationKey(new HiddenString(hex2bin(self::$vectors['authenticationKey'])));
    }

    /**
     * @throws Exception
     */
    public function testTypedExports(): void
    {
        $this->assertSame(self::$vectors['encryptionExport'], KeyFactory::export(self::$master)->getString());
        $this->assertSame(self::$vectors['authenticationExport'], KeyFactory::export(self::$auth)->getString());
    }

    /**
     * @throws Exception
     */
    #[TestWith(["\x31\x42\x05\x01"])]
    #[TestWith([Halite::HALITE_VERSION])]
    public function testSplitKeys(string $version): void
    {
        [$enc, $auth] = Util::splitKeys(self::$master, hex2bin(self::$vectors['salt']), Config::getConfig($version));
        $this->assertSame(self::$vectors['encryptionSubkey'], bin2hex($enc));
        $this->assertSame(self::$vectors['authenticationSubkey'], bin2hex($auth));
    }

    /**
     * @throws Exception
     */
    public function testMultiblockDerivation(): void
    {
        $ikm = hex2bin(self::$vectors['master']);
        $this->assertSame(
            'a0416168cddb5d6e06d1deacf6a324a86dc2c9e84e5ac23ddea1d02d217b65df' .
            '35cde7c2fd57c4e5a03aaa438cec6dd367416b649957c590d0098a52905abd0f',
            bin2hex(Util::hkdfBlake2b($ikm, 64))
        );
        $this->assertSame(
            '01fcfeb70eddea706f4fe4420c30929a4fe96ffebfa27738ad6d4489bf698737eba3',
            bin2hex(Util::hkdfBlake2b($ikm, 34, "info\0", hex2bin(self::$vectors['salt'])))
        );
    }

    /**
     * @throws Exception
     */
    #[TestWith([0], 'empty')]
    #[TestWith([1], 'binary message and AAD')]
    public function testMessageAndMac(int $index): void
    {
        $case = self::$vectors['cases'][$index];
        $plaintext = hex2bin($case['plaintext']);
        $this->assertSame(
            $plaintext,
            Crypto::decryptWithAD(
                hex2bin($case['message']),
                self::$master,
                hex2bin($case['aad']),
                true
            )->getString()
        );
        $this->assertSame($case['mac'], Crypto::authenticate($plaintext, self::$auth, false));
        $this->assertTrue(Crypto::verify($plaintext, self::$auth, $case['mac'], false));
    }

    /**
     * @throws Exception
     */
    #[TestWith([0], 'empty')]
    #[TestWith([1], 'binary file and AAD')]
    public function testFileAndChecksum(int $index): void
    {
        $case = self::$vectors['cases'][$index];
        $input = tmpfile();
        $output = tmpfile();
        try {
            fwrite($input, hex2bin($case['file']));
            rewind($input);
            File::decrypt(
                new WeakReadOnlyFile($input),
                new MutableFile($output),
                self::$master,
                hex2bin($case['aad'])
            );
            rewind($output);
            $file = new WeakReadOnlyFile($output);
            $this->assertSame($case['checksum'], File::checksum($file, null, false));
            $this->assertSame($case['mac'], File::checksum($file, self::$auth, false));
            $this->assertSame(hex2bin($case['plaintext']), stream_get_contents($output));
        } finally {
            fclose($input);
            fclose($output);
        }
    }

    /**
     * @throws Exception
     */
    public function testKeyedStreamDigest(): void
    {
        $fp = tmpfile();
        try {
            fwrite($fp, 'abc');
            $reader = new WeakReadOnlyFile($fp, self::$auth);
            $this->assertSame(
                '8abfd10fed4a3af54cd4fd43bb8615673e0963603ea59db7ac315c42b382ca98',
                bin2hex($reader->getHash())
            );
            $this->assertSame(3, ftell($fp));
        } finally {
            fclose($fp);
        }
    }

    /**
     * @throws Exception
     */
    #[TestWith([1048575, '8418172dfc73c82ba01addcb855b7d6817b495af7126d2d101e98ca6982c00bf' .
        'c44ca077c760c65973fa8824668bb33d3fa33c61419edd01d1af1a1287538f1b'])]
    #[TestWith([1048576, 'e662a19f0d588279d5f373a1d31d0a5cb8de2efe2400e7389af4df561999f530' .
        '83f83d04f5618a2307a87a8aa094e63710627c5798fb2f2068c98b9d31012079'])]
    #[TestWith([1048577, 'f6333b38b70c3f72383247a3e302f0190a1dcc80dc625f5716e6346c92c7a7c0' .
        'fdd70c8dcbc8e1e651f2ba47303e82fc9a7b42d235f4212585accf258f7835a6'])]
    public function testFileChunkBoundaries(int $size, string $checksum): void
    {
        $input = tmpfile();
        $encrypted = tmpfile();
        $output = tmpfile();
        try {
            fwrite($input, str_repeat('a', $size));
            rewind($input);
            $reader = new WeakReadOnlyFile($input);
            $this->assertSame($checksum, File::checksum($reader, null, false));
            File::encrypt($reader, new MutableFile($encrypted), self::$master, 'chunk test');
            rewind($encrypted);
            File::decrypt(new WeakReadOnlyFile($encrypted), new MutableFile($output), self::$master, 'chunk test');
            $this->assertSame($checksum, File::checksum(new WeakReadOnlyFile($output), null, false));
        } finally {
            fclose($input);
            fclose($encrypted);
            fclose($output);
        }
    }
}
