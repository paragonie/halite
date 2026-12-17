<?php
declare(strict_types=1);

use ParagonIE\Halite\Structure\{
    MerkleTree,
    Node,
    TrimmedMerkleTree
};
use ParagonIE\Halite\Alerts\CannotPerformOperation;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class TrimmedMerkleTreeTest extends TestCase
{

    /**
     * @throws CannotPerformOperation
     * @throws SodiumException
     */
    #[TestWith([3, '109af33752e078bd67b7bbc68b1287c2cffb0cdc13d442f0f9e90161002ccb40'])]
    #[TestWith([6, 'b9212ad5493b991f2dddd4f6a65c89344e020c58a1a1785bd0900576e1a71793'])]
    #[TestWith([7, '118a657eb10d84ea160a98aae710767475eaa64a291f4ad34d17741ec2c15e7d'])]
    #[TestWith([9, '7dc45d4af8f6de6f9ab5332fca48a0a8a4226a8e55a4243e463bfee993de0511'])]
    public function testPromoteUnpairedNodes(int $count, string $expected): void
    {
        $nodes = [];
        for ($i = 0; $i < $count; ++$i) {
            $nodes[] = new Node(chr(97 + $i));
        }
        $this->assertSame($expected, (new TrimmedMerkleTree(...$nodes))->getRoot());
    }

    public function testExpectedBehavior()
    {
        $treeA = new TrimmedMerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d'),
            new Node('e')
        );
        $this->assertSame(
            'f787c92259c4eacec8128ef3fbcef28b712abc1d6fb4733bab6e00da152b6bfa',
            $treeA->getRoot()
        );
        $treeB = new TrimmedMerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d'),
            new Node('e'),
            new Node('e'),
            new Node('e'),
            new Node('e')
        );
        $this->assertNotSame(
            $treeA->getRoot(),
            $treeB->getRoot()
        );

        $treeC = $treeA->getExpandedTree(
            new Node('e'),
            new Node('e'),
            new Node('e')
        );
        $this->assertSame(
            get_class($treeB),
            get_class($treeC)
        );
        $this->assertSame(
            $treeB->getRoot(),
            $treeC->getRoot()
        );
        $treeD = $treeA->getExpandedTree(
            new Node('f'),
            new Node('e'),
            new Node('e')
        );
        $this->assertNotEquals(
            $treeA->getRoot(),
            $treeD->getRoot()
        );

        $emptyTree = new TrimmedMerkleTree();
        $this->assertSame(
            '',
            $emptyTree->getRoot()
        );
    }

    public function testDifferentHashSize()
    {
        $treeA = new TrimmedMerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d'),
            new Node('e')
        );
        $this->assertSame(
            'f787c92259c4eacec8128ef3fbcef28b712abc1d6fb4733bab6e00da152b6bfa',
            $treeA->getRoot()
        );
        $treeA->setHashSize(SODIUM_CRYPTO_GENERICHASH_BYTES_MAX);
        $this->assertSame(
            'e13f9abda94b01cc4d4789c8f5ddfdf77813b3397de6d60ffd4ac508be7b4404834cb306e7dda087f91be4998d1e5856a8dc082ba05e1460cd313a802d3271a7',
            $treeA->getRoot()
        );
    }

    public function testPersonalizedHash()
    {
        $treeA = new TrimmedMerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d'),
            new Node('e')
        );
        $this->assertSame(
            'f787c92259c4eacec8128ef3fbcef28b712abc1d6fb4733bab6e00da152b6bfa',
            $treeA->getRoot()
        );
        $treeA->setPersonalizationString('Halite unit test framework');
        $this->assertSame(
            'ab22c58f9e82fdfa01bee98220429b3eed089d0e8b190a3db9801d84b7f90cbf',
            $treeA->getRoot()
        );
    }

    public function testCompat()
    {
        $treeA = new MerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d')
        );
        $treeB = new TrimmedMerkleTree(
            new Node('a'),
            new Node('b'),
            new Node('c'),
            new Node('d')
        );
        $this->assertSame(
            $treeA->getRoot(),
            $treeB->getRoot()
        );

        $personal = random_bytes(32);
        $treeA->setPersonalizationString($personal);
        $treeB->setPersonalizationString($personal);
        // @phpstan-ignore method.alreadyNarrowedType (Personalization changes both previously compared roots.)
        $this->assertSame(
            $treeA->getRoot(),
            $treeB->getRoot()
        );
    }
}
