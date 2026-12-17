// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "../src/BitcoinSPV.sol";
import {HeaderRelay} from "../src/HeaderRelay.sol";
import {TheftTribunal} from "../src/TheftTribunal.sol";
import {BtcBuilder, Assertions} from "./BitcoinTestBuilder.sol";

// Correctly constructed synthetic Bitcoin data (see BitcoinTestBuilder):
// real serializations, Merkle trees, witness commitments and mined
// headers; filler signatures, because no node judged the scripts here.
// The regtest rehearsal is the leg where Bitcoin Core itself accepts
// the theft. What these tests prove is the contract's half: given a
// confirmed unauthorized spend, exactly the signers pay, and every
// forgery tried below fails.
contract TheftTribunalTest is Assertions {
    event log_named_uint(string key, uint256 val);

    uint32 constant BITS = BtcBuilder.REGTEST_BITS;
    uint32 constant T0 = 1_700_000_000;
    bytes32 constant OUTPOINT = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
    bytes32 constant OUTPOINT2 = 0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;
    // Guards 0..4 sign, 5 and 6 are honest. Leaf order, 0-based.
    uint256 constant THIEVES = 0x1f;

    HeaderRelay relay;
    TheftTribunal tribunal;
    address[7] judgeAddrs;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address presenter = address(0x9E57);
    bytes32 authorizedRoot;
    uint256 vaultId;
    bytes32 _tip;
    uint32 _tag = 1000;
    uint32 _bt = T0;

    receive() external payable {}

    // ------------------------------------------------------------ fixtures

    function _leaf() internal pure returns (bytes memory) {
        // The guarded leaf's real size, filler contents: seven 32-byte
        // keys with CHECKSIGADD, threshold, two party keys.
        return BtcBuilder.filler(250, 0x20);
    }

    /// [HP, U, G7..G1, script, control], as guarded.rs assembles it.
    function _stack(uint256 signerMask, bytes memory script) internal pure returns (bytes[] memory s) {
        s = new bytes[](11);
        s[0] = BtcBuilder.filler(64, 0xa0);
        s[1] = BtcBuilder.filler(64, 0xb0);
        for (uint256 i = 0; i < 7; i++) {
            uint256 guard = 6 - i;
            s[2 + i] = (signerMask >> guard) & 1 == 1
                ? BtcBuilder.filler(64, uint8(0x10 + guard))
                : new bytes(0);
        }
        s[9] = script;
        s[10] = BtcBuilder.filler(33, 0xc0);
    }

    function _cetRaw() internal pure returns (bytes memory) {
        return BtcBuilder.spendTx(OUTPOINT, 1, _stack(THIEVES, _leaf()), 900_000, 0x11);
    }

    function _theftRaw(bytes32 outpoint, uint256 mask, bytes memory script) internal pure returns (bytes memory) {
        return BtcBuilder.spendTx(outpoint, 1, _stack(mask, script), 999_000, 0x66);
    }

    /// 603 authorized txids including the real CET above; the other 602
    /// are spaced stand-ins, so the tree (1024 leaves, depth 10) is the
    /// real size. The rehearsal enumerates the actual presigned set.
    function _leaves() internal pure returns (bytes32[] memory) {
        bytes32[] memory txids = new bytes32[](603);
        for (uint256 i = 0; i < 602; i++) {
            txids[i] = bytes32((i + 1) << 200 | uint256(keccak256(abi.encodePacked("cet", i))) >> 64);
        }
        txids[602] = BitcoinSPV.parseTx(_cetRaw()).txid;
        return BtcBuilder.sortedLeaves(txids);
    }

    function _registration(bytes32 outpoint) internal view returns (TheftTribunal.VaultRegistration memory r) {
        r.outpointTxid = outpoint;
        r.vout = 1;
        r.authorizedRoot = authorizedRoot;
        r.judges = new address[](7);
        r.judgeWitnessSlots = new uint256[](7);
        for (uint256 i = 0; i < 7; i++) {
            r.judges[i] = judgeAddrs[i];
            r.judgeWitnessSlots[i] = 8 - i; // guard i, witness [HP,U,G7..G1,...]
        }
        r.leafScriptHash = sha256(_leaf());
        r.expectedStackLength = 11;
        r.minJudgeSigners = 5;
        r.beneficiaries = new address[](2);
        r.beneficiaries[0] = alice;
        r.beneficiaries[1] = bob;
        r.sharesBps = new uint256[](2);
        r.sharesBps[0] = 6000;
        r.sharesBps[1] = 4000;
        r.coverage = 40 ether;
        r.minBondPerJudge = 5 ether;
        r.liabilityEnd = block.timestamp + 90 days;
    }

    function _consentAll(uint256 id) internal {
        for (uint256 i = 0; i < 7; i++) {
            vm.prank(judgeAddrs[i]);
            tribunal.confirmVault(id);
        }
    }

    function setUp() public {
        vm.warp(T0);
        BtcBuilder.Block memory g = BtcBuilder.emptyBlock(bytes32(0), T0, BITS, 100);
        relay = new HeaderRelay(100, g.header, 0, BtcBuilder.REGTEST_POW_LIMIT, true);
        _tip = g.hash;
        // 3 confirmations is a rehearsal number, never the security
        // parameter (the contract recommends 100 and says why).
        tribunal = new TheftTribunal(address(relay), 3, 30 days, 100);
        for (uint256 i = 0; i < 7; i++) {
            judgeAddrs[i] = address(uint160(0x1001 + i));
            vm.deal(judgeAddrs[i], 100 ether);
            vm.prank(judgeAddrs[i]);
            tribunal.lockBond{value: 10 ether}();
        }
        authorizedRoot = BtcBuilder.sortedRoot(_leaves());
        vaultId = tribunal.registerVault(_registration(OUTPOINT));
        _consentAll(vaultId);
    }

    /// Mine the transaction into a 16-transaction block (depth-4 trees)
    /// and add `extra` confirmation blocks, relaying every header.
    function _mine(bytes memory rawTx, uint256 extra) internal returns (BtcBuilder.Block memory b) {
        bytes[] memory txs = new bytes[](15);
        txs[0] = rawTx;
        for (uint256 i = 1; i < 15; i++) {
            txs[i] = BtcBuilder.legacyTx(keccak256(abi.encodePacked("filler", _tag, i)), 0, 1000 + uint64(i));
        }
        _bt += 600;
        b = BtcBuilder.buildBlock(_tip, _bt, BITS, _tag++, txs);
        relay.submitHeader(b.header);
        _tip = b.hash;
        _mineEmpty(extra);
    }

    function _mineEmpty(uint256 count) internal {
        for (uint256 i = 0; i < count; i++) {
            _bt += 600;
            BtcBuilder.Block memory e = BtcBuilder.emptyBlock(_tip, _bt, BITS, _tag++);
            relay.submitHeader(e.header);
            _tip = e.hash;
        }
    }

    function _proof(uint256 id, bytes memory rawTx, BtcBuilder.Block memory b)
        internal
        pure
        returns (TheftTribunal.TheftProof memory p)
    {
        p.vaultId = id;
        p.rawTx = rawTx;
        p.inputIndex = 0;
        p.blockHash = b.hash;
        p.txMerkleProof = BtcBuilder.merkleProof(b.txids, 1);
        p.txIndex = 1;
        p.wtxidMerkleProof = BtcBuilder.merkleProof(b.wtxids, 1);
        p.coinbaseRawTx = b.coinbase;
        p.coinbaseMerkleProof = BtcBuilder.merkleProof(b.txids, 0);
        bytes32 txid = BitcoinSPV.parseTx(rawTx).txid;
        (p.predTxid, p.predIndex, p.predProof, p.succTxid, p.succProof) =
            BtcBuilder.nonMembership(_leaves(), txid);
    }

    function _bond(address j) internal view returns (uint256) {
        (uint256 bond,,,) = tribunal.judges(j);
        return bond;
    }

    // ------------------------------------------------------------ the theft

    function testTheftSlashesSignersOnlyAndPaysEveryone() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        BtcBuilder.Block memory b = _mine(theft, 2);
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, b);

        vm.prank(presenter);
        uint256 g0 = gasleft();
        tribunal.proveTheft(p);
        emit log_named_uint("gas proveTheft (7 judges, depth-4 block, depth-10 set)", g0 - gasleft());

        for (uint256 i = 0; i < 5; i++) {
            assertEq(_bond(judgeAddrs[i]), 0, "thief kept bond");
            assertTrue(tribunal.wasSlashedFor(vaultId, judgeAddrs[i]), "thief not marked");
        }
        // The honest two: untouched, to the wei.
        assertEq(_bond(judgeAddrs[5]), 10 ether, "honest judge 5 punished");
        assertEq(_bond(judgeAddrs[6]), 10 ether, "honest judge 6 punished");
        (,,, bool slashed5) = tribunal.judges(judgeAddrs[5]);
        assertFalse(slashed5, "honest judge marked slashed");

        // 50 seized, 1% bounty, 40 coverage, 9.5 kept for what the
        // same keys can still reach.
        assertEq(presenter.balance, 0.5 ether, "bounty");
        assertEq(tribunal.reservePool(), 9.5 ether, "reserve");
        (,,,,,,, bool incident, bool collective,, uint256 total,) = tribunal.getVault(vaultId);
        assertTrue(incident && !collective, "incident should be attributed");
        assertEq(total, 40 ether, "compensation total");

        vm.prank(bob); // late or early, the shares were fixed at slash time
        g0 = gasleft();
        tribunal.claimCompensation(vaultId);
        emit log_named_uint("gas claimCompensation", g0 - gasleft());
        vm.prank(alice);
        tribunal.claimCompensation(vaultId);
        assertEq(alice.balance, 24 ether, "alice 60%");
        assertEq(bob.balance, 16 ether, "bob 40%");

        vm.prank(alice);
        vm.expectRevert();
        tribunal.claimCompensation(vaultId); // twice
        vm.prank(presenter);
        vm.expectRevert();
        tribunal.claimCompensation(vaultId); // not a beneficiary
    }

    function testGasLifecycle() public {
        address fresh = address(0xF12E5);
        vm.deal(fresh, 100 ether);
        vm.prank(fresh);
        uint256 g0 = gasleft();
        tribunal.lockBond{value: 10 ether}();
        emit log_named_uint("gas lockBond", g0 - gasleft());

        TheftTribunal.VaultRegistration memory r = _registration(OUTPOINT2);
        g0 = gasleft();
        uint256 id = tribunal.registerVault(r);
        emit log_named_uint("gas registerVault (7 judges, 2 beneficiaries)", g0 - gasleft());

        vm.prank(judgeAddrs[0]);
        g0 = gasleft();
        tribunal.confirmVault(id);
        emit log_named_uint("gas confirmVault", g0 - gasleft());
    }

    function testRepeatedProofFails() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, _mine(theft, 2));
        tribunal.proveTheft(p);
        vm.expectRevert();
        tribunal.proveTheft(p);
    }

    function testUnconfirmedTheftWaitsThenLands() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        BtcBuilder.Block memory b = _mine(theft, 0); // 1 of 3 confirmations
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, b);
        vm.expectRevert();
        tribunal.proveTheft(p);
        _mineEmpty(2);
        tribunal.proveTheft(p);
        assertEq(_bond(judgeAddrs[0]), 0, "thief survived confirmations");
    }

    // ------------------------------------------------------------- forgeries

    function testLegitimateCetCannotBeProvenAsTheft() public {
        bytes memory cet = _cetRaw();
        BtcBuilder.Block memory b = _mine(cet, 2);
        // The best forgery available: genuine proofs for the leaves on
        // either side of the CET, skipping its own leaf. Adjacency is
        // what kills it.
        bytes32[] memory leaves = _leaves();
        bytes32 txid = BitcoinSPV.parseTx(cet).txid;
        uint256 k = 0;
        while (leaves[k] != txid) k++;
        TheftTribunal.TheftProof memory p;
        p.vaultId = vaultId;
        p.rawTx = cet;
        p.blockHash = b.hash;
        p.txMerkleProof = BtcBuilder.merkleProof(b.txids, 1);
        p.txIndex = 1;
        p.wtxidMerkleProof = BtcBuilder.merkleProof(b.wtxids, 1);
        p.coinbaseRawTx = b.coinbase;
        p.coinbaseMerkleProof = BtcBuilder.merkleProof(b.txids, 0);
        p.predTxid = leaves[k - 1];
        p.predIndex = k - 1;
        p.predProof = BtcBuilder.sortedProof(leaves, k - 1);
        p.succTxid = leaves[k + 1];
        p.succProof = BtcBuilder.sortedProof(leaves, k + 1);
        vm.expectRevert();
        tribunal.proveTheft(p);
        assertEq(_bond(judgeAddrs[0]), 10 ether, "legitimate settlement slashed a judge");
    }

    function testTamperedWitnessFailsAgainstCommitment() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        BtcBuilder.Block memory b = _mine(theft, 2);
        // Same txid, one more signature: frame an honest judge. The
        // txid tree still agrees; the coinbase witness commitment is
        // the thing that refuses.
        bytes memory framed = _theftRaw(OUTPOINT, THIEVES | 0x20, _leaf());
        assertEq32(BitcoinSPV.parseTx(framed).txid, BitcoinSPV.parseTx(theft).txid, "setup: same txid");
        TheftTribunal.TheftProof memory p = _proof(vaultId, framed, b);
        vm.expectRevert();
        tribunal.proveTheft(p);
        assertEq(_bond(judgeAddrs[5]), 10 ether, "framed judge punished");
    }

    function testFakeInclusionAndWrongOutpointFail() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        BtcBuilder.Block memory b = _mine(theft, 2);
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, b);
        p.txMerkleProof[0] = bytes32(uint256(p.txMerkleProof[0]) ^ 1);
        vm.expectRevert();
        tribunal.proveTheft(p);

        bytes memory other = _theftRaw(OUTPOINT2, THIEVES, _leaf());
        BtcBuilder.Block memory b2 = _mine(other, 2);
        TheftTribunal.TheftProof memory q = _proof(vaultId, other, b2);
        vm.expectRevert();
        tribunal.proveTheft(q); // a real spend, of somebody else's UTXO
    }

    // ------------------------------------------------- attribution fallbacks

    function testUnknownSpendPathSlashesCollectively() public {
        // A leaf the registration never described. Attribution cannot
        // be established, and the answer is never "nobody pays".
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, BtcBuilder.filler(250, 0x77));
        tribunal.proveTheft(_proof(vaultId, theft, _mine(theft, 2)));
        (,,,,,,,, bool collective,,,) = tribunal.getVault(vaultId);
        assertTrue(collective, "should be collective");
        for (uint256 i = 0; i < 7; i++) {
            assertEq(_bond(judgeAddrs[i]), 0, "collective slash missed a judge");
        }
        assertEq(tribunal.reservePool(), 29.3 ether, "70 seized, 0.7 bounty, 40 paid");
    }

    function testAnnexCannotForceCollectiveSlashing() public {
        bytes[] memory s = _stack(THIEVES, _leaf());
        bytes[] memory withAnnex = new bytes[](12);
        for (uint256 i = 0; i < 11; i++) withAnnex[i] = s[i];
        withAnnex[11] = abi.encodePacked(bytes1(0x50), BtcBuilder.filler(20, 1));
        bytes memory theft = BtcBuilder.spendTx(OUTPOINT, 1, withAnnex, 999_000, 0x66);
        tribunal.proveTheft(_proof(vaultId, theft, _mine(theft, 2)));
        assertEq(_bond(judgeAddrs[5]), 10 ether, "annex punished an honest judge");
        assertEq(_bond(judgeAddrs[0]), 0, "thief hid behind an annex");
    }

    function testPatientCoalitionSecondVaultPaidFromReserve() public {
        uint256 id2 = tribunal.registerVault(_registration(OUTPOINT2));
        _consentAll(id2);
        bytes memory theft1 = _theftRaw(OUTPOINT, THIEVES, _leaf());
        tribunal.proveTheft(_proof(vaultId, theft1, _mine(theft1, 2)));
        assertEq(tribunal.reservePool(), 9.5 ether, "reserve after first theft");
        // The same keys, bonds already gone, steal the second vault.
        // Nothing left to seize; the reserve is what the victims get —
        // partial here because this fixture's coverage was not sized
        // for two vaults, and the contract does not pretend otherwise.
        bytes memory theft2 = _theftRaw(OUTPOINT2, THIEVES, _leaf());
        tribunal.proveTheft(_proof(id2, theft2, _mine(theft2, 2)));
        (,,,,,,,,,, uint256 total,) = tribunal.getVault(id2);
        assertEq(total, 9.5 ether, "second vault paid from reserve");
        assertEq(tribunal.reservePool(), 0, "reserve not spent");
        assertEq(_bond(judgeAddrs[6]), 10 ether, "honest judge punished in round two");
    }

    // ------------------------------------------------- bonds, consent, rules

    function testUnbondingServesBothClocks() public {
        address outsider = address(0x007);
        vm.deal(outsider, 10 ether);
        vm.prank(outsider);
        tribunal.lockBond{value: 10 ether}();
        vm.prank(outsider);
        tribunal.requestUnbonding();
        vm.prank(judgeAddrs[6]);
        tribunal.requestUnbonding();

        vm.warp(T0 + 29 days);
        vm.prank(outsider);
        vm.expectRevert();
        tribunal.withdrawBond(); // delay not served

        vm.warp(T0 + 31 days);
        vm.prank(outsider);
        tribunal.withdrawBond();
        assertEq(outsider.balance, 10 ether, "outsider bond back");
        vm.prank(judgeAddrs[6]);
        vm.expectRevert();
        tribunal.withdrawBond(); // delay served, vault liability not

        vm.warp(T0 + 91 days);
        vm.prank(judgeAddrs[6]);
        tribunal.withdrawBond();
        assertEq(_bond(judgeAddrs[6]), 0, "honest judge could not leave");
    }

    function testConsentIsTheOnlyDoorToLiability() public {
        // A squatter registers the same outpoint with a fake root: it
        // blocks nothing and binds nobody.
        TheftTribunal.VaultRegistration memory fake = _registration(OUTPOINT);
        fake.authorizedRoot = keccak256("fake root");
        uint256 squat = tribunal.registerVault(fake);
        TheftTribunal.TheftProof memory p;
        p.vaultId = squat;
        vm.expectRevert();
        tribunal.proveTheft(p); // not active: no judge consented

        vm.prank(alice);
        vm.expectRevert();
        tribunal.confirmVault(squat); // not a named judge (and unbonded)

        // A named judge below the vault's bond floor cannot consent.
        TheftTribunal.VaultRegistration memory r = _registration(OUTPOINT2);
        r.minBondPerJudge = 11 ether;
        uint256 id = tribunal.registerVault(r);
        vm.prank(judgeAddrs[0]);
        vm.expectRevert();
        tribunal.confirmVault(id);

        // Six of seven consents is not active.
        uint256 id2 = tribunal.registerVault(_registration(OUTPOINT2));
        for (uint256 i = 0; i < 6; i++) {
            vm.prank(judgeAddrs[i]);
            tribunal.confirmVault(id2);
        }
        (,,,,,, bool active,,,,,) = tribunal.getVault(id2);
        assertFalse(active, "active without every judge");
    }

    function testRegistrationRefusesNonsense() public {
        TheftTribunal.VaultRegistration memory r = _registration(OUTPOINT2);
        r.sharesBps[0] = 5000; // 90% total
        vm.expectRevert();
        tribunal.registerVault(r);

        r = _registration(OUTPOINT2);
        r.judgeWitnessSlots[0] = 9; // the script itself
        vm.expectRevert();
        tribunal.registerVault(r);

        r = _registration(OUTPOINT2);
        r.judgeWitnessSlots[1] = r.judgeWitnessSlots[0]; // one slot, two judges
        vm.expectRevert();
        tribunal.registerVault(r);

        r = _registration(OUTPOINT2);
        r.minJudgeSigners = 8;
        vm.expectRevert();
        tribunal.registerVault(r);
    }

    function testSlashedJudgeNeverReturns() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        tribunal.proveTheft(_proof(vaultId, theft, _mine(theft, 2)));
        vm.prank(judgeAddrs[0]);
        vm.expectRevert();
        tribunal.lockBond{value: 10 ether}();
    }
}
