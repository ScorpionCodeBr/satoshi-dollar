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
        // Sized by the summed-coverage gate: ceil(25 / 5 signers) = 5
        // charged per judge, so a bond of 10 answers for exactly two
        // such vaults live at once and a third consent is refused.
        r.coverage = 25 ether;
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
        tribunal = new TheftTribunal(address(relay), 3, 30 days, 100, 18 days);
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

    /// Lodge, serve the whole challenge window, finalize. Tests that
    /// are about the window itself do the steps by hand.
    function _proveAndFinalize(TheftTribunal.TheftProof memory p) internal {
        tribunal.proveTheft(p);
        vm.warp(block.timestamp + 18 days);
        tribunal.finalizeTheft(p.vaultId);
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
        emit log_named_uint("gas proveTheft lodge (7 judges, depth-4 block, depth-10 set)", g0 - gasleft());
        // Lodged is not sentenced: no bond has moved.
        assertEq(_bond(judgeAddrs[0]), 10 ether, "lodging slashed somebody");
        vm.expectRevert();
        tribunal.finalizeTheft(vaultId); // window still open
        vm.warp(block.timestamp + 18 days);
        g0 = gasleft();
        tribunal.finalizeTheft(vaultId); // anyone; not the presenter
        emit log_named_uint("gas finalizeTheft", g0 - gasleft());

        for (uint256 i = 0; i < 5; i++) {
            assertEq(_bond(judgeAddrs[i]), 0, "thief kept bond");
            assertTrue(tribunal.wasSlashedFor(vaultId, judgeAddrs[i]), "thief not marked");
        }
        // The honest two: untouched, to the wei.
        assertEq(_bond(judgeAddrs[5]), 10 ether, "honest judge 5 punished");
        assertEq(_bond(judgeAddrs[6]), 10 ether, "honest judge 6 punished");
        (,,, bool slashed5) = tribunal.judges(judgeAddrs[5]);
        assertFalse(slashed5, "honest judge marked slashed");

        // 50 seized, 1% bounty, 25 coverage, 24.5 kept for what the
        // same keys can still reach.
        assertEq(tribunal.bountyOwed(presenter), 0.5 ether, "bounty owed to the presenter");
        vm.prank(presenter);
        tribunal.withdrawBounty();
        assertEq(presenter.balance, 0.5 ether, "bounty pulled");
        vm.prank(presenter);
        vm.expectRevert();
        tribunal.withdrawBounty(); // twice
        assertEq(tribunal.reservePool(), 24.5 ether, "reserve");
        (,,,,,,, bool incident, bool collective,, uint256 total,) = tribunal.getVault(vaultId);
        assertTrue(incident && !collective, "incident should be attributed");
        assertEq(total, 25 ether, "compensation total");

        vm.prank(bob); // late or early, the shares were fixed at slash time
        g0 = gasleft();
        tribunal.claimCompensation(vaultId);
        emit log_named_uint("gas claimCompensation", g0 - gasleft());
        vm.prank(alice);
        tribunal.claimCompensation(vaultId);
        assertEq(alice.balance, 15 ether, "alice 60%");
        assertEq(bob.balance, 10 ether, "bob 40%");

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
        tribunal.proveTheft(p); // a case is already lodged
        vm.warp(block.timestamp + 18 days);
        tribunal.finalizeTheft(vaultId);
        vm.expectRevert();
        tribunal.proveTheft(p); // and one incident per vault
        vm.expectRevert();
        tribunal.finalizeTheft(vaultId); // nothing lodged any more
    }

    function testUnconfirmedTheftWaitsThenLands() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        BtcBuilder.Block memory b = _mine(theft, 0); // 1 of 3 confirmations
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, b);
        vm.expectRevert();
        tribunal.proveTheft(p);
        _mineEmpty(2);
        _proveAndFinalize(p);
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
        _proveAndFinalize(_proof(vaultId, theft, _mine(theft, 2)));
        (,,,,,,,, bool collective,,,) = tribunal.getVault(vaultId);
        assertTrue(collective, "should be collective");
        for (uint256 i = 0; i < 7; i++) {
            assertEq(_bond(judgeAddrs[i]), 0, "collective slash missed a judge");
        }
        assertEq(tribunal.reservePool(), 44.3 ether, "70 seized, 0.7 bounty, 25 paid");
    }

    function testAnnexCannotForceCollectiveSlashing() public {
        bytes[] memory s = _stack(THIEVES, _leaf());
        bytes[] memory withAnnex = new bytes[](12);
        for (uint256 i = 0; i < 11; i++) withAnnex[i] = s[i];
        withAnnex[11] = abi.encodePacked(bytes1(0x50), BtcBuilder.filler(20, 1));
        bytes memory theft = BtcBuilder.spendTx(OUTPOINT, 1, withAnnex, 999_000, 0x66);
        _proveAndFinalize(_proof(vaultId, theft, _mine(theft, 2)));
        assertEq(_bond(judgeAddrs[5]), 10 ether, "annex punished an honest judge");
        assertEq(_bond(judgeAddrs[0]), 0, "thief hid behind an annex");
    }

    function testPatientCoalitionSecondVaultPaidFromReserve() public {
        uint256 id2 = tribunal.registerVault(_registration(OUTPOINT2));
        _consentAll(id2);
        bytes memory theft1 = _theftRaw(OUTPOINT, THIEVES, _leaf());
        _proveAndFinalize(_proof(vaultId, theft1, _mine(theft1, 2)));
        assertEq(tribunal.reservePool(), 24.5 ether, "reserve after first theft");
        // The same keys, bonds already gone, steal the second vault.
        // Nothing left to seize; the reserve is what the victims get.
        // The gate had sized the bonds for both vaults at exactly 1x
        // coverage, so the second vault is the first theft's bounty
        // short — 24.5 of 25 — which is why the safety margin above
        // the gate exists, and the contract does not pretend otherwise.
        bytes memory theft2 = _theftRaw(OUTPOINT2, THIEVES, _leaf());
        _proveAndFinalize(_proof(id2, theft2, _mine(theft2, 2)));
        (,,,,,,,,,, uint256 total,) = tribunal.getVault(id2);
        assertEq(total, 24.5 ether, "second vault paid from reserve");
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
        _proveAndFinalize(_proof(vaultId, theft, _mine(theft, 2)));
        vm.prank(judgeAddrs[0]);
        vm.expectRevert();
        tribunal.lockBond{value: 10 ether}();
    }

    // ------------------------------------------- the summed-coverage gate

    /// A one-judge, one-signer vault: its charge is its whole coverage,
    /// which makes the gate's arithmetic readable to the wei.
    function _solo(address judge, uint256 coverage, uint256 tag, uint256 liabilityDays)
        internal
        returns (uint256)
    {
        TheftTribunal.VaultRegistration memory r;
        r.outpointTxid = bytes32(uint256(0xd000 + tag));
        r.vout = 1;
        r.authorizedRoot = keccak256("root");
        r.judges = new address[](1);
        r.judges[0] = judge;
        r.judgeWitnessSlots = new uint256[](1);
        r.judgeWitnessSlots[0] = 0;
        r.leafScriptHash = keccak256("leaf");
        r.expectedStackLength = 3;
        r.minJudgeSigners = 1;
        r.beneficiaries = new address[](1);
        r.beneficiaries[0] = alice;
        r.sharesBps = new uint256[](1);
        r.sharesBps[0] = 10000;
        r.coverage = coverage;
        r.minBondPerJudge = 1;
        r.liabilityEnd = block.timestamp + liabilityDays * 1 days;
        return tribunal.registerVault(r);
    }

    function _freshJudge(uint256 bond) internal returns (address judge) {
        judge = address(0xCA7E);
        vm.deal(judge, 1000 ether);
        vm.prank(judge);
        tribunal.lockBond{value: bond}();
    }

    function testSummedCoverageGateRefusesTheReproducedFlaw() public {
        // The gap as reproduced against the contract before this gate:
        // a bond of 100 consented to two live vaults of 80 each, 160
        // promised on 100 standing, because consent checked one
        // vault's floor and never the sum.
        address judge = _freshJudge(100 ether);
        uint256 a = _solo(judge, 80 ether, 1, 90);
        vm.prank(judge);
        tribunal.confirmVault(a);
        assertEq(tribunal.committedCoverage(judge), 80 ether, "first charge");
        uint256 b = _solo(judge, 80 ether, 2, 90);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(b); // 160 on 100: refused now
        // The exact boundary: 20 more fits to the wei, 1 wei more does not.
        uint256 c = _solo(judge, 20 ether, 3, 90);
        vm.prank(judge);
        tribunal.confirmVault(c);
        assertEq(tribunal.committedCoverage(judge), 100 ether, "equal to the bond passes");
        uint256 d = _solo(judge, 1, 4, 90);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(d); // one wei over
    }

    function testChargeIsTheThresholdShareRoundedAgainstTheJudge() public {
        // At least minJudgeSigners must sign a theft, so each judge is
        // charged ceil(coverage / threshold): the thieves' charges
        // always sum to at least the coverage, and nobody is charged
        // a whole vault seven times over.
        TheftTribunal.VaultRegistration memory r = _registration(OUTPOINT2);
        r.coverage = 24 ether + 1; // one wei past divisible, never rounded down
        uint256 id = tribunal.registerVault(r);
        assertEq(tribunal.coverageChargeOf(id), 4.8 ether + 1, "ceil share");
        assertTrue(tribunal.coverageChargeOf(id) * 5 >= 24 ether + 1, "thieves cover it");
        // A vault nobody else consented to still charges the one who
        // did: consent is the commitment, activation is not.
        vm.prank(judgeAddrs[6]);
        tribunal.confirmVault(id);
        assertEq(tribunal.committedCoverage(judgeAddrs[6]), 9.8 ether + 1, "inactive still charges");
        (,,,,,, bool active,,,,,) = tribunal.getVault(id);
        assertFalse(active, "one consent activated a vault");
    }

    function testCoverageIsNeverReleasedEarly() public {
        address judge = _freshJudge(100 ether);
        uint256 a = _solo(judge, 80 ether, 1, 90);
        vm.prank(judge);
        tribunal.confirmVault(a);
        // Quiet, settled-looking, nearly expired: none of it frees the
        // charge while a theft proof could still land and be paid.
        vm.expectRevert();
        tribunal.releaseCoverage(a, judge);
        vm.warp(T0 + 90 days); // the liability end itself, not past it
        vm.expectRevert();
        tribunal.releaseCoverage(a, judge);
        uint256 b = _solo(judge, 80 ether, 2, 90);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(b); // still promised to the first vault
        vm.warp(T0 + 90 days + 1);
        vm.prank(presenter); // anyone may clear expired bookkeeping
        tribunal.releaseCoverage(a, judge);
        assertEq(tribunal.committedCoverage(judge), 0, "expired charge released");
        vm.prank(judge);
        tribunal.confirmVault(b); // the same bond, honestly free now
        vm.expectRevert();
        tribunal.releaseCoverage(a, judge); // twice is nothing
    }

    function testTopUpGrowsCapacityAndWithdrawalCannotUndercutLiveCoverage() public {
        address judge = _freshJudge(100 ether);
        uint256 a = _solo(judge, 80 ether, 1, 90);
        uint256 b = _solo(judge, 80 ether, 2, 90);
        vm.prank(judge);
        tribunal.confirmVault(a);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(b);
        vm.prank(judge);
        tribunal.lockBond{value: 60 ether}(); // capacity grows only this way
        vm.prank(judge);
        tribunal.confirmVault(b);
        assertEq(tribunal.committedCoverage(judge), 160 ether, "topped up and committed");
        // No partial withdrawal exists, and the whole bond cannot
        // leave under live coverage however long the delay was served.
        vm.prank(judge);
        tribunal.requestUnbonding();
        vm.warp(T0 + 31 days); // delay served, liability live
        vm.prank(judge);
        vm.expectRevert();
        tribunal.withdrawBond();
    }

    function testDuplicateConsentCountsOnceAndExpiredVaultRefusesConsent() public {
        address judge = _freshJudge(100 ether);
        uint256 a = _solo(judge, 80 ether, 1, 90);
        vm.prank(judge);
        tribunal.confirmVault(a);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(a);
        assertEq(tribunal.committedCoverage(judge), 80 ether, "counted twice");
        uint256 short_ = _solo(judge, 10 ether, 2, 1);
        vm.warp(T0 + 2 days);
        vm.prank(judge);
        vm.expectRevert();
        tribunal.confirmVault(short_); // liability already over
        assertEq(tribunal.committedCoverage(judge), 80 ether, "expired vault charged");
    }

    function testIncidentReleasesThatVaultAndOnlyThatVault() public {
        uint256 id2 = tribunal.registerVault(_registration(OUTPOINT2));
        _consentAll(id2); // every bond of 10 now carries 5 + 5
        assertEq(tribunal.committedCoverage(judgeAddrs[6]), 10 ether, "two vaults, full bond");
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        _proveAndFinalize(_proof(vaultId, theft, _mine(theft, 2)));
        // The judged vault can never be judged again, so its charge
        // ends with the sentence; the other live vault's charge stands
        // for everyone — for the honest as capacity still promised,
        // for the slashed as the honest record that it now stands on
        // the reserve.
        assertEq(tribunal.committedCoverage(judgeAddrs[6]), 5 ether, "honest charge not freed");
        assertEq(tribunal.committedCoverage(judgeAddrs[0]), 5 ether, "thief's other vault erased");
        assertEq(_bond(judgeAddrs[0]), 0, "thief kept bond");
        // The honest judge may promise the freed capacity again; the
        // slashed judge may not judge at all, gate or no gate.
        uint256 id3 = tribunal.registerVault(_registration(bytes32(uint256(0xcc))));
        vm.prank(judgeAddrs[6]);
        tribunal.confirmVault(id3);
        vm.prank(judgeAddrs[0]);
        vm.expectRevert();
        tribunal.confirmVault(id3);
        // And the judged vault itself takes no new consent.
        vm.prank(judgeAddrs[6]);
        vm.expectRevert();
        tribunal.confirmVault(vaultId);
    }

    // ------------------------------------------------- the challenge window

    /// The sharpest attack in THEFT_TRIBUNAL.md section 6, now with a
    /// defense that is code: a fork containing a "theft" is the
    /// heaviest chain a stale relay knows, the proof lodges — and then
    /// anyone relays the honest, heavier chain and the case collapses
    /// with every bond intact. Immediate slashing paid this fork.
    function testHeavierHonestChainDismissesALodgedFork() public {
        bytes32 checkpoint = _tip;
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        TheftTribunal.TheftProof memory p = _proof(vaultId, theft, _mine(theft, 2));
        tribunal.proveTheft(p); // lodged on the fork, 3 blocks of it
        assertEq(tribunal.pendingCaseCount(judgeAddrs[0]), 1, "case not lodged");
        vm.expectRevert();
        tribunal.challengeTheft(vaultId); // the fork is still heaviest

        // The honest chain: four blocks from the same checkpoint, no
        // theft in them, relayed by a stranger.
        bytes32 honest = checkpoint;
        for (uint256 i = 0; i < 4; i++) {
            _bt += 600;
            BtcBuilder.Block memory e = BtcBuilder.emptyBlock(honest, _bt, BITS, _tag++);
            relay.submitHeader(e.header);
            honest = e.hash;
        }
        assertEq32(relay.tipHash(), honest, "honest chain did not take the tip");

        // Even after the window, negligence is not a door: finalize
        // refuses a case whose chain provably lost.
        vm.warp(block.timestamp + 18 days);
        vm.expectRevert();
        tribunal.finalizeTheft(vaultId);
        tribunal.challengeTheft(vaultId);
        for (uint256 i = 0; i < 7; i++) {
            assertEq(_bond(judgeAddrs[i]), 10 ether, "a dismissed fork moved a bond");
            assertEq(tribunal.pendingCaseCount(judgeAddrs[i]), 0, "freeze not lifted");
        }
        (,,,,,,, bool incident,,,,) = tribunal.getVault(vaultId);
        assertFalse(incident, "dismissal recorded an incident");
        // And the fork proof cannot simply be lodged again: lodging
        // re-checks the heaviest chain from scratch.
        vm.expectRevert();
        tribunal.proveTheft(p);
    }

    function testLodgedCaseFreezesBondsCoverageAndConsent() public {
        bytes memory theft = _theftRaw(OUTPOINT, THIEVES, _leaf());
        tribunal.proveTheft(_proof(vaultId, theft, _mine(theft, 2)));
        // Every clock served and the liability end long past — the
        // lodged case alone still holds the bond.
        vm.prank(judgeAddrs[6]);
        tribunal.requestUnbonding();
        vm.warp(block.timestamp + 200 days);
        vm.prank(judgeAddrs[6]);
        vm.expectRevert();
        tribunal.withdrawBond();
        vm.expectRevert();
        tribunal.releaseCoverage(vaultId, judgeAddrs[6]);
        uint256 id2 = tribunal.registerVault(_registration(OUTPOINT2));
        vm.prank(judgeAddrs[6]);
        vm.expectRevert();
        tribunal.confirmVault(id2); // no new liability under a case
        // The window was served long ago and the chain never lost, so
        // the sentence still lands; the honest judge is then free.
        tribunal.finalizeTheft(vaultId);
        assertEq(_bond(judgeAddrs[0]), 0, "thief outwaited the case");
        assertEq(tribunal.pendingCaseCount(judgeAddrs[6]), 0, "freeze survived sentence");
    }

    function testChallengeNeedsACaseAndAWindowIsNotOptional() public {
        vm.expectRevert();
        tribunal.challengeTheft(vaultId); // nothing lodged
        vm.expectRevert();
        tribunal.finalizeTheft(vaultId);
        vm.expectRevert();
        new TheftTribunal(address(relay), 3, 30 days, 100, 0); // no window, no court
    }
}
