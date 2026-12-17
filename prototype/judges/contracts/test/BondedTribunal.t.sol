// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BondedTribunal} from "../src/BondedTribunal.sol";

// Minimal cheatcode interface, so the suite needs no downloaded dependency.
interface Vm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address sender) external;
    function deal(address account, uint256 balance) external;
    function warp(uint256 timestamp) external;
    function expectRevert() external;
}

contract BondedTribunalTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    BondedTribunal t;
    uint256 constant CUSTODIAN_PK = 0xA11CE;
    uint256 constant ATTACKER_PK = 0xBAD;
    address custodian;
    address alice = address(0xA1);
    address bob = address(0xB0B);

    receive() external payable {}

    function setUp() public {
        t = new BondedTribunal(15000, 14 days); // 150% bond, 14-day unbonding
        custodian = vm.addr(CUSTODIAN_PK);
        vm.deal(custodian, 1000 ether);
        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
    }

    function _bondAndMint() internal {
        vm.prank(custodian);
        t.lockBond{value: 150 ether}(custodian);
        vm.prank(custodian);
        t.mint(keccak256("deposit-1"), alice, 60, 60 ether);
        vm.prank(custodian);
        t.mint(keccak256("deposit-2"), bob, 40, 40 ether);
        // 100 custodied, 150 bonded, 100 tokens: 60 / 40.
    }

    function testMintRefusedWithoutBond() public {
        vm.prank(custodian);
        vm.expectRevert();
        t.mint(keccak256("d"), alice, 1, 1 ether);
    }

    function testMintRefusedBeyondCoverage() public {
        vm.prank(custodian);
        t.lockBond{value: 150 ether}(custodian);
        vm.prank(custodian);
        vm.expectRevert(); // 101 custodied needs 151.5 of bond
        t.mint(keccak256("d"), alice, 101, 101 ether);
    }

    function testDepositCannotMintTwice() public {
        _bondAndMint();
        vm.prank(custodian);
        vm.expectRevert();
        t.mint(keccak256("deposit-1"), alice, 1, 1);
    }

    function testTheftSlashCompensatesProRata() public {
        _bondAndMint();
        bytes32 theft = keccak256("unauthorized-spend");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CUSTODIAN_PK, t.spendDigest(theft));
        t.slashUnauthorized(custodian, theft, v, r, s);
        require(t.compensationPool() == 150 ether, "whole bond to holders");
        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        t.claimCompensation(60);
        require(alice.balance - aliceBefore == 90 ether, "60% of 150");
        uint256 bobBefore = bob.balance;
        vm.prank(bob);
        t.claimCompensation(40);
        require(bob.balance - bobBefore == 60 ether, "40% of 150, no race");
        require(t.compensationPool() == 0, "pool drained exactly");
    }

    function testFalseAccusationFails() public {
        _bondAndMint();
        bytes32 invented = keccak256("never-signed");
        // Attacker signs it with the wrong key.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTACKER_PK, t.spendDigest(invented));
        vm.expectRevert();
        t.slashUnauthorized(custodian, invented, v, r, s);
    }

    function testAuthorizedSpendIsNotEvidence() public {
        _bondAndMint();
        bytes32 honest = keccak256("committed-cet");
        vm.prank(custodian);
        t.authorizeSpend(honest);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CUSTODIAN_PK, t.spendDigest(honest));
        vm.expectRevert();
        t.slashUnauthorized(custodian, honest, v, r, s);
    }

    function testEquivocationSlashesButSingleFalseStatementDoesNot() public {
        _bondAndMint();
        bytes32 a = keccak256("price-90000");
        bytes32 b = keccak256("price-45000");
        (uint8 vA, bytes32 rA, bytes32 sA) = vm.sign(CUSTODIAN_PK, t.attestationDigest(7, a));
        (uint8 vB, bytes32 rB, bytes32 sB) = vm.sign(CUSTODIAN_PK, t.attestationDigest(7, b));
        // Same statement twice is not equivocation.
        vm.expectRevert();
        t.slashEquivocation(custodian, 7, a, vA, rA, sA, a, vA, rA, sA);
        t.slashEquivocation(custodian, 7, a, vA, rA, sA, b, vB, rB, sB);
        require(t.compensationPool() == 150 ether, "slashed");
    }

    function testHonestExitWaitsOutDelay() public {
        _bondAndMint();
        vm.prank(custodian);
        vm.expectRevert(); // still custodying
        t.requestExit();
        vm.prank(custodian);
        t.releaseCustody(100 ether);
        vm.prank(custodian);
        t.requestExit();
        vm.prank(custodian);
        vm.expectRevert(); // delay not over: late evidence must still land
        t.withdrawBond();
        vm.warp(block.timestamp + 14 days);
        uint256 before = custodian.balance;
        vm.prank(custodian);
        t.withdrawBond();
        require(custodian.balance - before == 150 ether, "honest bond returned whole");
    }

    function testTransfer() public {
        _bondAndMint();
        vm.prank(alice);
        t.transfer(bob, 10);
        require(t.balanceOf(alice) == 50 && t.balanceOf(bob) == 50, "moved");
    }

    function testRedeemBurns() public {
        _bondAndMint();
        vm.prank(alice);
        t.redeem(25);
        require(t.balanceOf(alice) == 35 && t.totalSupply() == 75, "burned");
    }
}
