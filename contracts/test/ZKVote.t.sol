// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { Test } from "forge-std/Test.sol";
import { ZKVote } from "../src/ZKVote.sol";
import { IVerifier } from "../src/interfaces/IVerifier.sol";

/**
 * @title MockVerifier
 * @notice Test double for the Groth16 verifier.
 * @dev The real proof system is exercised off-chain (snarkjs `groth16 verify`
 *      in scripts/build.sh). These contract tests focus on ZKVote's access
 *      control, nullifier bookkeeping and tally logic, so we swap in a verifier
 *      whose result we can steer. By default it accepts; toggle `shouldVerify`
 *      to simulate a bad proof.
 */
contract MockVerifier is IVerifier {
    bool public shouldVerify = true;

    function setShouldVerify(bool v) external {
        shouldVerify = v;
    }

    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[5] calldata)
        external
        view
        returns (bool)
    {
        return shouldVerify;
    }
}

contract ZKVoteTest is Test {
    ZKVote internal vote;
    MockVerifier internal verifier;

    address internal owner = address(this);
    address internal stranger = address(0xBEEF);

    bytes32 internal constant ROOT = bytes32(uint256(0x1234567890abcdef));

    // Dummy Groth16 proof components — content is irrelevant under MockVerifier.
    uint256[2] internal pA = [uint256(1), uint256(2)];
    uint256[2][2] internal pB = [[uint256(1), uint256(2)], [uint256(3), uint256(4)]];
    uint256[2] internal pC = [uint256(5), uint256(6)];

    event ProposalCreated(
        uint256 indexed proposalId, bytes32 merkleRoot, uint64 startTime, uint64 endTime, string description
    );
    event VoteCast(uint256 indexed proposalId, uint256 indexed nullifierHash, bool support);

    function setUp() public {
        verifier = new MockVerifier();
        vote = new ZKVote(IVerifier(address(verifier)));
        // Move to a sane, non-zero timestamp so time windows are meaningful.
        vm.warp(1_700_000_000);
    }

    // ------------------------------------------------------------------ //
    //                              Helpers                               //
    // ------------------------------------------------------------------ //

    function _createOpenProposal() internal returns (uint256 id) {
        id = vote.createProposal("Increase treasury cap?", ROOT, uint64(block.timestamp), uint64(block.timestamp + 1 days));
    }

    // ------------------------------------------------------------------ //
    //                         Proposal creation                          //
    // ------------------------------------------------------------------ //

    function test_CreateProposal_StoresFieldsAndEmits() public {
        uint64 start = uint64(block.timestamp);
        uint64 end = uint64(block.timestamp + 7 days);

        vm.expectEmit(true, false, false, true);
        emit ProposalCreated(0, ROOT, start, end, "Adopt new logo");

        uint256 id = vote.createProposal("Adopt new logo", ROOT, start, end);

        assertEq(id, 0, "first id should be 0");
        assertEq(vote.proposalCount(), 1, "count increments");

        (string memory description, bytes32 root, uint64 s, uint64 e, uint128 yes, uint128 no, bool exists) =
            vote.proposals(0);

        assertEq(description, "Adopt new logo");
        assertEq(root, ROOT);
        assertEq(s, start);
        assertEq(e, end);
        assertEq(yes, 0);
        assertEq(no, 0);
        assertTrue(exists);
    }

    function test_CreateProposal_OnlyOwner() public {
        vm.prank(stranger);
        vm.expectRevert(ZKVote.NotOwner.selector);
        vote.createProposal("hostile takeover", ROOT, uint64(block.timestamp), uint64(block.timestamp + 1 days));
    }

    function test_CreateProposal_RejectsBadTimeWindow() public {
        vm.expectRevert(ZKVote.InvalidTimeWindow.selector);
        vote.createProposal("bad", ROOT, uint64(block.timestamp + 2 days), uint64(block.timestamp + 1 days));
    }

    function test_CreateProposal_RejectsZeroRoot() public {
        vm.expectRevert(ZKVote.RootMismatch.selector);
        vote.createProposal("no voters", bytes32(0), uint64(block.timestamp), uint64(block.timestamp + 1 days));
    }

    // ------------------------------------------------------------------ //
    //                              Voting                                //
    // ------------------------------------------------------------------ //

    function test_CastVote_TalliesYes() public {
        uint256 id = _createOpenProposal();

        vm.expectEmit(true, true, false, true);
        emit VoteCast(id, 111, true);
        vote.castVote(id, uint256(ROOT), 111, true, pA, pB, pC);

        (uint128 yes, uint128 no) = vote.getTally(id);
        assertEq(yes, 1, "yes tallied");
        assertEq(no, 0, "no untouched");
        assertTrue(vote.hasVoted(id, 111));
    }

    function test_CastVote_TalliesMixed() public {
        uint256 id = _createOpenProposal();

        vote.castVote(id, uint256(ROOT), 1, true, pA, pB, pC);
        vote.castVote(id, uint256(ROOT), 2, true, pA, pB, pC);
        vote.castVote(id, uint256(ROOT), 3, false, pA, pB, pC);

        (uint128 yes, uint128 no) = vote.getTally(id);
        assertEq(yes, 2, "two yes");
        assertEq(no, 1, "one no");
    }

    function test_CastVote_RejectsReusedNullifier() public {
        uint256 id = _createOpenProposal();

        vote.castVote(id, uint256(ROOT), 777, true, pA, pB, pC);

        // Same nullifier on the same proposal = double vote -> revert.
        vm.expectRevert(ZKVote.NullifierAlreadyUsed.selector);
        vote.castVote(id, uint256(ROOT), 777, false, pA, pB, pC);

        // Tally unchanged by the rejected second vote.
        (uint128 yes, uint128 no) = vote.getTally(id);
        assertEq(yes, 1);
        assertEq(no, 0);
    }

    function test_CastVote_SameNullifierDifferentProposalsAllowed() public {
        uint256 a = _createOpenProposal();
        uint256 b = _createOpenProposal();

        // A nullifier is scoped per-proposal (externalNullifier = proposalId),
        // so the same hash may legitimately appear on a different proposal.
        vote.castVote(a, uint256(ROOT), 42, true, pA, pB, pC);
        vote.castVote(b, uint256(ROOT), 42, true, pA, pB, pC);

        assertTrue(vote.hasVoted(a, 42));
        assertTrue(vote.hasVoted(b, 42));
    }

    function test_CastVote_RejectsWrongRoot() public {
        uint256 id = _createOpenProposal();
        vm.expectRevert(ZKVote.RootMismatch.selector);
        vote.castVote(id, uint256(0xDEAD), 1, true, pA, pB, pC);
    }

    function test_CastVote_RejectsUnknownProposal() public {
        vm.expectRevert(ZKVote.UnknownProposal.selector);
        vote.castVote(99, uint256(ROOT), 1, true, pA, pB, pC);
    }

    function test_CastVote_RejectsInvalidProof() public {
        uint256 id = _createOpenProposal();
        verifier.setShouldVerify(false);

        vm.expectRevert(ZKVote.InvalidProof.selector);
        vote.castVote(id, uint256(ROOT), 1, true, pA, pB, pC);
    }

    function test_CastVote_RejectsBeforeStart() public {
        uint256 id =
            vote.createProposal("future", ROOT, uint64(block.timestamp + 1 hours), uint64(block.timestamp + 1 days));
        vm.expectRevert(ZKVote.VotingNotOpen.selector);
        vote.castVote(id, uint256(ROOT), 1, true, pA, pB, pC);
    }

    function test_CastVote_RejectsAfterEnd() public {
        uint256 id = _createOpenProposal();
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(ZKVote.VotingNotOpen.selector);
        vote.castVote(id, uint256(ROOT), 1, true, pA, pB, pC);
    }

    // ------------------------------------------------------------------ //
    //                            Ownership                               //
    // ------------------------------------------------------------------ //

    function test_TransferOwnership() public {
        vote.transferOwnership(stranger);
        assertEq(vote.owner(), stranger);

        // Old owner can no longer create proposals.
        vm.expectRevert(ZKVote.NotOwner.selector);
        vote.createProposal("x", ROOT, uint64(block.timestamp), uint64(block.timestamp + 1 days));
    }

    function test_TransferOwnership_RejectsZero() public {
        vm.expectRevert(ZKVote.ZeroAddress.selector);
        vote.transferOwnership(address(0));
    }

    function test_Constructor_RejectsZeroVerifier() public {
        vm.expectRevert(ZKVote.ZeroAddress.selector);
        new ZKVote(IVerifier(address(0)));
    }
}
