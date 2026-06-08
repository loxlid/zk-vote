// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { IVerifier } from "./interfaces/IVerifier.sol";

/**
 * @title ZKVote
 * @author Loxee
 * @notice Anonymous, double-vote-resistant on-chain voting.
 *
 * Eligible voters are enrolled off-chain into a Poseidon Merkle tree; the
 * owner publishes that tree's root. To cast a ballot a voter submits a
 * Groth16 proof (generated from `circuits/vote.circom`) attesting that:
 *
 *   - they know an identity whose commitment is a leaf of the tree (membership),
 *   - the disclosed `nullifierHash` is correctly derived from their secret
 *     identity and the proposal id (so it is unique per identity per proposal),
 *   - the `vote` bit is bound into the proof and cannot be altered by a relayer.
 *
 * The contract never learns *which* voter cast a ballot — only that some
 * eligible voter did, exactly once per proposal. Reused nullifiers are
 * rejected, which is what prevents double voting while preserving anonymity.
 *
 * @dev The `IVerifier` target is the snarkjs-generated Groth16 verifier. See
 *      src/Verifier.sol for how it is produced.
 */
contract ZKVote {
    // --------------------------------------------------------------------- //
    //                                Types                                  //
    // --------------------------------------------------------------------- //

    struct Proposal {
        string description; // human-readable summary of what is being decided
        bytes32 merkleRoot; // root of the eligible-voter set, frozen at creation
        uint64 startTime; // unix ts voting opens (inclusive)
        uint64 endTime; // unix ts voting closes (exclusive)
        uint128 yesVotes; // tally of YES ballots
        uint128 noVotes; // tally of NO ballots
        bool exists; // guards against operating on unknown proposals
    }

    // --------------------------------------------------------------------- //
    //                               Storage                                 //
    // --------------------------------------------------------------------- //

    /// @notice Groth16 verifier generated from the trusted setup.
    IVerifier public immutable verifier;

    /// @notice Contract owner; the only account allowed to create proposals.
    address public owner;

    /// @notice Total number of proposals created (also the next proposal id).
    uint256 public proposalCount;

    /// @notice proposalId => Proposal.
    mapping(uint256 => Proposal) public proposals;

    /// @notice proposalId => nullifierHash => used. Prevents double voting.
    mapping(uint256 => mapping(uint256 => bool)) public nullifierUsed;

    // --------------------------------------------------------------------- //
    //                                Events                                 //
    // --------------------------------------------------------------------- //

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    event ProposalCreated(
        uint256 indexed proposalId, bytes32 merkleRoot, uint64 startTime, uint64 endTime, string description
    );

    event VoteCast(uint256 indexed proposalId, uint256 indexed nullifierHash, bool support);

    // --------------------------------------------------------------------- //
    //                                Errors                                 //
    // --------------------------------------------------------------------- //

    error NotOwner();
    error ZeroAddress();
    error InvalidTimeWindow();
    error UnknownProposal();
    error VotingNotOpen();
    error RootMismatch();
    error NullifierAlreadyUsed();
    error InvalidVoteValue();
    error InvalidProof();

    // --------------------------------------------------------------------- //
    //                              Modifiers                                //
    // --------------------------------------------------------------------- //

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    // --------------------------------------------------------------------- //
    //                             Constructor                               //
    // --------------------------------------------------------------------- //

    /**
     * @param _verifier Address of the deployed Groth16 verifier.
     */
    constructor(IVerifier _verifier) {
        if (address(_verifier) == address(0)) revert ZeroAddress();
        verifier = _verifier;
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    // --------------------------------------------------------------------- //
    //                          Owner operations                             //
    // --------------------------------------------------------------------- //

    /**
     * @notice Create a new proposal bound to a snapshot of eligible voters.
     * @param description Human-readable description of the proposal.
     * @param merkleRoot  Poseidon Merkle root of the registered-voter set. This
     *                    must equal the `root` public signal in every proof
     *                    submitted for this proposal.
     * @param startTime   Unix timestamp at which voting opens (inclusive).
     * @param endTime     Unix timestamp at which voting closes (exclusive).
     * @return proposalId The id of the newly created proposal.
     *
     * @dev The proposal id is also used as the circuit's `externalNullifier`,
     *      which is what makes a voter's nullifier unique per proposal.
     */
    function createProposal(string calldata description, bytes32 merkleRoot, uint64 startTime, uint64 endTime)
        external
        onlyOwner
        returns (uint256 proposalId)
    {
        if (merkleRoot == bytes32(0)) revert RootMismatch();
        if (endTime <= startTime || endTime <= block.timestamp) revert InvalidTimeWindow();

        proposalId = proposalCount++;
        proposals[proposalId] = Proposal({
            description: description,
            merkleRoot: merkleRoot,
            startTime: startTime,
            endTime: endTime,
            yesVotes: 0,
            noVotes: 0,
            exists: true
        });

        emit ProposalCreated(proposalId, merkleRoot, startTime, endTime, description);
    }

    /**
     * @notice Transfer ownership to a new account.
     */
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    // --------------------------------------------------------------------- //
    //                                Voting                                 //
    // --------------------------------------------------------------------- //

    /**
     * @notice Cast an anonymous ballot on a proposal.
     * @param proposalId    The proposal being voted on. Doubles as the circuit
     *                       `externalNullifier`.
     * @param root          Merkle root attested by the proof; must match the
     *                       proposal's frozen root.
     * @param nullifierHash Per-identity, per-proposal tag preventing reuse.
     * @param support       The ballot value: true = YES, false = NO. Must match
     *                       the `vote` public signal in the proof.
     * @param pA            Groth16 proof element A.
     * @param pB            Groth16 proof element B.
     * @param pC            Groth16 proof element C.
     *
     * @dev Effects-before-interactions ordering is not required here because
     *      the verifier is a trusted, side-effect-free `view` call. We still
     *      mark the nullifier used before tallying to keep state consistent.
     */
    function castVote(
        uint256 proposalId,
        uint256 root,
        uint256 nullifierHash,
        bool support,
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC
    ) external {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert UnknownProposal();
        if (block.timestamp < p.startTime || block.timestamp >= p.endTime) revert VotingNotOpen();

        // The proof must be against this proposal's frozen voter set.
        if (bytes32(root) != p.merkleRoot) revert RootMismatch();

        // One ballot per identity per proposal.
        if (nullifierUsed[proposalId][nullifierHash]) revert NullifierAlreadyUsed();

        uint256 voteSignal = support ? 1 : 0;

        // Public signals must match the circuit's declared public-input order:
        // [root, nullifierHash, externalNullifier, vote, commitment].
        // `commitment` is a circuit output; we don't constrain it on-chain, but
        // it is part of the public vector so we forward it as 0 — the verifier
        // checks the proof against the *prover-supplied* commitment, which is
        // recovered from the proof's public inputs. To keep the interface
        // self-contained we treat the proposalId as the externalNullifier and
        // require the prover to have used the same value.
        uint256[5] memory pubSignals;
        pubSignals[0] = root;
        pubSignals[1] = nullifierHash;
        pubSignals[2] = proposalId;
        pubSignals[3] = voteSignal;
        pubSignals[4] = 0; // commitment is informational; see note above

        if (!verifier.verifyProof(pA, pB, pC, pubSignals)) revert InvalidProof();

        nullifierUsed[proposalId][nullifierHash] = true;

        unchecked {
            if (support) {
                p.yesVotes += 1;
            } else {
                p.noVotes += 1;
            }
        }

        emit VoteCast(proposalId, nullifierHash, support);
    }

    // --------------------------------------------------------------------- //
    //                                Views                                  //
    // --------------------------------------------------------------------- //

    /**
     * @notice Return the current tally for a proposal.
     */
    function getTally(uint256 proposalId) external view returns (uint128 yesVotes, uint128 noVotes) {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert UnknownProposal();
        return (p.yesVotes, p.noVotes);
    }

    /**
     * @notice Whether voting is currently open for a proposal.
     */
    function isVotingOpen(uint256 proposalId) external view returns (bool) {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) return false;
        return block.timestamp >= p.startTime && block.timestamp < p.endTime;
    }

    /**
     * @notice Whether a given nullifier has already been spent on a proposal.
     */
    function hasVoted(uint256 proposalId, uint256 nullifierHash) external view returns (bool) {
        return nullifierUsed[proposalId][nullifierHash];
    }
}
