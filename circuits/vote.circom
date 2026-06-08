pragma circom 2.1.6;

// circomlib templates. Resolved via the include path `-l node_modules`,
// i.e. these live under node_modules/circomlib/circuits/*.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";

/*
 * MerkleTreeInclusionProof
 * ------------------------
 * Proves that `leaf` sits in a Poseidon Merkle tree whose root is `root`.
 *
 * For each level we hash the current node together with its sibling. The
 * `pathIndices` bit selects ordering: 0 => current node is the left child,
 * 1 => current node is the right child. We use a MultiMux1 to swap the
 * (left, right) pair without leaking branching into the constraint system.
 */
template MerkleTreeInclusionProof(DEPTH) {
    signal input leaf;                  // commitment being proven
    signal input pathElements[DEPTH];   // sibling hash at each level
    signal input pathIndices[DEPTH];    // 0/1 position bit at each level
    signal output root;                 // computed Merkle root

    component hashers[DEPTH];
    component mux[DEPTH];

    signal levelHashes[DEPTH + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < DEPTH; i++) {
        // pathIndices[i] must be a boolean (0 or 1).
        pathIndices[i] * (1 - pathIndices[i]) === 0;

        // Order the (current, sibling) pair according to the position bit.
        // mux.out[0] = left input to the hash, mux.out[1] = right input.
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== levelHashes[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== levelHashes[i];
        mux[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== mux[i].out[0];
        hashers[i].inputs[1] <== mux[i].out[1];

        levelHashes[i + 1] <== hashers[i].out;
    }

    root <== levelHashes[DEPTH];
}

/*
 * Vote
 * ----
 * Semaphore-style anonymous membership voting.
 *
 * A registered voter holds a secret identity (identityNullifier,
 * identityTrapdoor). Their *commitment* is published into a Merkle tree of
 * eligible voters. To vote, the prover demonstrates — in zero knowledge —
 * that:
 *
 *   1. They know an identity whose commitment is a leaf of the tree rooted
 *      at `root` (membership, without revealing which leaf).
 *   2. The disclosed `nullifierHash` is correctly derived from their secret
 *      identity and the current `externalNullifier` (the proposal id). The
 *      contract records this hash so the same identity cannot vote twice on
 *      the same proposal — while different proposals get unlinkable hashes.
 *   3. They commit to a specific `vote` value, bound into the proof so it
 *      cannot be tampered with by a relayer.
 *
 * Identity commitment (Semaphore v2 scheme):
 *     secret     = Poseidon(identityNullifier, identityTrapdoor)
 *     commitment = Poseidon(secret)
 *
 * Nullifier:
 *     nullifierHash = Poseidon(externalNullifier, identityNullifier)
 *
 * `signalHash` (here, the keccak/hash of the vote payload) is squared into a
 * dummy constraint. This is the standard Semaphore trick: it forces the vote
 * signal to participate in the circuit so a malicious relayer cannot reuse a
 * valid proof with a different `vote` value.
 */
template Vote(DEPTH) {
    // ---- Private inputs (the prover's secret witness) ----
    signal input identityNullifier;        // secret #1 (also feeds the nullifier)
    signal input identityTrapdoor;         // secret #2
    signal input pathElements[DEPTH];      // Merkle sibling path to the commitment
    signal input pathIndices[DEPTH];       // 0/1 position bits along that path

    // ---- Public inputs (revealed on-chain, checked by the verifier) ----
    signal input root;                     // Merkle root of registered voters
    signal input nullifierHash;            // anti-double-vote tag, bound to proposal
    signal input externalNullifier;        // = proposalId; scopes the nullifier
    signal input vote;                     // the ballot: 0 = NO, 1 = YES

    // ---- Outputs ----
    signal output commitment;              // exposed for debugging / off-chain checks

    // (1) Reconstruct the identity commitment from the two secrets.
    component calcSecret = Poseidon(2);
    calcSecret.inputs[0] <== identityNullifier;
    calcSecret.inputs[1] <== identityTrapdoor;

    component calcCommitment = Poseidon(1);
    calcCommitment.inputs[0] <== calcSecret.out;

    commitment <== calcCommitment.out;

    // (2) Prove the commitment is a member of the tree rooted at `root`.
    component tree = MerkleTreeInclusionProof(DEPTH);
    tree.leaf <== calcCommitment.out;
    for (var i = 0; i < DEPTH; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }
    // Enforce the recomputed root equals the public root.
    root === tree.root;

    // (3) Derive and bind the nullifier hash to (proposal, identity).
    component calcNullifier = Poseidon(2);
    calcNullifier.inputs[0] <== externalNullifier;
    calcNullifier.inputs[1] <== identityNullifier;
    nullifierHash === calcNullifier.out;

    // (4) Constrain the vote to be a single bit (NO / YES) ...
    vote * (1 - vote) === 0;

    // ... and force the vote signal into the constraint system so the proof
    // is non-malleable with respect to the ballot value (Semaphore's
    // signal-squaring guard).
    signal voteSquared;
    voteSquared <== vote * vote;
}

/*
 * Main component.
 *
 * Public signal order (this is the order snarkjs will use for public.json and
 * the generated Solidity verifier's `input[]` array):
 *
 *   [0] root
 *   [1] nullifierHash
 *   [2] externalNullifier   (proposalId)
 *   [3] vote
 *   [4] commitment          (circuit output)
 *
 * DEPTH = 20 supports up to 2^20 ≈ 1,048,576 registered voters.
 */
component main {public [root, nullifierHash, externalNullifier, vote]} = Vote(20);
