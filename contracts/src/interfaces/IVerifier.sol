// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IVerifier
 * @notice Minimal interface for a Groth16 verifier as emitted by snarkjs'
 *         `snarkjs zkey export solidityverifier`.
 * @dev The concrete `Verifier` contract (see src/Verifier.sol) is generated
 *      from the proving/verification key produced by the trusted setup. Its
 *      `verifyProof` signature is fixed by snarkjs:
 *
 *        - `_pA`  : Groth16 proof element A  (G1 point)
 *        - `_pB`  : Groth16 proof element B  (G2 point)
 *        - `_pC`  : Groth16 proof element C  (G1 point)
 *        - `_pubSignals` : the circuit's public inputs, in declaration order
 *
 *      For `vote.circom` the public-signal array has 5 entries:
 *        [0] root
 *        [1] nullifierHash
 *        [2] externalNullifier (proposalId)
 *        [3] vote
 *        [4] commitment
 */
interface IVerifier {
    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[5] calldata _pubSignals
    ) external view returns (bool);
}
