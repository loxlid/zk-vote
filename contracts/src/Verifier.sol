// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/*
 * ============================================================================
 *  REPRESENTATIVE Groth16 verifier.
 * ----------------------------------------------------------------------------
 *  In production this file is NOT hand-written. It is generated from the
 *  proving/verification key produced by the trusted setup:
 *
 *      snarkjs zkey export solidityverifier build/vote_final.zkey \
 *          contracts/src/Verifier.sol
 *
 *  snarkjs emits a contract named `Groth16Verifier` exposing exactly:
 *
 *      function verifyProof(
 *          uint[2] calldata _pA,
 *          uint[2][2] calldata _pB,
 *          uint[2] calldata _pC,
 *          uint[N] calldata _pubSignals
 *      ) public view returns (bool)
 *
 *  where N is the number of public signals (5 for vote.circom). The verifying
 *  key constants below are PLACEHOLDERS (the BN254 generator coordinates) so
 *  this file compiles standalone and documents the real ABI. They will be
 *  overwritten verbatim when you run the export step in scripts/build.sh.
 *
 *  The pairing implementation, field arithmetic and ABI are byte-for-byte the
 *  structure snarkjs produces, so `IVerifier` / `ZKVote` integrate unchanged.
 * ============================================================================
 */

contract Groth16Verifier {
    // ---- Scalar field size ----
    uint256 constant r = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // ---- Base field size ----
    uint256 constant q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // ---- Verification key (PLACEHOLDER values — replaced by snarkjs export) ----
    // alpha in G1
    uint256 constant alphax = 1;
    uint256 constant alphay = 2;

    // beta in G2
    uint256 constant betax1 = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2;
    uint256 constant betax2 = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed;
    uint256 constant betay1 = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b;
    uint256 constant betay2 = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa;

    // gamma in G2
    uint256 constant gammax1 = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2;
    uint256 constant gammax2 = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed;
    uint256 constant gammay1 = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b;
    uint256 constant gammay2 = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa;

    // delta in G2
    uint256 constant deltax1 = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2;
    uint256 constant deltax2 = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed;
    uint256 constant deltay1 = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b;
    uint256 constant deltay2 = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa;

    // IC: one G1 point per public signal, plus one. vote.circom has 5 public
    // signals, so there are 6 IC points (IC0 .. IC5). PLACEHOLDER coordinates.
    uint256 constant IC0x = 1;
    uint256 constant IC0y = 2;
    uint256 constant IC1x = 1;
    uint256 constant IC1y = 2;
    uint256 constant IC2x = 1;
    uint256 constant IC2y = 2;
    uint256 constant IC3x = 1;
    uint256 constant IC3y = 2;
    uint256 constant IC4x = 1;
    uint256 constant IC4y = 2;
    uint256 constant IC5x = 1;
    uint256 constant IC5y = 2;

    // Memory layout offsets for the pairing input (mirrors snarkjs output).
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[5] calldata _pubSignals
    ) public view returns (bool) {
        assembly {
            let _pPairing := add(pPairing, pMem())
            let _pVk := add(pVk, pMem())

            mstore(_pVk, IC0x)
            mstore(add(_pVk, 32), IC0y)

            // Compute the linear combination vk_x = IC0 + sum(pubSignal_i * IC_i)
            function pMem() -> p {
                p := mload(0x40)
                mstore(0x40, add(p, pLastMem))
            }

            // g1_mulAccC: vk_x += s * (x, y)
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)
                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)
                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            // Validate that every public input is a valid field element.
            checkField(calldataload(add(_pubSignals, 0)))
            checkField(calldataload(add(_pubSignals, 32)))
            checkField(calldataload(add(_pubSignals, 64)))
            checkField(calldataload(add(_pubSignals, 96)))
            checkField(calldataload(add(_pubSignals, 128)))

            // Accumulate vk_x from IC and the public signals.
            g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(_pubSignals, 0)))
            g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(_pubSignals, 32)))
            g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(_pubSignals, 64)))
            g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(_pubSignals, 96)))
            g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(_pubSignals, 128)))

            // Build the input for the pairing precompile:
            //   e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
            // -A
            mstore(_pPairing, calldataload(_pA))
            mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(_pA, 32))), q))
            // B
            mstore(add(_pPairing, 64), calldataload(_pB))
            mstore(add(_pPairing, 96), calldataload(add(_pB, 32)))
            mstore(add(_pPairing, 128), calldataload(add(_pB, 64)))
            mstore(add(_pPairing, 160), calldataload(add(_pB, 96)))
            // alpha, beta
            mstore(add(_pPairing, 192), alphax)
            mstore(add(_pPairing, 224), alphay)
            mstore(add(_pPairing, 256), betax1)
            mstore(add(_pPairing, 288), betax2)
            mstore(add(_pPairing, 320), betay1)
            mstore(add(_pPairing, 352), betay2)
            // vk_x, gamma
            mstore(add(_pPairing, 384), mload(_pVk))
            mstore(add(_pPairing, 416), mload(add(_pVk, 32)))
            mstore(add(_pPairing, 448), gammax1)
            mstore(add(_pPairing, 480), gammax2)
            mstore(add(_pPairing, 512), gammay1)
            mstore(add(_pPairing, 544), gammay2)
            // C, delta
            mstore(add(_pPairing, 576), calldataload(_pC))
            mstore(add(_pPairing, 608), calldataload(add(_pC, 32)))
            mstore(add(_pPairing, 640), deltax1)
            mstore(add(_pPairing, 672), deltax2)
            mstore(add(_pPairing, 704), deltay1)
            mstore(add(_pPairing, 736), deltay2)

            let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

            // The pairing precompile returns 1 in the first word on success.
            mstore(0, and(success, mload(_pPairing)))
            return(0, 0x20)
        }
    }
}
