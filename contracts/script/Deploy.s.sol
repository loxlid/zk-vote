// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { Script, console2 } from "forge-std/Script.sol";
import { ZKVote } from "../src/ZKVote.sol";
import { Groth16Verifier } from "../src/Verifier.sol";
import { IVerifier } from "../src/interfaces/IVerifier.sol";

/**
 * @title DeployZKVote
 * @notice Deploys the ZKVote system.
 *
 * Two modes:
 *   1. If VERIFIER_ADDRESS is set in the environment, reuse that already-deployed
 *      (snarkjs-generated) verifier.
 *   2. Otherwise deploy the bundled `Groth16Verifier`. NOTE: the committed
 *      Verifier.sol carries PLACEHOLDER keys — for a real deployment, run the
 *      build pipeline (scripts/build.sh) to regenerate Verifier.sol from your
 *      trusted setup, then deploy that.
 *
 * Usage:
 *   forge script script/Deploy.s.sol:DeployZKVote \
 *     --rpc-url sepolia --broadcast --verify
 */
contract DeployZKVote is Script {
    function run() external returns (ZKVote zkVote, address verifierAddr) {
        uint256 pk = vm.envUint("PRIVATE_KEY");

        // Optional: reuse a pre-deployed verifier.
        verifierAddr = vm.envOr("VERIFIER_ADDRESS", address(0));

        vm.startBroadcast(pk);

        if (verifierAddr == address(0)) {
            Groth16Verifier verifier = new Groth16Verifier();
            verifierAddr = address(verifier);
            console2.log("Groth16Verifier deployed at:", verifierAddr);
        } else {
            console2.log("Reusing Groth16Verifier at:", verifierAddr);
        }

        zkVote = new ZKVote(IVerifier(verifierAddr));
        vm.stopBroadcast();

        console2.log("ZKVote deployed at:", address(zkVote));
        console2.log("Owner:", zkVote.owner());
    }
}
