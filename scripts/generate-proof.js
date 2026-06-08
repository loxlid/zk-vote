#!/usr/bin/env node
/* eslint-disable no-console */
/**
 * generate-proof.js
 * -----------------
 * Produces a Groth16 witness + proof for `circuits/vote.circom` using snarkjs,
 * and formats the proof into the calldata shape expected by ZKVote.castVote /
 * the generated Solidity verifier.
 *
 * It can either:
 *   - take a fully-specified input JSON (all circuit signals), or
 *   - take a "high level" input (identity secrets + a list of registered
 *     commitments) and build the Poseidon Merkle tree + witness for you.
 *
 * Prerequisites (run the build pipeline first):
 *   npm install
 *   bash scripts/build.sh all      # produces build/vote.wasm + build/vote_final.zkey
 *
 * Usage:
 *   node scripts/generate-proof.js inputs/input.example.json
 *
 * Output:
 *   build/witness.wtns
 *   build/proof.json
 *   build/public.json
 *   build/calldata.json   (ready to splat into castVote)
 */

const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const BUILD = path.join(ROOT, "build");
const WASM = path.join(BUILD, "vote_js", "vote.wasm");
const WASM_ALT = path.join(BUILD, "vote.wasm");
const ZKEY = path.join(BUILD, "vote_final.zkey");
const TREE_DEPTH = 20;

async function main() {
  const inputPath = process.argv[2] || path.join(ROOT, "inputs", "input.example.json");
  if (!fs.existsSync(inputPath)) {
    throw new Error(`input file not found: ${inputPath}`);
  }

  // snarkjs + circomlibjs are loaded lazily so `--help`-style runs don't require
  // a full install, and so the error message is friendly if they're missing.
  let snarkjs;
  let buildPoseidon;
  try {
    snarkjs = require("snarkjs");
    ({ buildPoseidon } = require("circomlibjs"));
  } catch (e) {
    throw new Error(
      "missing deps. Run `npm install` (snarkjs) and `npm install circomlibjs`.\n" + e.message
    );
  }

  const wasmPath = fs.existsSync(WASM) ? WASM : WASM_ALT;
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`witness generator not found. Run the build pipeline:\n  bash scripts/build.sh all`);
  }
  if (!fs.existsSync(ZKEY)) {
    throw new Error(`proving key not found (${ZKEY}). Run:\n  bash scripts/build.sh setup`);
  }

  const raw = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const H = (xs) => F.toObject(poseidon(xs));

  let circuitInput;

  if (raw.pathElements && raw.pathIndices && raw.root) {
    // Fully-specified witness: pass straight through.
    circuitInput = raw;
  } else {
    // High-level input: derive the commitment, build the tree, compute the path.
    const { identityNullifier, identityTrapdoor, externalNullifier, vote, registeredCommitments, leafIndex } = raw;

    const secret = H([BigInt(identityNullifier), BigInt(identityTrapdoor)]);
    const commitment = H([secret]);

    // Assemble the leaf set, inserting our commitment at `leafIndex`.
    const leaves = (registeredCommitments || []).map((c) => BigInt(c));
    const idx = leafIndex ?? leaves.length;
    leaves[idx] = commitment;

    const { root, pathElements, pathIndices } = buildMerkleProof(leaves, idx, TREE_DEPTH, H);

    const nullifierHash = H([BigInt(externalNullifier), BigInt(identityNullifier)]);

    circuitInput = {
      identityNullifier: BigInt(identityNullifier).toString(),
      identityTrapdoor: BigInt(identityTrapdoor).toString(),
      pathElements: pathElements.map((x) => x.toString()),
      pathIndices: pathIndices.map((x) => x.toString()),
      root: root.toString(),
      nullifierHash: nullifierHash.toString(),
      externalNullifier: BigInt(externalNullifier).toString(),
      vote: BigInt(vote).toString(),
    };

    console.log("derived commitment  :", commitment.toString());
    console.log("derived merkle root :", root.toString());
    console.log("derived nullifier   :", nullifierHash.toString());
  }

  fs.mkdirSync(BUILD, { recursive: true });

  console.log("generating proof...");
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, ZKEY);

  fs.writeFileSync(path.join(BUILD, "proof.json"), JSON.stringify(proof, null, 2));
  fs.writeFileSync(path.join(BUILD, "public.json"), JSON.stringify(publicSignals, null, 2));

  // Format into Solidity calldata. snarkjs exports a ready-made helper string;
  // we parse it back into structured JSON for programmatic use.
  const calldataStr = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);
  const calldata = parseCalldata(calldataStr);
  fs.writeFileSync(path.join(BUILD, "calldata.json"), JSON.stringify(calldata, null, 2));

  console.log("\npublic signals:", publicSignals);
  console.log("\nwrote build/proof.json, build/public.json, build/calldata.json");
  console.log("verify locally with: npm run verify");

  // snarkjs leaves a worker thread pool open; exit explicitly.
  process.exit(0);
}

/**
 * Build a fixed-depth Poseidon Merkle proof for `leaves[index]`.
 * Empty positions are filled with the zero value (0), matching the on-chain /
 * off-chain registration convention.
 */
function buildMerkleProof(leaves, index, depth, H) {
  const zero = 0n;
  let layer = leaves.slice();
  // Pad the bottom layer to a full 2^depth so sibling lookups never go OOB.
  const width = 2 ** depth;
  while (layer.length < width) layer.push(zero);

  const pathElements = [];
  const pathIndices = [];
  let idx = index;

  for (let level = 0; level < depth; level++) {
    const isRight = idx % 2;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    pathElements.push(layer[siblingIdx] ?? zero);
    pathIndices.push(isRight);

    // Hash up to the next layer.
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(H([layer[i], layer[i + 1] ?? zero]));
    }
    layer = next;
    idx = Math.floor(idx / 2);
  }

  return { root: layer[0], pathElements, pathIndices };
}

/**
 * snarkjs `exportSolidityCallData` returns a comma-joined string of hex arrays.
 * Wrap it in [] and JSON.parse, then map to the named proof components.
 */
function parseCalldata(str) {
  const arr = JSON.parse("[" + str + "]");
  return {
    pA: arr[0],
    pB: arr[1],
    pC: arr[2],
    pubSignals: arr[3],
  };
}

main().catch((err) => {
  console.error("\n[generate-proof] failed:", err.message);
  process.exit(1);
});
