# ZK-VOTE

Anonymous, double-vote-resistant on-chain voting. Eligible voters are enrolled into a **Poseidon Merkle tree**; to cast a ballot a voter submits a **Groth16 zk-SNARK** (a [Semaphore](https://semaphore.pse.dev/)-style membership proof) attesting that they belong to the registered set — without revealing *which* member they are. A per-proposal **nullifier** makes each identity spend exactly one ballot per proposal, so double voting is impossible while anonymity is preserved.

The chain learns the tally. It never learns who voted for what.

> 🧪 **Demo / reference project.** The committed `Verifier.sol` ships with placeholder keys so the repo compiles standalone. Run the build pipeline (`npm run build`) to regenerate the verifier from your own trusted setup before deploying anything real.

---

## How it works

```
        REGISTRATION (off-chain)                       VOTING (per ballot)
┌──────────────────────────────────┐         ┌──────────────────────────────────────┐
│ each voter picks a secret identity│         │ prover builds a Groth16 proof that:    │
│   secret     = H(nullifier,trap)  │         │   • commitment ∈ Merkle tree(root)     │
│   commitment = H(secret)          │         │   • nullifierHash = H(proposalId, null)│
│                                   │         │   • vote ∈ {0,1}, bound into the proof │
│ commitments ─► Poseidon Merkle    │         └───────────────────┬────────────────────┘
│                tree (depth 20)    │                             │ (proof, root,
│                       │           │                             │  nullifierHash,
│                       ▼           │                             │  proposalId, vote)
│                  merkleRoot ──────┼──────────┐                  ▼
└──────────────────────────────────┘          │        ┌───────────────────────┐
                                    createProposal()     │      ZKVote.sol        │
   owner publishes root + window ───────────────────────►│  castVote(...)        │
                                                          │  1. root == frozen?   │
                                          ┌───────────────┤  2. nullifier unused? │
                                          │ verifyProof() │  3. verifier OK?      │
                                          ▼               │  4. mark nullifier    │
                                 ┌──────────────────┐     │  5. tally yes / no    │
                                 │ Groth16Verifier  │     └───────────────────────┘
                                 │ (snarkjs-gen'd)  │
                                 └──────────────────┘
```

1. **Register.** Each voter derives a Semaphore-style identity: `secret = Poseidon(identityNullifier, identityTrapdoor)`, `commitment = Poseidon(secret)`. The set of commitments forms the leaves of a depth-20 Poseidon Merkle tree (up to ~1M voters).
2. **Open a proposal.** The owner calls `createProposal(description, merkleRoot, start, end)`. The root snapshots exactly who is eligible; the proposal id doubles as the circuit's `externalNullifier`.
3. **Prove + vote.** A voter runs `vote.circom` to produce a Groth16 proof of (a) membership in the tree, (b) a correctly-derived `nullifierHash` for this proposal, and (c) a committed `vote` bit. They submit it to `castVote`.
4. **Verify + tally.** `ZKVote` checks the root matches, the nullifier hasn't been used, and the proof verifies against the Groth16 `Verifier`. It then records the nullifier and bumps the yes/no tally.

The nullifier is `Poseidon(proposalId, identityNullifier)` — deterministic per identity per proposal, so a second ballot from the same voter on the same proposal is rejected, yet the same voter produces an *unlinkable* nullifier on a different proposal.

---

## Repository layout

```
zk-vote/
├── circuits/
│   └── vote.circom              membership + nullifier + vote circuit (Poseidon, depth 20)
├── contracts/                   Foundry project
│   ├── foundry.toml
│   ├── Makefile
│   ├── src/
│   │   ├── ZKVote.sol           proposals, nullifier registry, tally, owner gating
│   │   ├── Verifier.sol         Groth16 verifier (snarkjs-generated; placeholder keys committed)
│   │   └── interfaces/
│   │       └── IVerifier.sol     verifyProof ABI (5 public signals)
│   ├── script/
│   │   └── Deploy.s.sol         deploys Verifier (or reuses VERIFIER_ADDRESS) + ZKVote
│   └── test/
│       └── ZKVote.t.sol         proposal, double-vote, tally, ownership, window tests
├── scripts/
│   ├── build.sh                 circom compile → ptau → groth16 setup → export verifier
│   └── generate-proof.js        builds witness + Groth16 proof + castVote calldata
├── inputs/
│   └── input.example.json       sample prover input
├── package.json                 circom/snarkjs tooling + npm scripts
├── .env.example
├── .gitignore
└── LICENSE                      MIT © Loxee
```

---

## Quick start

### 1. Contracts (Foundry)

```bash
cd contracts
forge install foundry-rs/forge-std   # or: make install
forge build
forge test -vvv                      # or: make test
```

All 16 tests should pass — they use a `MockVerifier` so the contract logic (access control, nullifier reuse, tallying, voting windows) is exercised without needing a real proof.

### 2. Circuit + proof pipeline

```bash
# from the repo root
npm install                  # circomlib + snarkjs + circom_tester
npm run build                # compile → powers of tau → groth16 setup → export Verifier.sol
npm run prove                # build a witness + proof from inputs/input.example.json
npm run verify               # snarkjs groth16 verify (off-chain sanity check)
```

`npm run build` regenerates `contracts/src/Verifier.sol` from your trusted setup. Rebuild the contracts afterwards (`cd contracts && forge build`) so the deployed verifier matches your keys.

### 3. Deploy

```bash
cp .env.example .env         # fill PRIVATE_KEY (+ optional VERIFIER_ADDRESS)
source .env

cd contracts
forge script script/Deploy.s.sol:DeployZKVote \
  --rpc-url sepolia --broadcast --verify
```

If `VERIFIER_ADDRESS` is set the script reuses that verifier; otherwise it deploys the bundled one.

---

## Configuration

### Environment (`.env`)

- `SEPOLIA_RPC_URL` / `MAINNET_RPC_URL` — chain RPC endpoints (use your own keys).
- `PRIVATE_KEY` — deploy key. **Never commit a real one**; use a throwaway hot wallet.
- `ETHERSCAN_API_KEY` — contract verification.
- `VERIFIER_ADDRESS` — optional; reuse an already-deployed Groth16 verifier.
- `MERKLE_TREE_DEPTH` — must match the depth hard-coded in `vote.circom` (default `20`).

### Circuit

- **Tree depth** is set in the `main` component of `vote.circom` (`Vote(20)`). Changing it changes the number of constraints and the required Powers-of-Tau size (`PTAU_POWER` in `scripts/build.sh`).
- **Public signals** (this exact order is what the Solidity verifier consumes): `root`, `nullifierHash`, `externalNullifier` (= `proposalId`), `vote`, `commitment`.

---

## Circuit reference (`vote.circom`)

| Signal | Visibility | Meaning |
| --- | --- | --- |
| `identityNullifier` | private | secret #1; also seeds the nullifier hash |
| `identityTrapdoor` | private | secret #2 |
| `pathElements[20]` | private | Merkle sibling hashes along the path to the commitment |
| `pathIndices[20]` | private | 0/1 position bits along that path |
| `root` | public | Merkle root of registered voters |
| `nullifierHash` | public | `Poseidon(externalNullifier, identityNullifier)` — anti-double-vote tag |
| `externalNullifier` | public | the proposal id; scopes the nullifier per-proposal |
| `vote` | public | the ballot bit: `0` = NO, `1` = YES |
| `commitment` | output | `Poseidon(Poseidon(nullifier, trapdoor))`, for off-chain checks |

The circuit enforces: commitment membership (`root === reconstructed root`), correct nullifier derivation, `vote ∈ {0,1}`, and squares the vote signal into a constraint so a relayer can't swap the ballot value on a valid proof (Semaphore's signal-binding trick).

---

## Contract reference (`ZKVote.sol`)

- `createProposal(string description, bytes32 merkleRoot, uint64 start, uint64 end)` — owner-only; freezes the eligible-voter root and the voting window. Returns the proposal id.
- `castVote(uint256 proposalId, uint256 root, uint256 nullifierHash, bool support, uint256[2] pA, uint256[2][2] pB, uint256[2] pC)` — verifies the proof and tallies. Reverts on wrong root, reused nullifier, closed window, or invalid proof.
- `getTally(uint256 proposalId) → (uint128 yes, uint128 no)`
- `isVotingOpen(uint256 proposalId) → bool`
- `hasVoted(uint256 proposalId, uint256 nullifierHash) → bool`
- `transferOwnership(address newOwner)`

Custom errors (`NotOwner`, `RootMismatch`, `NullifierAlreadyUsed`, `VotingNotOpen`, `InvalidProof`, …) make reverts cheap and self-documenting.

---

## Safety & notes

- **Trusted setup.** Groth16 needs a per-circuit trusted setup. The committed `Verifier.sol` has **placeholder keys** and must be regenerated (`npm run build`) before any real deployment. Use a multi-party ceremony for production; a single local contribution is fine for demos only.
- **Anonymity set = the tree.** Privacy is only as strong as the registered set is large. A tree with one voter reveals everything. Publish roots with meaningful membership.
- **Nullifier scope.** Double-vote protection is per `(proposalId, nullifierHash)`. The proposal id is the circuit's `externalNullifier`, so reusing an id across logically-distinct votes would let an identity's nullifier collide — always use fresh proposal ids.
- **Front-running / relayers.** The `vote` bit is bound into the proof, so a relayer can submit on a voter's behalf without being able to flip the ballot. Gas-relaying is therefore safe for anonymity (the voter never needs to reveal their address).
- **Keys.** `PRIVATE_KEY` lives only in your local `.env` (gitignored). Never commit it.
- **`block.timestamp`.** Voting windows use `block.timestamp`; validators can nudge it by a few seconds. Keep windows comfortably wide (hours/days), not seconds.

---

## Tech stack

**Circuit:** Circom 2.1 · circomlib (Poseidon, comparators, mux) · Groth16 · snarkjs
**Contracts:** Solidity 0.8.20 · Foundry · BN254 pairing verifier
**Tooling:** Node ≥ 18 · circomlibjs · Powers of Tau (bn128)

## License

MIT © Loxee
