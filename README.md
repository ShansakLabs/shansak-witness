# Shansak Witness

Standalone Linux receipt signer, Bingo roster witness, and independent public proof verification tools for Shansak. This repository is not the Shansak platform, game server, wallet, casino client or financial settlement service.

The same executable has two isolated modes:

| Mode | Purpose |
| --- | --- |
| Crash (default, no arguments) | Timestamp and durably sign authenticated cash-out arrival receipts without knowing the crash point. Supports original and corrected V1.1 rules. |
| Bingo90 (`bingo90`) | Authenticate ticket admission with an independent local backing checker in paid mode; sign admissions and commit the exact roster before the pinned beacon. Supports Bingo V1 and V1.1. |

Separate keys, sockets and journals are required for the two modes. Witness is operator-hosted; it is not an independent third party, a randomness oracle, or a signer with financial or withdrawal authority.

## Repository layout

- `games/shansak-witness/` — Rust executable, Linux monotonic clock, bounded ingress, signatures, durable journal, Crash and Bingo adapters.
- `games/crash/` — canonical integer math with a minimal standalone Rust wrapper (no Node addon).
- `transparency/` — public offline round and private player proof verifiers, independent integer math, and persistent external round observers for both games.
- `tests/` and Witness tests — synthetic fixtures. Public test keys are not service keys; recorded Quicknet signatures are public randomness, not live player records.

The public export deliberately excludes the private Shansak application and paid-Bingo backing checker. Do not treat isolated fixture mode as a production system.

## Build and test

On Linux with a compatible Rust toolchain, Node.js 22+ and npm:

```sh
npm ci --ignore-scripts
npm test
cargo test --locked --release --manifest-path games/crash/Cargo.toml
cd games/shansak-witness
cargo test --locked --release
cargo build --locked --release
node tests/smoke.mjs
```

The executable is `games/shansak-witness/target/release/shansak-witness` relative to the repository root. The smoke test uses temporary local files, fixture keys and an isolated socket. No live blockchain or database is required for these standalone checks. See [Crash service documentation](games/shansak-witness/README.md) for optional latency profiling, and [Bingo90 documentation](games/shansak-witness/BINGO90.md) for the Bingo protocol and backing boundary. These are not production capacity or independent security audit results.

## Verify evidence

Run from the repository root:

```sh
# Crash
node transparency/verifyRound.cjs TRUST.json ROUND.json
node transparency/verifyPlayer.cjs TRUST.json PRIVATE_RESULT.json
node transparency/roundWatcher.cjs https://YOUR-HOST/api/crash/transparency TRUST.json STATE.json --watch

# Bingo90
node transparency/verifyBingoRound.cjs BINGO_TRUST.json BINGO_ROUND.json
node transparency/verifyBingoPlayer.cjs BINGO_TRUST.json BINGO_PRIVATE_RESULT.json
node transparency/bingoRoundWatcher.cjs https://YOUR-HOST/api/bingo90/transparency BINGO_TRUST.json BINGO_STATE.json --watch
```

Hostnames and JSON names above are placeholders. The transparency API's `/config`, `/rounds?after=`, `/round/:id`, and `/head` provide public configuration, transcript and signed-head data when available. Trust files must be independently pinned by the observer against authentic deployment references; never authenticate an endpoint using only the keys it provides. Crash uses `shansak-crash-trust-v1`; Bingo uses `shansak-bingo90-trust-v1`. For historical Bingo V1 proof, use the corresponding historical rules/module trust pins, not the current V1.1 pins. Separate observer state per game and trust profile. Do not delete state on conflicting evidence or transport failure; preserve and investigate it. One watcher process per state file, preferably running on an independent host.

Private player evidence may contain wallet/account/session addresses, wagers, balances and signatures. Keep it private. Round observers need only public commitments/reveals and signed heads. See [SECURITY.md](SECURITY.md).

## What the proof establishes — and its limits

- Round verifiers check signed rule and schedule bindings, commitments, applicable Quicknet randomness, integer outcomes and prize masks. Bingo checks the signed roster and its pre-beacon seal, including below-minimum cancellation without a draw. Player verifiers additionally check supported signed financial evidence and settlement arithmetic. Historical chain collateral, registry/grant authority, smart-wallet signatures and terminal disputes require separate chain evidence.
- A Crash receipt establishes an observed arrival at the local signer, not a payout, independent network timestamp or proof of a user's click. A Bingo admission is not a payout; a roster seal attests to the recorded roster under the signed rules. Paid-Bingo admission depends on the independent backing check outside this repository.
- The operator controls the host, clocks, routing and software. Source publication does not remotely attest the executing binary, prove that all requests were delivered or establish completeness of the journal. An external watcher retains signed conflicts it observes, not forks never shown to it.
- Successful durable journal commits precede successful evidence replies. Physical power-loss durability depends on storage. Journal capacity and safe archive maintenance remain operational constraints. See the mode documentation.

## License

See [LICENSE](LICENSE).
