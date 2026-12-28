# Shansak Witness

**Fair play you can verify for yourself.**

At Shansak, we believe trust should be earned through transparency.

That's why we've made the Shansak Witness source code and our independent game verification tools publicly available under the MIT license. Anyone can explore the code, examine the evidence and independently verify supported game results.

## What does Shansak Witness do?

Shansak Witness creates digitally signed records of important events during a game. These records help players verify that the published rules were followed.

It currently supports two games:

### Crash

Witness records the exact time an authenticated cash-out request reaches the service.

Using the published round evidence, anyone can independently calculate the crash multiplier. Players can also verify their own cash-out receipts and supported settlement results.

### Bingo90

Witness records accepted tickets and securely seals the list of participating cards before the draw.

Anyone can independently reconstruct the numbers drawn, identify the winning cards for each prize and verify the prize distribution. The evidence also covers rooms cancelled because the minimum participant requirement was not met.

## How does it work?

1. **Commitment:** The game commits to its rules and round information before the outcome is known.
2. **Witness:** Important events are digitally signed and recorded.
3. **Randomness:** The games use drand Quicknet, a public and independently verifiable source of randomness.
4. **Verification:** Published evidence allows anyone to reproduce the result using the same mathematical rules.

Witness preserves signed records across service restarts. Our open-source Round Watchers also allow independent observers to monitor published rounds, retain evidence and identify conflicting signed records.

## Verify your own game

You can view and download available game evidence directly from Shansak.

Two types of verification are available:

| Evidence | What you can check |
| --- | --- |
| Public round evidence | Randomness, published game rules, results and applicable prize calculations |
| Personal game evidence | Your own signed game records and supported settlement calculations |

You can use the tools in this repository to perform these checks on your own computer.

Witness is operated by Shansak, while the published verification tools allow independent checking of the evidence. They establish the validity and consistency of available records; personal evidence should remain private, and complete financial verification may also require blockchain records.

## Run the verification tools

Install the Node.js dependencies:

```bash
npm ci --ignore-scripts
```

Download the relevant evidence and use the matching, independently authenticated deployment trust settings.

**Crash:**

```bash
node transparency/verifyRound.cjs TRUST.json ROUND.json
node transparency/verifyPlayer.cjs TRUST.json PRIVATE_RESULT.json
```

**Bingo90:**

```bash
node transparency/verifyBingoRound.cjs BINGO_TRUST.json BINGO_ROUND.json
node transparency/verifyBingoPlayer.cjs BINGO_TRUST.json BINGO_PRIVATE_RESULT.json
```

Use matching trust settings for historical rounds.

## Monitor published rounds

Independent observers can run a Round Watcher continuously:

```bash
node transparency/roundWatcher.cjs https://YOUR-HOST/api/crash/transparency TRUST.json STATE.json --watch

node transparency/bingoRoundWatcher.cjs https://YOUR-HOST/api/bingo90/transparency BINGO_TRUST.json BINGO_STATE.json --watch
```

Replace `YOUR-HOST` with the Shansak service address and retain your observer state files.

## For developers

The repository includes:

- `src/` — the shared Rust Witness implementation.
- `crates/crash/` — the canonical Crash mathematics.
- `transparency/` — game verification tools and Round Watchers.
- `tests/` — reproducible verification and reliability tests.

Build and test on Linux with Rust, Node.js 22+ and npm:

```bash
npm ci --ignore-scripts
npm test
cargo test --locked --release --manifest-path crates/crash/Cargo.toml
cargo test --locked --release
cargo build --locked --release
node tests/smoke.mjs
```

Development tests use isolated synthetic data. See [SECURITY.md](SECURITY.md) for security guidance.

## Open source, open to scrutiny

We welcome independent verification, technical feedback and responsible security research.

Shansak Witness is published under the [MIT License](LICENSE).
