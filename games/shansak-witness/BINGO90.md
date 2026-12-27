# Bingo90 Witness — V1 and V1.1

`shansak-witness bingo90` selects the Bingo adapter; the default executable mode remains Crash. Bingo shares Linux clock/ingress/journal infrastructure, but has distinct wire types and requires its own signer, socket and journal. It does not receive server seeds, beacon results or game outcomes.

## Configuration and trust boundary

Required configuration: `CHAIN_ID`, `SHANSAK_GAME_DISPUTE_ADDRESS`, `BINGO_WITNESS_KEEPER_ADDRESS`, `BINGO_WITNESS_SIGNER_ADDRESS`, `BINGO_WITNESS_RULES_HASH`, `BINGO_WITNESS_KEY_FILE`, `BINGO_WITNESS_SOCKET`, `BINGO_WITNESS_JOURNAL`, and, for paid mode, `BINGO_WITNESS_BACKING_SOCKET`. Optional `BINGO_WITNESS_SOCKET_MODE` is 0600 or 0660. Default `BINGO_WITNESS_ADMISSION_MODE=verified`. The external independent backing checker is not included in this standalone repository. Never copy a live environment, key or journal here. `shansak-witness bingo90 address` prints the address derived from its configured key.

The explicit `offline-test` mode is exclusively for isolated synthetic tests, never financial play. Paid registration depends on an independently verified account, generation, wallet proof, net balance and available reserve, Sports debit floor and registry bounds at a pinned chain block. Private backing proof is transient, not persisted in the Witness journal or forwarded as a private proof to public RPC. The public signed head binds `backingRequired`; the public paid-head verifier requires it to be true.

## Wire and signed schedule

The bounded Unix stream request/response is newline-delimited JSON, with a maximum frame of 65,536 bytes. Amounts, bitmaps, timestamps and uint256 fields use canonical decimal strings; capacity, per-account limit, participant bounds and commission basis points are JSON integers. Exact types and validation are in [src/bingo.rs](src/bingo.rs); operations are `status`, `announce`, `register`, and `seal`.

- `announce` verifies the Keeper-signed header, rules, committed round and time window.
- `register` validates the signed admission, keeper/player bindings, card mask, distinct participant cap, overlapping ticket ownership and (in paid mode) independent backing before signing and committing the receipt. An identical committed retry returns the prior receipt, even after seal or restart. Receipt commit time cannot be backdated.
- `seal` commits the ordered roster and Witness signature only after signed roster close and strictly before the committed Quicknet release; the same completed seal is returned on identical retry.
- `status` returns the signed journal head and current rules/signer pins.

V1.1 is a correction to the same 90-ball game, not a new game. It signs an actual close and draw start with a bounded seal margin. The visible sale close is 2 seconds before the financial acceptance cutoff; that cutoff is 8 seconds before roster close. Roster close is 4–30 seconds before beacon release; draw start is 3 seconds after the release. Thus prospective sales-to-draw delay is 17–43 seconds, default 18 seconds. The host can select a supported schedule for future rooms only. Existing signed schedules, V1 proof interpretation, rules hash and journal continuity must not be rewritten. Original V1 is still verifiable. Exact active rule hash must match configuration when a new room is announced.

The normal room policy supports up to 60 cards, six per account, 25 distinct participants and a minimum of at least two. The signed header determines the actual policy. The public proof verifier recomputes 90-ball card math, roster binding, the pinned beacon for qualifying rooms, 20/30/remaining prize allocation and exact integer splits. A roster below the minimum cancels without beacon randomness or drawn numbers; refund and settlement are handled by the external financial system. Witness itself cannot settle balances or authorize withdrawals.

## Recovery and operational limitations

Keep both mode journals and service credentials private and separate. The append-only signed/hash-linked journal is synchronized before successful evidence replies. Replay verifies retained records; corruption and changed boot/clock anchors fail closed for newly signed evidence. Previously committed identical receipts can be recovered. The Bingo room map is currently bounded to 4096 events and does not provide unlimited archive rotation; continuous operation requires a reviewed archival/recovery strategy without erasing receipts or admitting replay. Do not truncate a production journal.

The public verifiers and watchers in the root `transparency/` directory are independent implementations of proof checking, not an independent measurement of network arrival or remote attestation of the hosted Witness. Read the root README for trust configuration, evidence privacy and limitations.
