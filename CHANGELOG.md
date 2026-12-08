---
title: Changelog
nav_order: 3
---

# Changelog

## v1.1.0 — 2026-12-08

Security & conformance hardening under `markinfo/1` (no wire format or `MKI1` change; full details in [AUDIT.md](AUDIT.md)):

- **Mandatory `txid(anchorTx) == anchor.txid` binding (§7.3, §7.6)**: verifiers MUST recompute
  the non-witness BIP144 `txid` of `anchorTx` and verify it equals `anchor.txid` before accepting
  `OP_RETURN` script binding.
- **Time-bound semantics corrected (§1, §7.4–§7.5)**:
  - Clarified BIP113 `GetMedianTimePast(N)` is the median of `[N .. max(0, N-10)]` (not "prior 11 blocks")
    and lags real block time by ~1h, so it MUST NOT be used as an existence upper bound.
  - Verifiers MUST derive `blockTimeISO` directly from the verified 80-byte block header (bytes 68–71 LE)
    and conservative `timeUpperBoundISO = blockTime + 2h`, and prefer live `blockStatus` (`inBestChain`,
    live confirmations) over untrusted JSON snapshots (`anchor.mtp`, `confirmationsAtIssue`).
  - Offline crypto-only verification MUST return `PROVISIONAL` (`crypto-only`), never an unqualified `VALID`.
- **Full Bitcoin `CompactSize` & pushdata parsing (§7.6)**: replaced 1-byte count shortcut with standard
  Bitcoin `CompactSize`, `OP_PUSHDATA1/2/4`, strict slice bounds, witness traversal, and exact locktime end check.
- **Script opcode & rolling-chain clarifications (§4, §5, §7.0)**:
  - Fixed §5 opcode name `OP_PUSHDATA1(0x2d)` → `OP_PUSHBYTES_45(0x2d)`.
  - Specified `TAG_PREV` / `batch.chainedRoot` slot-0 indexing (`leafCount = k_evidence + 1`, `leaf.index >= 1`).
  - Required §7.0 structural checks on `type`, `version`, `hashAlg`, `paddingRule`; added optional `evidence.canonicalization`.
  - Corrected §12 Chainpoint v2 claim (structural resemblance only; not verifier-compatible due to tagged double-SHA256)
    and documented harmless `dup-last-v1` trailing-leaf metadata malleability in §13.
- **Schema & Vectors v1.2.0**:
  - `proof.schema.json`: relaxed `blockHash` regex to `^[0-9a-f]{64}$` (supports custom signet/regtest) and added optional `evidence.canonicalization`.
  - Fixed `pp-crypto-1leaf` (`txid` now valid 64-hex, passing `proof.schema.json`) and `spv/material.json` `mtp` (integer seconds consistent with block 965880's header).
  - Upgraded `pp-full-script` to a 100% self-consistent signed BIP144 SegWit tx + matching real `txid` + Merkle branch + 80B block header.
  - Added `vectors/tree/chained.json`, positive `pp-chained-prev`, and 4 new negative vectors
    (`fneg-script-txid`, `fneg-tree-index`, `fneg-chained-slot0`, `fneg-header-mismatch`) → **31 conformance assertions**.
- **Reference verifier (`conformance/markinfo_verify.py`)**: updated to full v1.1.0 rules (31/31 + schema checks on all positive vectors).

## Rename — 2026-10-09

- **Protocol renamed: Pitchain → Markinfo.** Protocol id `pitchain/1` → `markinfo/1`;
  domain-separation tags (`/leaf`, `/node`, `/prev`, `/claim` prefixes), anchor payload
  magic `PCH1` → `MKI1`, proof type `PitchainExistenceProof` → `MarkinfoExistenceProof`,
  `@context` → `https://w3id.org/markinfo/v1`.
- This **is** a wire change — the tags and the MAGIC are hashed / embedded, so per §10
  the MAGIC was re-minted and **every conformance vector was regenerated** from the new
  constants (tree roots, path hashes, payloads, witness anchor tx). No `pitchain/1`
  proof was ever issued outside the frozen vectors, so nothing in the wild is invalidated.
- Repo / spec site renamed: `adfoke/pitchain-protocol` → `adfoke/markinfo-protocol`
  (site https://adfoke.github.io/markinfo-protocol/).
- Service domain moves with the brand: pitchain.dev → **markinfo.xyz**.

## v1.0.2 — 2026-09-07

- Correction to v1.0.1's §7.6: BIP144 field order is …outputs → **witness** →
  locktime. Verifiers do NOT skip a witness section before outputs (v1.0.1 text
  was wrong; caught when both reference parsers failed the real-witness vector —
  the vectors and service e2e earning their keep).

## v1.0.1 — 2026-09-07

- SPEC §7.6 rewritten BIP144-aware: verifiers MUST handle the segwit marker/witness
  sections when scanning anchor tx outputs (real anchors are witness transactions; a
  legacy-only parser fails `pass-full`). Clarification, not a wire change.
- Vectors 1.1.0: `pp-full-script` / `fneg-script` now embed a **real signed
  P2WPKH witness transaction** (248B) instead of a hand-made legacy serialization.
- Reference verifier updated with the same branch; 25/25 on the new set.

## v1.0.0 — 2026-09-07

- Initial normative spec: batch tree (§4), 45-byte `MKI1` anchor payload (§5),
  proof document (§6), verification with failure classes
  `data/tree/anchor/inclusion/script` (§7).
- Anchor-transaction script binding elevated to a protocol-level step (§7.3):
  the 45-byte payload must appear verbatim in a data-carrier output of the anchor tx.
- Conformance suite frozen: 12 tree vectors, anchor round-trips,
  4 positive + 6 negative end-to-end proofs incl. real mainnet block material.
- Reference conformance verifier: pure-stdlib Python, 25/25.
