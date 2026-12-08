---
title: "Protocol Audit & v1.1.0 Remediation"
nav_order: 5
---

# Markinfo Protocol Security & Conformance Audit (2026-12-08)

Baseline commit: `481e76d` (`markinfo/1`, SPEC v1.0.2, vectors v1.1.0).
Scope: `SPEC.md`, `proof.schema.json`, `vectors/`, `conformance/markinfo_verify.py`.

All findings below preserve the 45-byte on-chain `MKI1` wire format and Merkle hash formulas (§4–§5) and therefore ship as **v1.1.0** without minting a new MAGIC.

---

## Summary Table

| ID | Severity | Area | Summary | Status |
|----|----------|------|---------|--------|
| **P-01** | Critical | `SPEC §7.3` / `vectors` | Missing `txid(anchorTx) == anchor.txid` binding; frozen vector `pp-full-script` embeds a synthetic tx whose txid differs from `anchor.txid`, causing stricter verifiers to fail conformance | Resolved (v1.1.0) |
| **P-02** | Critical | `SPEC §1, §7.4–§7.5` / `vectors` | Wrong MTP definition ("prior 11 blocks" vs BIP113 `[N..N-10]`) and inverted inequality direction (`MTP(N)` lags real time ~1h, so claiming "existed before MTP" systematically backdates proofs); unauthenticated JSON `mtp` and `confirmationsAtIssue` trusted verbatim; `spv/material.json` `mtp` had `.141Z` ms and was +34 min after block 965880's real header timestamp | Resolved (v1.1.0) |
| **P-03** | High | `SPEC §12` | False Chainpoint v2 direct-interop claim: Chainpoint v2 uses untagged single-SHA256 without `TAG_L`/`TAG_P` and cannot verify Markinfo proofs via JSON field mapping | Resolved (v1.1.0) |
| **P-04** | High | `SPEC §5` | Incorrect Bitcoin Script opcode name: `OP_PUSHDATA1(0x2d)` conflates `OP_PUSHBYTES_45` (`0x2d`) with `OP_PUSHDATA1` (`0x4c`, non-minimal 48B encoding) | Resolved (v1.1.0) |
| **P-05** | High | `SPEC §7.6` / `markinfo_verify.py` | Minimal tx parser hardcodes 1-byte counts (no Bitcoin `CompactSize`), omits `OP_PUSHDATA2/4`, ignores witness/locktime bounds, and cannot detect truncated/trailing bytes or compute `txid`; §7.3 ignores required `anchor.vout` | Resolved (v1.1.0) |
| **P-06** | Medium | `proof.schema.json` / `vectors` | Official positive vector `pp-crypto-1leaf` (`txid: ""`) fails official `proof.schema.json` (`^[0-9a-f]{64}$`); `blockHash` regex hardcodes `^0000` (breaks custom signet/regtest) | Resolved (v1.1.0) |
| **P-07** | Medium | `SPEC §4, §7` / `vectors` | Rolling calendar chain (`TAG_PREV` / `chainedRoot`) is half-specified: leaves unspecified whether `tree.leafCount` includes slot 0, whether `leaf.index == 0` is forbidden for evidence leaves when `chainedRoot` is present, and lacks conformance vectors | Resolved (v1.1.0) |
| **P-08** | Medium | `SPEC §3, §6, §7, §13` | JCS canonicalization lacks an explicit proof indicator; §7 omits structural checks on `type`/`version`/`hashAlg`/`paddingRule`; `@context` (`w3id.org`) non-dereference policy not stated; harmless `dup-last-v1` trailing `(leafCount, index)` malleability undocumented in §13 | Resolved (v1.1.0) |
| **P-09** | Medium | `conformance/markinfo_verify.py` | `root_from_path` raises uncaught `ValueError` instead of `INVALID/tree`; Python slicing hides truncated OP_RETURN scripts; offline crypto-only returns `VALID`; dead `level_for()` and redundant `unh(hx(...))` | Resolved (v1.1.0) |

---

## Detailed Findings & Remediation Design

### P-01: Broken Cryptographic Binding Between `anchor.payload` and `anchor.txid`
- **Problem**: `SPEC.md` §7.3 only checked that `anchor.payload` appears in an `OP_RETURN` output of `anchorTx`, never requiring `computeTxid(anchorTx) == anchor.txid`. Furthermore, `vectors/proof/positive.json` (`pp-full-script`) spliced a mainnet txid (`e560ebd2…`) with an unrelated synthetic transaction.
- **Fix**:
  - Mandate `computeTxid(anchorTx) == anchor.txid` in §7.3 (else `fail-script`).
  - Keep `pp-spv-mainnet` testing real Bitcoin mainnet block 965880 byte-order SPV, and make `pp-full-script` 100% self-consistent (real signed BIP144 SegWit anchor tx → its real `txid` → valid 2-tx Bitcoin block Merkle branch + self-consistent 80-byte block header).
  - Add negative vector `fneg-script-txid` (valid OP_RETURN payload in a tx whose txid differs from `anchor.txid` → MUST fail `fail-script`).

### P-02: Inverted Time-Bound Direction & Unauthenticated JSON Time/Confirmations
- **Problem**:
  - `MTP(N)` is the median of `[N .. max(0, N-10)]` (BIP113), which lags block `N`'s real mining time by ~50–60 minutes. Using it as an existence *upper* bound ("existed before MTP") systematically backdates proofs.
  - `SPEC.md` §7.4–§7.5 echoed unauthenticated `anchor.mtp` and `anchor.confirmationsAtIssue` from the untrusted JSON.
  - `vectors/spv/material.json` recorded `mtp: "2026-09-07T04:41:36.141Z"` (non-integer milliseconds, +34 minutes *after* block 965880's actual 80-byte header timestamp `2026-09-07T04:07:04Z`).
- **Fix**:
  - Anchor the normative existence claim to **block acceptance at height `N`**; define BIP113 `MTP(N)` accurately (`[N .. max(0, N-10)]`) as reference consensus metadata only, NOT an upper bound.
  - Mandate that SPV verifiers derive `blockTimeISO` directly from the verified 80-byte header (bytes 68–71 LE) and conservative `timeUpperBoundISO = blockTime + 7200s` (+2h Bitcoin consensus max-clock-drift ceiling), and prefer live chain status (`inBestChain`, live confirmations) over JSON snapshots.
  - Fix `spv/material.json` `mtp` to an integer-second timestamp consistent with block 965880's header.

### P-03: Inaccurate Chainpoint v2 Interoperability Claim (§12)
- **Problem**: Chainpoint v2 uses untagged leaves and plain `SHA256(left || right)`, which cannot execute Markinfo's `SHA256d(TAG_L || H)` and `SHA256d(TAG_P || a || b)`.
- **Fix**: Rewrite §12 honestly: clarify Chainpoint v2 field mapping is conceptual/structural only (not verifier-compatible), and note that cryptographic op-list interop belongs to explicit operation sequences (OpenTimestamps / Chainpoint v3 style).

### P-04: Misnamed Push Opcode in §5
- **Problem**: `OP_PUSHDATA1(0x2d)` confuses `OP_PUSHBYTES_45` (`0x2d`, 1-byte direct push) with `OP_PUSHDATA1` (`0x4c`, 2-byte prefix).
- **Fix**: Correct §5 to `OP_RETURN OP_PUSHBYTES_45(0x2d) <45 bytes>` (`6a 2d …`, 47 bytes) and explicitly note `0x4c 0x2d` is non-minimal.

### P-05: Non-General Transaction Parser (§7.6)
- **Problem**: 1-byte counts fail on real Bitcoin transactions with ≥253-byte scriptSig (e.g., P2SH multisig), ≥253 inputs/outputs, or Core v30 large OP_RETURN outputs; skipping witness prevents `txid` calculation and trailing-byte checks.
- **Fix**: Specify full Bitcoin `CompactSize` (`<0xfd`, `0xfd` u16 LE, `0xfe` u32 LE), `OP_PUSHDATA1/2/4` with strict bounds checks, witness traversal + exact 4-byte locktime verification, and BIP144 non-witness `txid` computation.

### P-06: Positive Vector Violates `proof.schema.json` & Over-Strict `blockHash` Regex
- **Problem**: `pp-crypto-1leaf` had `"txid": ""`, failing `proof.schema.json`'s required `^[0-9a-f]{64}$` constraint. `blockHash` hardcoded `^0000`, breaking custom signets/regtest.
- **Fix**: Give `pp-crypto-1leaf` (and `fneg-data`) a valid 64-hex `txid` (or omit `txid` only when provisional), relax `blockHash` regex to `^[0-9a-f]{64}$`, and enforce JSON Schema checks against all positive vectors in the conformance runner.

### P-07: Under-Specified Rolling Chain (`TAG_PREV` / `chainedRoot`)
- **Problem**: `SPEC.md` §4 left `leafCount` and index-0 semantics ambiguous when `batch.chainedRoot` is used, and provided no conformance vector.
- **Fix**: Specify that when `batch.chainedRoot` is present, slot 0 is `prevLeaf(chainedRoot)`, evidence leaves occupy indices `1..leafCount-1` (`tree.leafCount = k_evidence + 1`), and evidence proofs MUST reject `leaf.index == 0` (`fail-tree`). Add `vectors/tree/chained.json` + positive `pp-chained-prev` + negative `fneg-chained-slot0`.

### P-08: Structural Checks, JCS Clarity, `@context` Handling, and `dup-last-v1` Note
- **Fix**:
  - Require §7 verifiers to validate `type == "MarkinfoExistenceProof"`, `version == 1`, `evidence.hashAlg == "sha256"`, `leaf.paddingRule == "dup-last-v1"`.
  - Add optional `evidence.canonicalization` (`"raw" | "rfc8785"`) and clarify §7.1 hashes the exact serialized artifact bytes.
  - Document `@context` as a fixed opaque identifier URI (verifiers MUST NOT dereference it over the network).
  - Document harmless `dup-last-v1` trailing-leaf `(leafCount, index)` metadata malleability in §13.

### P-09: Reference Verifier (`conformance/markinfo_verify.py`) Hardening
- **Fix**: Catch all tree/script/inclusion errors cleanly into structured `INVALID` classes, add full `CompactSize` + `compute_txid` + bounds checking + header timestamp derivation + offline `PROVISIONAL` status + schema validation on positive vectors + remove dead code.
