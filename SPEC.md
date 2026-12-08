---
title: "Markinfo Existence Proof Protocol v1.1"
nav_order: 1
---

# Markinfo Existence Proof Protocol — v1.1

Status: **NORMATIVE** · Protocol id: `markinfo/1` · Payload magic: `MKI1`
Published: 2026-09-07 · Renamed (`pitchain` → `markinfo`): 2026-10-09 · Revised (v1.1.0): 2026-12-08
Repo: https://github.com/adfoke/markinfo-protocol · Spec site: https://adfoke.github.io/markinfo-protocol/
License: MIT · Companion artifacts: `proof.schema.json` (machine schema), `vectors/`
(frozen conformance set v1.2.0), `conformance/markinfo_verify.py` (independent stdlib reference implementation).

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, MAY are to be
interpreted as described in RFC 2119.

---

## 1. Scope and trust model

A markinfo proof asserts exactly one conclusion:

> Data whose canonical SHA-256 is `H` existed before the block at height `N`
> was accepted by the Bitcoin network's most-work chain.

Verification requires only: the proof document, optionally the original data, and
access to Bitcoin block and transaction data (full node, or multiple independent
public block APIs). It does NOT require trusting the service that issued the proof.
The protocol does not prove authorship, content legality, or sub-block timestamping
(see §7.5 and §9).

## 2. Notation and byte-order conventions (READ THIS TWICE)

- `SHA256d(x)` = `SHA256(SHA256(x))`.
- All hashes in JSON are **lowercase hex in display byte order** (the way explorers
  print txids and block hashes). Internal little-endian reversals happen ONLY inside
  txid calculation and SPV math (§7.4, §7.6).
- `a || b` = byte concatenation. `0x4d4b4931` is the ASCII bytes `M K I 1`.
- Integers in anchor payloads (§5) are big-endian. Bitcoin wire integers (header
  timestamps, CompactSize, `OP_PUSHDATA2`/`4` lengths) are little-endian.
- `next_pow2(n)` = smallest power of two ≥ `n`.

## 3. Evidence

The **evidence hash** is `H = SHA256(bytes(artifact))` — a plain, untagged SHA-256
of the exact artifact byte sequence. `hashAlg` is fixed `"sha256"` in v1.

If an issuer canonicalizes structured documents (e.g. JSON via RFC 8785 JCS) before
hashing, it SHOULD record `evidence.canonicalization: "rfc8785"` so verifiers know
how to reproduce `bytes(artifact)`; otherwise `canonicalization` defaults to `"raw"`
(exact raw bytes). §7.1 always hashes the byte sequence provided to the verifier.

## 4. Batch tree

A batch is an ordered list of evidence hashes `L[0..m-1]` (order = acceptance
sequence; ties broken by lexicographic hash). Duplicates SHOULD be deduplicated
into shared leaves by the issuer, and MUST be accepted by verifiers.

Domain-separated tagged double-hashes (BIP-340 style):

```
TAG_L    = SHA256(UTF8("markinfo/1/leaf"))   = 68f9c79041f1ddd5...49a8  (full: vectors)
TAG_P    = SHA256(UTF8("markinfo/1/node"))   = e36f84ec1034ff11...a5cf
TAG_PREV = SHA256(UTF8("markinfo/1/prev"))   = 85bf41d83d04c98c...8284

leaf(h)      = SHA256d( TAG_L || h )
prevLeaf(r') = SHA256d( TAG_PREV || r' )     # optional slot 0: previous batch root
node(a, b)   = SHA256d( TAG_P || a || b )    # a=left, b=right; NO sorting
```

Leaf array construction:

- **Unchained batch** (`batch.chainedRoot` absent): `leaves = [leaf(L[0]), ..., leaf(L[m-1])]`,
  total leaf count `k = m`, evidence indices `0 .. k-1`.
- **Chained batch** (`batch.chainedRoot = r'` present): `leaves = [prevLeaf(r'), leaf(L[0]), ..., leaf(L[m-1])]`,
  total leaf count `k = m + 1`, slot `0` holds `prevLeaf(r')`, and evidence leaves occupy
  indices `1 .. k-1`. An evidence proof with `batch.chainedRoot` present MUST NOT have
  `leaf.index == 0`.

Tree construction (complete binary tree with duplicate-last padding):

1. `P = next_pow2(k)`; extend `leaves[0..k-1]` by replicating `leaves[k-1]` until
   length `P` (rule id `dup-last-v1`).
2. Layer up: pairwise `node(left, right)` until one node remains → **batch root** `R`.
3. The **inclusion path** of leaf `i` at depth `d` is the sibling node at layer `d`;
   direction: bit `d` of `i` (`0` → self is left). Path length = `log2(P) = bitlen(k-1)`.
   For `k = 1`, `P = 1`, path is empty and `R = leaves[0]`.

Verifiers recompute `R` from `(evidence.hash, leaf.index, tree.leafCount, tree.path)`:
`leaf.index` MUST satisfy `0 <= index < leafCount` (and `index >= 1` when
`batch.chainedRoot` is present); `len(path)` MUST equal `bitlen(leafCount - 1)`.

## 5. Anchor payload and transaction

The on-chain commitment is a 45-byte `OP_RETURN` payload:

| offset | len | field | value |
|--------|-----|-------|-------|
| 0 | 4 | MAGIC | `MKI1` (`0x4d4b4931`) |
| 4 | 1 | VERSION | `0x01` |
| 5 | 8 | BATCH_ID | u64 **big-endian** |
| 13 | 32 | ROOT | batch root `R`, byte order = display hex bytes (§2) |

Script form: `OP_RETURN OP_PUSHBYTES_45(0x2d) <45 bytes>` — `6a 2d …`, total 47-byte
`scriptPubKey` (`0x2d` is a direct 45-byte push opcode, NOT `OP_PUSHDATA1` `0x4c`,
which would be non-minimal for 45 bytes). This fits every historical Bitcoin Core
relay policy (≤83B era and after).

Issuers MUST NOT anchor two different roots for one `BATCH_ID` (equivocation):
after sealing, the root is immutable; transaction replacement (RBF) MAY change the
txid but never the 45-byte payload.

Recommended `BATCH_ID`: `(unix_seconds << 20) | seq` (sortability, low collision).
The rolling calendar chain (`prevLeaf` at slot 0 via `TAG_PREV`) is RECOMMENDED for
issuers and OPTIONAL for single-proof verifiers in v1.

## 6. Proof document

`markinfo-proof/v1`: a JSON object conforming to `proof.schema.json`. Normative fields:

```jsonc
{
  "@context": "https://w3id.org/markinfo/v1", // opaque identifier URI; MUST NOT be dereferenced over network
  "type": "MarkinfoExistenceProof",
  "version": 1,
  "evidence": {
    "hash": "<H, §3>", "hashAlg": "sha256",
    "canonicalization": "raw" | "rfc8785",    // optional, defaults to "raw"
    "label": "<optional display text>",
    "submittedAt": "<optional ISO-8601>",
    "hashComputedBy": "client" | "service"    // optional; "service" ⇒ disclosure duty
  },
  "leaf":  { "index": <i>, "paddingRule": "dup-last-v1" },
  "tree":  { "leafCount": <k>, "path": ["<sibling hex>", ...], "root": "<R>" },
  "batch": { "id": "<BATCH_ID as decimal string>", "closedAt": "<optional>", "chainedRoot": "<optional>" },
  "anchor": {
    "network": "bitcoin" | "testnet4" | "signet",
    "txid": "<64 hex>", "vout": <n>,
    "payload": "<90 hex = §5 45B>",
    "blockHash": "<optional; required for SPV>",
    "height": <optional>,
    "merkleBranch": ["<txid-order hex>", ...], // optional; required for SPV
    "position": <block tx index>,              // coinbase = 0
    "confirmationsAtIssue": <int>,             // snapshot only; MUST NOT override live chain status
    "mtp": "<ISO-8601>"                        // optional BIP113 MTP snapshot; reference only (§7.5)
  },
  "issuedAt": "<optional>"
}
```

Verifiers MUST ignore unknown fields and MUST treat `@context` as an opaque string
identifier (never fetching it over the network). Producers MUST NOT emit fields
absent from this spec for `v1`.

## 7. Verification algorithm

Inputs: proof `p`; optional `data` bytes; optional chain data sources
`header(blockHash) → 80-byte hex`, `anchorTx(txid) → raw tx hex`, and
`blockStatus(blockHash) → {inBestChain, height?, confirmations?}`.
Steps run in order; any failure returns `INVALID` with its exact failure class
(`data` / `tree` / `anchor` / `script` / `inclusion`). Verifiers MUST catch malformed
inputs and return the corresponding class rather than crashing.

**7.0 structure**: `type == "MarkinfoExistenceProof"`, `version == 1`,
`evidence.hashAlg == "sha256"`, `leaf.paddingRule == "dup-last-v1"`; else fail
class `anchor` (or `data` for malformed `evidence.hash`, `tree` for malformed
`paddingRule`).

**7.1 data** (if `data` given): `SHA256(data) == p.evidence.hash`, else fail class `data`.
If `data` is omitted, `p.evidence.hash` MUST still be 64 lowercase hex characters,
else fail class `data`.

**7.2 tree**: validate `0 <= leaf.index < tree.leafCount` (and `leaf.index >= 1` if
`batch.chainedRoot` is present) and `len(tree.path) == bitlen(tree.leafCount - 1)`.
Recompute root per §4; MUST equal `tree.root`, else fail class `tree`.

**7.3 anchor consistency & tx binding**: decode `payload` per §5 — magic/version/length
checked; `ROOT == tree.root` and `BATCH_ID == batch.id`; `anchor.txid` MUST be 64
lowercase hex characters when `network == "bitcoin"` or when any chain check runs;
else fail class `anchor`.
If `anchorTx` is available: parse the transaction (§7.6), recompute its non-witness
`txid`, and verify BOTH:
1. `computeTxid(anchorTx) == anchor.txid`, AND
2. `payload` appears byte-for-byte among its `OP_RETURN` data-carrier outputs
   (issuers SHOULD set `anchor.vout` to the matching output index);
else fail class `script`.

**7.4 inclusion (SPV)** (if `header` is available):
`blockHash`, `merkleBranch`, and `position` MUST be present (else fail class `inclusion`).
Bitcoin tx merkle: start `cur = reverse(txid bytes)`; for each level `d`, sibling
`s = reverse(branch[d])`; `cur = SHA256d(cur||s)` if `(position >> d) & 1 == 0` else
`SHA256d(s||cur)`. Final `cur` reversed MUST equal header bytes 36–67 reversed
(`merkleRoot` display order), and `SHA256d(80-byte header)` reversed MUST equal
`blockHash`. Failure → class `inclusion`.

If `blockStatus` is available: `inBestChain` MUST be `true` (else fail class
`inclusion`), `height` (if both present) MUST match `anchor.height`, and live
`confirmations` MUST override the untrusted `anchor.confirmationsAtIssue` snapshot.
If effective confirmations `< min_confs` (RECOMMENDED `6`), return `PROVISIONAL`.

**7.5 time conclusions and status**:
- **Do NOT trust JSON `anchor.mtp` as an existence upper bound.** Bitcoin's BIP113
  `GetMedianTimePast(N)` is the median of the 11 block timestamps `[N .. max(0, N-10)]`,
  which lags block `N`'s real mining time by ~50–60 minutes. Claiming "existed before
  `MTP(N)`" systematically backdates proofs. `anchor.mtp` is unauthenticated snapshot
  metadata only.
- When §7.4 succeeds, verifiers MUST read the verified block timestamp `T_hdr` directly
  from the 80-byte header (bytes 68–71, uint32 little-endian). Verifiers report:
  - `blockTimeISO = ISO8601(T_hdr)` (authenticated by `blockHash`), and
  - conservative `timeUpperBoundISO = ISO8601(T_hdr + 7200)` (+2h Bitcoin consensus
    max-future clock tolerance, also covering a single miner backdating `T_hdr` to
    `MTP(N-1) + 1`). Stronger upper bounds MAY be computed from subsequent confirmed
    block headers (e.g. `MTP(N + 11)`).
- When `header` is NOT available (offline crypto-only check), verifiers MUST return
  `PROVISIONAL` (`crypto-only`) and MUST NOT display an unqualified `VALID` on-chain
  verdict. Full online verifiers MUST execute BOTH §7.3 (`anchorTx`) AND §7.4
  (`header` + canonical-chain check); SPV without `anchorTx` does NOT bind `payload`
  to `txid` and MUST NOT be presented as a complete proof.

**7.6 transaction parser & `txid` calculation (BIP144-aware)** — field order:
`version(4)` `[marker 0x00, flag 0x01 if segwit]` `vin(CompactSize)`
`[outpoint(32) vout-index(4) scriptSig(CompactSize + bytes) sequence(4)]×vin`
`vout(CompactSize)` `[value(8) scriptPubKey(CompactSize + bytes)]×vout`
`[witness stacks: for each vin, stackCount(CompactSize) × (itemLen(CompactSize) + bytes)]`
`locktime(4)`.

- `CompactSize`: `<0xfd` = 1 byte; `0xfd` = uint16 LE; `0xfe` = uint32 LE (`0xff` rejected).
- Verifiers MUST check all slice bounds and verify that `locktime(4)` ends at the
  exact end of the transaction byte array (no trailing garbage).
- `txid = reverse(SHA256d(version || body_from_vin_to_end_of_vouts || locktime))`,
  stripping the segwit marker/flag and witness stacks when `segwit == true`.
- `OP_RETURN` scripts start with `0x6a`; data pushes are `0x01–0x4b` (inline length),
  `0x4c` (`OP_PUSHDATA1`, 1B len), `0x4d` (`OP_PUSHDATA2`, 2B LE len), or `0x4e`
  (`OP_PUSHDATA4`, 4B LE len), all bounds-checked against script length.

## 8. Chain selection caveat

SPV proves *some-block inclusion* + header self-consistency, not best-chain
membership. Verifiers SHOULD obtain headers and `inBestChain` status from a local
full node, or cross-check ≥2 independent public block sources. UI text MUST NOT
claim "on the canonical chain" without such sourcing.

## 9. Honest boundaries

This proof does NOT establish: who created the data (§3 hashes any bytes), that the
underlying content is lawful or accurate, timestamps finer than block acceptance
(subject to Bitcoin's ±2h miner clock window), or anything prior to submission.

## 10. Versioning

A change to §4/§5 wire semantics REQUIRES a new MAGIC (4 ASCII bytes) and protocol id
(`markinfo/2`). Additive optional JSON fields and verification tightenings that keep
existing compliant proofs valid appear as minor/patch revisions under `markinfo/1`.
Payload VERSION (`0x01`) is reserved for non-breaking sub-versions only.

## 11. Conformance

An implementation claiming `markinfo/1` verification MUST pass, unchanged, all files
under `vectors/` (v1.2.0):

- `tree/n###.json` and `tree/chained.json` — recompute `dataHash`, `leaf` (and `prevLeaf`
  at slot 0 for chained trees), `root`, and all inclusion paths.
- `anchor/payload.json` — decode/encode round-trip.
- `proof/positive.json` + `proof/negative.json` — all positive proofs MUST conform to
  `proof.schema.json`; run §7 with embedded `context` (`headerHex`, `anchorTxHex`,
  `dataSrc`). Expectations:
  - `pass-crypto` → not `INVALID` (`PROVISIONAL` / `crypto-only` when offline);
  - `pass-spv` → `VALID` with §7.4 executed and `blockTimeISO` derived from `headerHex`;
  - `pass-full` → `VALID` with BOTH §7.3 (`computeTxid` + `OP_RETURN`) AND §7.4 executed;
  - `fail-<class>` → `INVALID` with exactly that failure class (§7).

Profiles: **verifier-basic** = crypto only (offline, never claims on-chain validity);
**verifier-full** = crypto + §7.3 (`txid` + script) + §7.4 (SPV + best-chain + header time);
**issuer** = full + §5 construction + §4 ordering + rolling chain.

## 12. Interoperability notes (Chainpoint / OpenTimestamps)

Markinfo's proof JSON is structurally reminiscent of Chainpoint v2 (`targetHash`,
`merkleRoot`, `proof`, `anchors`), **but is NOT directly verifiable by stock Chainpoint v2
verifiers**: Chainpoint v2 uses untagged leaves and plain `SHA256(left || right)`,
whereas Markinfo uses domain-separated tagged double-SHA256 (`TAG_L`, `TAG_P`).
Lossless cryptographic interop with generic operation-list verifiers (such as
OpenTimestamps or Chainpoint v3 style op-chains) requires expanding each tree step
into explicit `prepend(TAG)` / `append(sibling)` / `sha256` / `sha256` operations.

## 13. Security notes

- **Second-preimage**: verifiers hashing their own bytes (§3) are safe; the proven
  property is strictly about `H`.
- **Domain separation (§4)**: `TAG_L`, `TAG_P`, and `TAG_PREV` prevent cross-tree
  and leaf/node/prev-chain substitution attacks.
- **Complete binding (§7.3 + §7.4)**: SPV without `anchorTx` (`txid` + `OP_RETURN`)
  does NOT prevent an attacker from pairing a fabricated `payload` with an unrelated
  historic Bitcoin transaction. Production verifiers MUST run both steps.
- **`dup-last-v1` metadata malleability**: because `tree.leafCount` is not committed
  into the Merkle root or 45B on-chain payload, for a non-power-of-two batch (`k < P`),
  a holder of the last leaf's proof can relabel `(leafCount, index)` among the replicated
  trailing slots (`k-1 .. P-1`) without invalidating the root. This NEVER enables
  forging an unattested hash; `leafCount` and trailing `index` are informative metadata.
- **Service signatures**: deferred from v1 core; trust rests on Bitcoin, not issuer keys.
- **Fee spikes**: delay anchoring, never weaken proofs.
