---
title: Changelog
nav_order: 3
---

# Changelog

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
