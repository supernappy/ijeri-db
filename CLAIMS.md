# STRATA — what it proves, and what it does not

STRATA is a single-writer store whose native material is proof:
every write seals a receipt into a signed hash chain, reads can
be verified and time-travelled, questions are answered with
receipts that can be re-judged, and deletion leaves a receipt
behind. This sheet is the whole claim. Anything not claimed
here is not claimed anywhere in this package.

## What STRATA proves (demonstrated; the trial kit in
## `trial-kit/` lets you re-run every one of these yourself)

- **Tamper evidence, by name.** Edit a payload, edit a chain
  entry, or delete a middle entry, and verification refuses
  with the named fault — `PAYLOAD_HASH_MISMATCH`,
  `HASH_MISMATCH`, broken linkage — under two independent
  walks of the chain (the engine's verify and the streaming
  verifier) that agree field for field.
- **Signed coverage, exactly delimited.** Head anchors signed
  under the store's Ed25519 identity attest the chain up to
  `signed_through`. A verdict always says how far the
  signature reaches and in which mode the store signs;
  unsigned is a named, recorded opt-out, never a silent one.
- **Degenerate signatures refused by name.** Ed25519 has a
  family of small-order points; paired with S = 0 they
  satisfy the plain verification equation for messages nobody
  signed. Under verification policy `strata-strict-1`, that
  material is refused before the equation is consulted, by
  name: `signature_degenerate_all_zero`,
  `signature_degenerate_small_order_pubkey`,
  `signature_degenerate_small_order_r`. Every verdict names
  the policy it was reached under.
- **Deletion with a receipt, inside the store.** Expiry seals
  its receipt before the payload leaves; the surviving store
  judges the deletion afterwards. On encrypted stores, expiry
  is cryptographic shredding of the per-record key.
- **Rollback detection when a witness survives —
  on every route.** A store rolled back to an
  earlier state while its signed frontier witness
  (held outside the store directory) survives is
  refused at open: `VFC_ROLLBACK_DETECTED`. Every
  verification route — engine, streaming, and the
  standalone verifier — cross-checks the chain
  against the witness's attested frontier whenever
  a witness is available to it, and reports a
  disagreement as `WITNESS_MISMATCH`: the engine
  and streaming routes grade it `INVALID` with the
  fault named; the standalone verifier's combined
  judgment grades it `NOT_ESTABLISHED —
  WITNESS_MISMATCH`.
  A verdict rendered with no witness available says
  so: `VALID — INTERNAL CONSISTENCY ONLY; rollback
  NOT_ESTABLISHED`. What a witness is worth —
  whose custody makes it external, how stale it may
  be, what its absence grades — is set by the
  witness policy in `WITNESS-POLICY.md`, and every
  witnessed verdict names the custody class it
  rests on. A witness held by the store's own
  operator detects divergence; it does not
  establish independence.
- **Answers that carry their evidence.** Query answers seal
  receipts that a later check re-judges by recompute, with
  three verdicts — VALID, MISMATCH, UNVERIFIABLE (departed
  evidence is unjudgeable, never "false"). Encrypted stores
  refuse blind questions by name (`QUERY_ENCRYPTED_BLIND`)
  instead of returning a silent empty answer.
- **Scale, measured.** One million entries written and fully
  verified; the streaming verifier judges at flat memory
  (~46 MB at 1M entries) where the resident verifier needs
  gigabytes.

## What STRATA does not prove — read this part twice

- **Actual destruction is NOT established.** An expiry
  receipt proves the deletion was recorded and that the
  surviving store no longer holds the payload (or its key).
  It cannot prove no other copy exists. A snapshot, a backup,
  or a copied key file taken before the expiry defeats any
  stronger claim — so STRATA does not make it. Deletion is
  proven *relative to the store that judges it*, and no
  further.
- **Integrity is not truth.** A sealed false statement
  verifies VALID. STRATA proves a record is what was written,
  by the key that wrote it, unchanged since — never that the
  record was true. Provenance typing can judge a record's
  *origin* (a claim judges ESTABLISHED only under the
  origin's own key); it cannot judge the record's content.
- **A local judge cannot see a total rollback.** Plain
  verification of a tail-truncated store returns VALID: the
  result is byte-identical to an honest shorter store (the
  prefix property of append-only logs). Detection requires
  an anchor or witness held somewhere the rollback does not
  reach. If the store, its witness, and every anchor roll
  back together, no local verification can tell — the
  battery demonstrates this residual openly (case D3).
  Witness placement on a second machine is a deployment
  property; this package demonstrates the local-witness form
  and names what it cannot close. The cross-check narrows
  this: with a surviving witness available, every route now
  performs it — but a rollback accompanied by a re-minted
  witness from the store's own operator remains
  indistinguishable from an honest short history, and this
  package does not claim otherwise.
- **Anchoring has a window.** Anchors seal on a cadence
  (every 100 entries / 1 MiB / 120 s in the reference
  deployment). A consistent suffix rewrite *inside* the
  current window verifies VALID; inside-window protection
  is refusal-to-establish at judgment time, not fault
  detection. Cadence is a security dial, and it is yours to
  set with your eyes open.
- **Independence: zero, so far.** Every check of STRATA to
  date has been run by its own operator. The reference audit
  reads: INDEPENDENT 0 / SAME-OPERATOR 9. This publication
  exists to change that number. Until a stranger runs the
  trial kit and reports back, every demonstration in this
  package is a same-operator demonstration — including the
  battery results in `evidence/`, which were produced on
  the author's machine, by the author's agent, against the
  author's own constructions.
- **The encryption is home-grown.** Per-record keys sealed
  with an HMAC-SHA256 keystream construction — sound
  primitives, reviewed in-house (December 2026: sound, with
  conditions), never externally audited. Two named
  conditions: the chain's plaintext payload hash is a
  confirmation oracle for guessed low-entropy payloads, and
  per-store master keys are operator discipline, not a
  default. Do not store secrets whose loss you cannot afford
  on the strength of this paragraph.
- **It is not a SQL database, and it is not fast where SQL
  is fast.** A declared SQL subset compiles deterministically
  to the native query form and everything outside it is
  refused by name. Joins across stores are unbuilt.
  Multi-writer is bounded, through the server face acting as
  sequencer. There is no public network face and no TLS, by
  design. At fleet scale SQLite writes roughly 3× faster —
  and cannot audit anything. The sealed index is a
  provenance mechanism, not a speed mechanism.
- **The production question is still open.** A 30-day
  shadow trial gates whether the author's own applications
  adopt STRATA for real reads; it completes around
  20 January 2027 and its verdict is not in this package.
  Nothing here pre-empts it.

## The one-sentence version

STRATA proves what was written, by whom, in what order, and
that it has not changed — and it refuses, by name, the known
ways of faking each of those; it does not prove that what was
written was true, that no copy of it survives anywhere, or
that anyone independent has checked any of this yet.

## Rename — December 29, 2026

This product was renamed **IJERI** (formerly STRATA) on
December 29, 2026, by owner ruling, after a name collision
with an unrelated project carrying the STRATA name. The full
rename record is `RENAME-RECORD-2026-12-29.md` in the project
record. Nothing in this sheet's claims changed with the name:
sealed history and the custody identity keep the `strata:`
prefix permanently; new records use `ijeri:`.
