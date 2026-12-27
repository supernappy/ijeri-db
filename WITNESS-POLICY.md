# WITNESS-POLICY.md — what a STRATA witness is worth

*Written under REPAIR-WITNESS-001 (Dec 27, 2026), the
witness-consistency repair. This is the policy the
verification routes now implement. It prices a witness —
whose custody makes it external, how stale it may be,
what its absence grades — in advance, so a store's
grade for rollback does not depend on the route it
arrived by.*

A **witness** is a signed frontier attestation (the VFC
tip: store identity, frontier counter, frontier hash,
signer) held outside the store directory. Every route
that grades a store — the engine verify walk, the
streaming verifier walk, and the standalone verifier —
performs the same comparison whenever a witness is
available to it (a sibling `<store>.vfcwitness.json`,
or a witness supplied explicitly): the chain must
reach the frontier the witness attests, and the
checkpoint at that counter must hash to the attested
hash.

## Custody — whose hands make a witness external

- **Class A — independent custody.** Held by a
  different operator, on infrastructure the store's
  operator does not control. The only class that may
  support an unqualified rollback grade. *Nothing in
  the current fleet is Class A, and no grade in this
  package claims it.*
- **Class B — same-operator, separate location.**
  Held by the store's own operator somewhere a
  rollback of the store alone does not reach (the
  sibling witness file; a remote witness service on
  another machine). Detects divergence — including an
  accidental rollback, and any rollback by hands that
  did not also reach the witness. Does **not** detect
  the operator's own deliberate rollback with a
  re-minted witness, and no grade it supports is
  worded as if it does. Every witnessed verdict names
  class B. A witness a local judge can read is at
  most class B: independent custody cannot be
  established from a file.
- **Class C — co-located.** A witness inside the
  store's own directory. It rolls back with the
  store and is **not a witness for rollback purposes
  at all**: routes grade as if no witness were
  available (its presence may be reported as an
  observation).

## Freshness — coverage, not clock time

A comparison establishes rollback-freedom only
through the attested frontier. Every witnessed grade
names its coverage: witnessed through counter N /
frontier seq M, and the unwitnessed suffix by length.

- Witness at the store's tip: full comparison.
- Witness behind the tip: the comparison still runs
  and still catches any rollback crossing the
  attested frontier; the grade carries its coverage.
- Witness **ahead** of the store: not staleness —
  the rollback signature, graded as disagreement.
- A witness more than **one anchor cadence window**
  (entries beyond the attested frontier exceeding
  the deployment's checkpoint cadence — 100 entries
  in the reference deployment) behind the tip is
  **STALE**: the comparison still runs, the coverage
  is still reported, and the verdict word is the
  scoped grade below with the staleness named in the
  witness block.

## The grades — four situations, four grades, every route

| Situation | Grade |
|---|---|
| Witness available, comparison passes, coverage full | **VALID** — the verdict names the custody class and the witnessed-through point; a *supplied* witness's grade reads **VALID — WITH SUPPLIED WITNESS** |
| No witness available (none exists, or only class C) | **VALID — INTERNAL CONSISTENCY ONLY; rollback NOT_ESTABLISHED** |
| Witness exists but unreachable (a supplied path absent or unreadable) | **NOT_ESTABLISHED — WITNESS_UNAVAILABLE** — the store's internal verdict is reported separately, never merged into this grade |
| Witness available and disagrees | **NOT_ESTABLISHED — WITNESS_MISMATCH** on judge routes; the engine's open path refuses the same fact at open time as **VFC_ROLLBACK_DETECTED** — one fact at two moments, not two facts |
| Witness invalid on its own terms (bad signature, wrong store, wrong signer, degenerate material) | Refused by name — `WITNESS_SIGNATURE_INVALID`, `WITNESS_STORE_MISMATCH`, `ANCHOR_SIGNER_MISMATCH`, or the degenerate-material name — never silently treated as no witness |

Unavailable is not disagreement is not absence: the
three grades demand three different responses (fetch
the witness; investigate the store; accept the scoped
grade), and collapsing them is a policy violation.

## What this policy does not do

It does not manufacture independence. A same-operator
witness detects divergence; it does not establish
that the operator did not roll the store back and
re-mint the witness — that presentation remains
indistinguishable from an honest short history, and
this package does not claim otherwise. Verdicts
produced before this repair keep the grades they
were given; the repair changes future judging, not
history.
