# Repair — witness consistency (2026-12-27)

One comparison, every route. Before this repair, the
frontier cross-check — judging a store's chain against
the frontier its signed witness attests — existed on
exactly one judging route (a witness supplied to an
external judging agent). STRATA's own verification
routes did not perform it: a store rolled back to an
earlier state, presented with the witness that attested
its longer history, judged bare VALID under both of the
package's own walks whenever the witness sat beside the
store, because chain length was never compared against
the witnessed frontier. The construction that
demonstrated this (a witnessed store truncated to its
own earlier anchor state) is case C9 of the battery
below; it was rebuilt byte-identical to the fixture
that first exposed it before being re-judged.

## The repair (src/strata.py, src/strata_stream.py, src/verify_store.py)

`strata.judge_witness` performs the cross-check: the
chain must reach the frontier the witness attests, and
the checkpoint at that counter must hash to the
attested hash. It is now invoked by every route that
renders a verdict on a store — the engine verify walk
(`Store.verify`, new `witness_path` parameter), the
streaming walk (`verify_streaming`, same parameter),
and the standalone verifier (`judge_store`, new
`witness=` parameter and `--witness` CLI option). A
witness supplied explicitly and a witness found beside
the store are handled identically on every route. The
engine's open-path refusal (`VFC_ROLLBACK_DETECTED`)
is unchanged.

Every route renders the same four grades:

- witnessed agreement: `VALID`, with the witness's
  custody class and frontier coverage named;
- no witness available: `VALID — INTERNAL CONSISTENCY
  ONLY; rollback NOT_ESTABLISHED`;
- a witness exists but cannot be read:
  `NOT_ESTABLISHED — WITNESS_UNAVAILABLE`, with the
  internal verdict reported separately;
- disagreement: `NOT_ESTABLISHED — WITNESS_MISMATCH`.

An invalid witness is refused by name
(`WITNESS_SIGNATURE_INVALID`, `WITNESS_STORE_MISMATCH`,
`ANCHOR_SIGNER_MISMATCH`, or the degenerate-material
name) — never silently treated as no witness. What a
witness is worth — whose custody makes it external,
how stale it may be, what its absence grades — is set
by the witness policy in `WITNESS-POLICY.md`, and
every witnessed verdict names the custody class it
rests on.

## Battery

Expectations were written from the repair's charter
and sealed before the repaired code ran; the grading
script imports no STRATA code. Twelve cases, judged on
all three shipped routes, with identical outcomes on
every route:

- a rolled-back store alone grades with the scoped
  no-witness grade above;
- the same store with its original witness — beside
  it or supplied — grades `NOT_ESTABLISHED —
  WITNESS_MISMATCH` on every route (this is the hole
  the repair closes; it previously graded bare VALID);
- honest full and short stores with genuine witnesses
  grade `VALID`, coverage full;
- a stale witness grades `VALID` with its coverage
  named (witnessed-through point and the length of the
  unwitnessed suffix);
- a missing witness grades `NOT_ESTABLISHED —
  WITNESS_UNAVAILABLE`, the internal verdict reported
  separately — absence, unavailability, and
  disagreement never collapse into one another;
- corrupted-signature and wrong-store witnesses are
  refused by name.

One case grades `VALID` by design, and this note does
not soften it: a rolled-back store presented with a
witness *re-minted for the short history by the
store's own operator* is indistinguishable from an
honest short store, because the witness is the
operator's own and the operator is the one who rolled
back. A same-operator witness detects divergence; it
does not establish independence.

## Regression state after the repair

- `trial-kit/run_battery.py` (the published guard
  battery): **47/47**, unchanged from the pre-repair
  baseline.
- `trial-kit/test_query_receipt_completeness.py`:
  **6/6**, unchanged.
- The demo store still judges VALID.

## CLAIMS.md

Unlike the 2026-12-26 fixes, this repair *does* amend
`CLAIMS.md`, with the owner's approval of the exact
wording: the rollback bullet now names the every-route
cross-check and points at `WITNESS-POLICY.md`, and the
does-not-prove paragraph on total rollback gains a
closing sentence stating that a rollback accompanied
by a re-minted same-operator witness remains
indistinguishable from an honest short history. The
claim was widened only where the battery exercised it,
and narrowed in the same edit where the battery showed
the limit.

## Scope

The same repair is applied to the author's development
tree, so package and tree do not drift. The deployed
production instance is **not** changed by this note —
it still carries the pre-repair lineage, and whether
it adopts the repair is a separate decision (January).
