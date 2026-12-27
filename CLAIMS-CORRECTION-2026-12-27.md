# Claims correction — witness-mismatch wording (2026-12-27)

A wording correction to `CLAIMS.md`, made on the
record. The witness-consistency repair
(`REPAIR-WITNESS-2026-12-27.md`) put the frontier
cross-check on every verification route, and the
amended rollback bullet in `CLAIMS.md` described the
disagreement grade uniformly:

> Every verification route — engine, streaming, and
> the standalone verifier — cross-checks the chain
> against the witness's attested frontier whenever
> a witness is available to it, and grades a
> disagreement `NOT_ESTABLISHED — WITNESS_MISMATCH`.

That sentence was inaccurate. Detection and the
fault name are uniform across routes; the verdict
word is not. The repair battery's own table
(cases C2, C3, and C9 — a rolled-back store with
its original witness beside it, supplied, and the
byte-identical 7b fixture) records, identically in
both trees:

- engine route (`Store.verify`): `INVALID`,
  `WITNESS_MISMATCH`;
- streaming route (`verify_streaming`): `INVALID`,
  `WITNESS_MISMATCH`;
- standalone verifier (`judge_store`, combined
  judgment): `NOT_ESTABLISHED — WITNESS_MISMATCH`.

An independent assessment of the repair read the
battery table against the claims sheet and caught
the discrepancy; it was verified against the table
before this correction was made.

## What the bullet says now

The sentence now reads:

> Every verification route — engine, streaming, and
> the standalone verifier — cross-checks the chain
> against the witness's attested frontier whenever
> a witness is available to it, and reports a
> disagreement as `WITNESS_MISMATCH`: the engine
> and streaming routes grade it `INVALID` with the
> fault named; the standalone verifier's combined
> judgment grades it `NOT_ESTABLISHED —
> WITNESS_MISMATCH`.

Nothing else in `CLAIMS.md` changed. The
no-witness scoped grade that follows the corrected
sentence (`VALID — INTERNAL CONSISTENCY ONLY;
rollback NOT_ESTABLISHED`) was accurate as written
and is untouched. No code changed: the routes'
behavior is exactly what the battery measured —
only the claims sheet's description of it was
wrong, and only in the one sentence.

## Scope

`CLAIMS.md` SHA-256 after this correction:
`497ee44249a7f29ddbd9d89f42414fe6b15a9874112884c369db1cc9f896ba5b`
(was `94a99ad1…` after the witness-repair
amendment). The deployed production instance is
not changed by this note.
