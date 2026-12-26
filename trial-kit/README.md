# Try to break it

This kit is the attacks from STRATA's own assurance record,
packaged for a stranger. Everything runs on throwaway stores
the script builds itself, in `./work-battery` (wiped each
run). It opens no production store, no shadow store, and no
trial store — there are none in this package — and it needs
nothing but Python 3 and the package's own `src/`.

## Run it

    cd trial-kit
    python3 run_battery.py

Exit code 0 means every case behaved as documented below —
including the two cases whose documented behavior is "the
attack works" (D1, D3). Read those before you run it; a
battery that only contains attacks the system wins would be
advertising, not evidence.

## What you should see, section by section

**A — the degenerate corpus (13 cases).** Ed25519's
small-order points make the plain verification equation hold
for messages nobody signed. Each crafted case must be
refused, and refused *by name*:

- all-zero key + signature → `signature_degenerate_all_zero`
- small-order public key (identity, y=q−1, order-4, mixed)
  → `signature_degenerate_small_order_pubkey`
- genuine key, small-order R → `signature_degenerate_small_order_r`
- the identity pair against a *different* message → still
  refused (that message-independence is the whole danger)

**A-ctl — the controls (4 cases).** A genuine signature
verifies and is named nothing. A corrupted genuine signature
is invalid and is *not* called degenerate. Wrong message,
wrong key: refused. If the guard ever names a legitimate
signature degenerate, this section fails — by design.

**B — containment (5 cases).** The same material where a
store actually judges it: an anchor signed with the identity
pair (its entry hash honestly recomputed, so only the
signature can judge it) → `ANCHOR_SIGNATURE_INVALID`,
`signed_through=0`, and the standalone verifier names the
anchor's material `signature_degenerate_small_order_pubkey`.
A forged VFC witness tip is refused at the reader; a forged
VFC body at the validator (`signature_invalid`). Control: a
random bad signature under a genuine key is refused as
ordinary invalid, with no degenerate finding.

**C — tamper (3 cases).** Edit one payload byte →
`PAYLOAD_HASH_MISMATCH`. Edit one chain entry →
`HASH_MISMATCH`. Delete a middle entry → `SEQ_MISMATCH`.
Two independent chain walks agree on every refusal.

**D — rollback (3 cases, two of them are confessions).**

- *D1, tail truncation:* cut the chain back to an earlier
  anchor and plain verification says **VALID** — the
  truncated store is byte-identical to an honest shorter
  store. This is the prefix property of append-only logs,
  and it is why anchoring and witnessing exist. The battery
  passes when it behaves exactly this way.
- *D2, rollback with a surviving witness:* restore an old
  snapshot while the signed frontier witness (kept outside
  the store directory) still holds the newer tip → open is
  refused: `VFC_ROLLBACK_DETECTED`.
- *D3, both rolled back:* roll the witness back with the
  store and it opens. That is the named residual: no local
  judge can see a rollback that takes every witness with
  it. Closing it needs a witness on a machine the rollback
  cannot reach — a deployment property, fenced in
  `../CLAIMS.md`.

**E — legitimate chains (19 stores).** From a single put to
250, packed, encrypted, unsigned-by-named-opt-out, batched,
expired, query-sealed, view-sealed, checkpointed, reopened,
unicode and binary payloads, and one empty store. Every one
must verify VALID under both judges, every verdict carrying
`verification_policy: strata-strict-1`.

## Then do the thing the kit cannot do for you

The kit's constructions are the author's. The result that
matters is yours: build a store with `../demo/build_demo.py`
or your own code, attack it your own way, and judge it with
`../src/verify_store.py`. If you find a case that verifies
when it should refuse — or refuses when it should verify —
that is the first independent finding STRATA will ever have
had, and it is worth more than everything in this folder.
