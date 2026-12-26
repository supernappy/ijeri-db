# Guard battery — results against the package copy

**Run:** 2026-12-26, against the exact files in this package
(`publish-package/src/`), by `trial-kit/run_battery.py`.
Raw output: `guard-battery-raw.txt` (the final, complete run).
Exit code 0.

## Tallies (actuals)

| Section | Result | What it shows |
|---|---|---|
| A — degenerate corpus | **13/13 refused by name** | 12 crafted small-order cases each named exactly (`signature_degenerate_all_zero` ×1, `signature_degenerate_small_order_pubkey` ×9, `signature_degenerate_small_order_r` ×2) and refused by `ed_checkvalid`; the 13th case is the identity pair against a second message — refused, i.e. the message-independence that makes the attack dangerous is closed. |
| A-ctl — genuine controls | **4/4** | A genuine signature verifies and is named nothing; a corrupted genuine signature is invalid and *not* named degenerate; wrong message and wrong key refuse. The guard refuses the degenerate family and nothing else. |
| B — store-level containment | **5/5** | Identity-signed anchor: `Store.verify` → invalid, `ANCHOR_SIGNATURE_INVALID`, `signed_through=0`, verdict carries `verification_policy: strata-strict-1`; the standalone verifier names the anchor's material `signature_degenerate_small_order_pubkey`. Degenerate VFC witness tip refused at the reader (returns None); degenerate VFC body refused at the validator (`signature_invalid`). Control: random bad signature under a genuine key → `ANCHOR_SIGNATURE_INVALID`, no degenerate finding. |
| C — tamper | **3/3** | Edited payload → `PAYLOAD_HASH_MISMATCH`; edited chain entry → `HASH_MISMATCH`; deleted middle entry → `SEQ_MISMATCH`. Both judges agree in each case. |
| D — rollback | **3/3, as documented** | Tail truncation → plain verify VALID on the shorter store (the documented prefix-property limit, 102 entries); rollback with surviving witness → open refused, `VFC_ROLLBACK_DETECTED`; store + witness rolled back together → opens (the documented residual). |
| E — legitimate chains | **19/19 VALID** | Nineteen stores of varied shapes (single put to 250 puts, packed, encrypted, unsigned opt-out, batch, expiry, sealed query receipt, sealed view, checkpoint, reopened-and-extended, unicode/binary payloads, empty store) — every verdict VALID, both judges agreeing, every verdict carrying `verification_policy: strata-strict-1`. |

**Total: 47/47.**

## Relation to the cryptographic repair's demonstrated shape

The repair program (CRYPTOGRAPHIC ASSURANCE 001 repair,
2026-12-25/26) demonstrated, against the dev tree: Eri-side
containment 13/13, degenerate corpus 12/12 refused by name,
legitimate chains 19/19 VALID. This battery is the STRATA-side
equivalent, re-run against the package copy rather than the
dev tree: corpus 12/12 named + message-independence 1/1
(section A, 13/13), containment at every store-level surface
the package exposes (section B, 5/5), legitimate chains
19/19 (section E). Same shape, same outcome, different tree —
the shipped copy, not the workshop copy.

## One construction note, kept on the record

The first run of this battery scored 46/47: the section-B
control ("random bad signature, expect no degenerate
finding") was initially built under the *identity* key — and
the guard named it `signature_degenerate_small_order_pubkey`
anyway. That is the guard being right and the control being
wrong: the identity key is itself degenerate material,
whatever the signature. The control was rebuilt under a
genuine key (where it passes, above) and the battery's source
keeps a comment saying so. The first run's raw output was
overwritten by the final run, per the battery's own
wipe-each-run design; this note is the record of it.
