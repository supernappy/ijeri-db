# Include / exclude list — the STRATA publish package

Prepared 2026-12-26, before any push, under the standing
rule: the owner sees this list before anything publishes.
The package was assembled at `publish-package/` inside the
project tree; paths below are the package's own. Nothing
has been pushed anywhere.

## INCLUDE — what is in the package, and why

| Path | What it is |
|---|---|
| `README.md` | Package front door (written for this package). |
| `CLAIMS.md` | The honest claims sheet — proves / does-not-prove, the one-operator limit stated as INDEPENDENT 0 / SAME-OPERATOR 9. |
| `INCLUDE-EXCLUDE.md` | This list. |
| `src/strata.py` | The engine (v12 lineage: verify-before-write guard, P3 anchoring, VFC with local + remote witness support, deep-prefix audit policy). Carries the degenerate-signature guard under policy `strata-strict-1`. Differs from the dev-tree file in exactly four comment/docstring hunks where host nicknames were scrubbed (diff recorded during assembly; no code line differs). |
| `src/strata_stream.py` | The streaming verifier — the second, independent chain walk. Byte-identical to the dev tree. |
| `src/custody.py` | The custody provisioning path (user-side keygen/enroll, operator-side register of public material only). Contains no key material. Byte-identical to the dev tree. |
| `src/verify_store.py` | The standalone verifier — written for this package. Read-only judging, two chain walks, degenerate-signature scan naming findings. |
| `demo/build_demo.py` | Builds the synthetic demo store with a fresh throwaway key. |
| `demo/demo-store/` + `demo/demo-store.vfcwitness.json` | The prebuilt specimen: invented "Harbor Tool Library" data only, 133 entries, 2 anchors. Its `identity.json` contains the demo's throwaway secret — included deliberately, labeled in `demo/THROWAWAY-KEYS.md`. |
| `demo/README.md`, `demo/THROWAWAY-KEYS.md` | Demo guide and the throwaway-key label. |
| `trial-kit/run_battery.py` | The battery: degenerate corpus, containment, tamper, rollback, 19 legitimate chains. Builds only throwaway stores, in its own work dir. |
| `trial-kit/README.md` | What to run; what each refusal should say; the two documented confessions (D1, D3). |
| `evidence/GUARD-BATTERY-RESULTS.md` | The battery's results against the package copy (47/47), with the one construction note kept on record. |
| `evidence/guard-battery-raw.txt` | The final run's raw output. |

## EXCLUDE — everything else, by class, with reasons

- **All internal reports and papers** in the project tree
  (ADOPTION-REPORT, CUSTODY-VFC-REPORT,
  POLICY-IMPLEMENTATION-REPORT, WITNESS-PLACEMENT-REPORT,
  DEEP-PREFIX-POLICY-PAPER, VERIFICATION-BOUNDARIES,
  VBD-001-REVIEW, VBD-PROFILE-0.2-DRAFT,
  VBD-IMPLEMENTATION-REPORT, SCALE-PROOF-2026-12-23,
  STREAMING-VERIFICATION-2026-12-23,
  ENCRYPTION-REVIEW-2026-12-23, STRATA-IMPROVEMENTS-2,
  STRATA-QUERY-GAPS, STRATA-SQL-DOOR, JANUARY-PROGRAM,
  JANUARY-PROGRAM-CHARTER, IMPROVEMENTS-QUEUE, V3-QUEUE).
  Working records, not product documentation; several carry
  internal program detail. **DESIGN.md is excluded
  specifically**: it is the deep spec but it also contains
  production deployment narrative — host names, live signer
  identities, fleet details. A scrubbed spec edition is a
  future, separate decision.
- **The project's own README.md** — superseded by the
  package README (it links the excluded DESIGN.md).
- **`proofs/`** — the internal proof suites and every
  `work-*` / `strata-bench*` scratch directory under it.
- **`trial/`** — the frozen 30-day shadow-trial machinery
  and its service/timer units. The trial store itself is
  not in the project tree; it was not opened for this
  package and is not in it.
- **`custody/registry.json`** — the production custody
  registry. It holds public material only, but it is
  production configuration, including the enrolled
  production identity; production configuration stays out
  by default.
- **All key material, everywhere.** The production custody
  key was not read, copied, or moved for this package and
  appears in nothing here. The only secret in the package
  is the demo's labeled throwaway.
- **`bindings/`** — the Eri and Soma client bindings and
  the witness service. The bindings are other projects'
  surfaces (they publish, if ever, with those projects);
  the witness service is the operator's deployed service
  code — deployment machinery, and its production
  configuration (hosts, ports, books) stays out.
- **`strata_memory.py`** — the memory-lane adapter; a
  lane-specific surface, not the engine.
- **`memory-proof/`, `memory-trial-002/`,
  `january-program/`, `vbd-001/`, `vbd-implementation/`,
  `independent-assessment-001/`** — program records and
  evidence trees for gated programs. STRATA Assessment 001
  in particular keeps its own gate: its publish-the-report
  decision is not made, and this package is not that
  publication.
- **`examples/tour.py`** — superseded by the package demo.
- **`strata.py.pre-v12-20261225`, `bindings/*.pre-*`,
  all `__pycache__/`** — backups and build residue.
- **Everything under the Eri tree**
  (`~/workspace/projects/ola-lang/`), including the
  cryptographic-assurance record this package's guard
  evidence cites. The citation stands as text; that record
  publishes, if ever, under Eri's own gates.
- **Production itself** — the deployed services, shadow
  stores, anchor registry, and witness books on the
  author's machines. None of it is in the project tree's
  publish path, none was touched for this package, and the
  deployed verifier there still predates the guard (its
  adoption is the standing January deployment decision).

## Open items that are the owner's, not the package's

1. **License** — none assigned yet. The package carries no
   LICENSE file until the owner picks one.
2. **Repository home and name** — not chosen in this pass.
3. **DESIGN.md** — a scrubbed public spec edition, if
   wanted, is a separate pass.
