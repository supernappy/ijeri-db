# LICENSE MAP — which terms cover which part of this tree

The split mirrors the eri-lang license option (b), selected by the
owner 2026-12-24 for Eri and applied to STRATA 2026-12-26:

- **Apache License 2.0** (`LICENSE` at the tree root) — the
  engine and everything else in this package: the store, the
  streaming verifier, the custody provisioning path, the demo,
  the trial kit, and the documentation.
- **MIT** (`LICENSE-VERIFIER.md`) — the carve-out: the
  standalone verifier `src/verify_store.py`, so independent
  verification of a STRATA store never depends on the STRATA
  engine or on a commercial license.

## Assignment by path

| Path | Terms | Notes |
|---|---|---|
| `src/strata.py` | Apache-2.0 | The engine. |
| `src/strata_stream.py` | Apache-2.0 | The streaming verifier — the second, independent chain walk. |
| `src/custody.py` | Apache-2.0 | The custody provisioning path. Contains no key material. |
| `src/verify_store.py` | **MIT (carve-out)** | The standalone verifier. See `LICENSE-VERIFIER.md`. |
| `demo/` | Apache-2.0 | The synthetic demo store and its builder. The demo store's `identity.json` holds a labeled throwaway key specimen (see `demo/THROWAWAY-KEYS.md`); it is data, not code, and no license in this map grants anything over any other key. |
| `trial-kit/` | Apache-2.0 | The battery: degenerate corpus, containment, tamper, rollback, legitimate chains. |
| `README.md`, `CLAIMS.md`, `INCLUDE-EXCLUDE.md`, `evidence/` | Apache-2.0 | Package documentation and the guard-battery evidence record. |
