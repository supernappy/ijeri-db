# IJERI — a database whose native material is proof

**Renamed December 29, 2026:** this product was formerly
named STRATA. The rename record is in the project's
CLAIMS.md ("Rename — December 29, 2026"). Sealed history
and the custody identity keep the `strata:` prefix
permanently; code identifiers (the `strata` module,
`strata-strict-1` policy) are unchanged. The shadow trial
mentioned under Status was launched under the STRATA name
and completes under IJERI, unchanged.

Every write seals a receipt into a signed hash chain. Reads
can be verified, history can be queried as of any point,
deletion leaves a receipt, and every verdict names the
verification policy it was reached under.

IJERI is not a SQLite/Postgres rival. It is a sealed store
for data that has to be *provable*, not just present — and
its claims sheet is part of the package, because the claims
are fenced on purpose:

**Read [`CLAIMS.md`](CLAIMS.md) before you believe any of
this.** It states what IJERI proves, what it does not
(actual destruction is *not* established; integrity is not
truth; a total rollback is invisible to a local judge), and
the fact that, as of this package, independent checks stand
at **0** — every demonstration so far is the author's own.
This package exists to change that.

## Layout

    src/strata.py         the engine — library and CLI,
                          one file, standard library only
    src/strata_stream.py  the streaming verifier (flat-memory
                          judge for very large stores)
    src/custody.py        the custody provisioning path:
                          user-side key generation and
                          enrollment; registers public
                          material only
    src/verify_store.py   the standalone verifier — judges a
                          store read-only, under policy
                          strata-strict-1, with two
                          independent chain walks and a
                          degenerate-signature scan
    demo/                 a complete synthetic demo store
                          (invented data, throwaway key,
                          labeled as such) and its builder
    trial-kit/            the "try to break it" battery:
                          the degenerate-signature corpus,
                          tamper cases, rollback cases
    evidence/             the battery's results against
                          these exact files, raw output
                          included

## Five minutes

    # Judge the demo store:
    python3 src/verify_store.py demo/demo-store

    # Use the engine:
    python3 - <<'EOF'
    import sys; sys.path.insert(0, "src")
    from strata import Store
    s = Store.create("my-store")
    s.put("rule", "either proof completes it")
    s.put("rule", "either proof completes it, never both")
    print(s.get("rule")["value"])                 # current
    print(s.get_as_of("rule", seq=1)["value"])    # as of seq 1
    print(s.verify()["valid"])                    # True
    s.close()
    EOF

    # Run the attacks:
    cd trial-kit && python3 run_battery.py

## Status

This is a pre-publication package, assembled for review
before any public release. One thing is deliberately
unfinished, and it is named rather than smoothed over:
the production adoption question inside the author's own
fleet (a 30-day shadow trial completing around 20 January
2027) is still open. The license is assigned — see
[`LICENSE`](LICENSE), [`LICENSE-MAP.md`](LICENSE-MAP.md)
and [`LICENSE-VERIFIER.md`](LICENSE-VERIFIER.md). The include/exclude list that produced this package
from the author's project tree is in
[`INCLUDE-EXCLUDE.md`](INCLUDE-EXCLUDE.md).
