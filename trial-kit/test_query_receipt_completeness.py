#!/usr/bin/env python3
"""test_query_receipt_completeness.py — regression tests for
the query-receipt completeness rule (fix F1, 2026-12-26).

The rule: a sealed query receipt is re-judged by recompute at
its original head. The recompute's unretrievable list names
every candidate whose payload can no longer be read. Before
the fix, the judge consulted that list only for the attested
RESULT references — a departed candidate the query had judged
and EXCLUDED was ignored, so the receipt re-judged VALID
("the attestation reproduces exactly") even though whether
the departed candidate would have matched could no longer be
established. The published claim (CLAIMS.md) is that departed
evidence is UNVERIFIABLE — unjudgeable, never "false". The
judge now meets the claim: any unretrievable candidate beyond
the attested results judges the receipt
QUERY_RECEIPT_UNVERIFIABLE, valid=false, with the departed
candidates named in `departed` beside any attested ones.

Cases:

  a  expire the EXCLUDED candidate of a sum query
     -> UNVERIFIABLE, departed names the candidate's seq.
  b  expire the MATCHED candidate (the standing control)
     -> UNVERIFIABLE, departed names the match's seq
        (behavior unchanged by the fix).
  c  zero-match query; expire its only candidate
     -> UNVERIFIABLE, departed names the candidate's seq.
  d  count query with a departed excluded candidate
     -> UNVERIFIABLE, departed names the candidate's seq.
  e  no departure: seal and re-judge immediately
     -> VALID, code None, departed empty (control).
  f  expire a record outside the query's scope entirely
     -> VALID: a non-candidate's departure is not the
        receipt's evidence and must not touch its verdict.

    python3 test_query_receipt_completeness.py

Exit code 0 iff every case behaves as documented. Stores are
built fresh in a temporary directory with throwaway keys;
nothing outside it is written.
"""

import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import strata  # noqa: E402

Store = strata.Store
RESULTS = []

SUM_Q = {"key_prefix": "invoice/",
         "where": [{"field": "status", "op": "eq",
                    "value": "paid"}],
         "aggregate": {"op": "sum", "field": "cents"}}
COUNT_Q = {"key_prefix": "invoice/",
           "where": [{"field": "status", "op": "eq",
                      "value": "paid"}],
           "aggregate": {"op": "count"}}


def case(name, passed, detail=""):
    RESULTS.append((name, bool(passed), detail))
    print("%s %-52s %s" % ("PASS" if passed else "FAIL",
                           name, detail))


def departed_seqs(v):
    return sorted(d["seq"] for d in v["departed"])


def build(path, query, records, expire_key=None):
    """Seal `query` over `records` [(key, dict)], then expire
    one key; return the receipt's re-judged verdict."""
    s = Store.create(path)
    seq_of = {}
    for key, obj in records:
        e = s.put(key, json.dumps(obj))
        seq_of[key] = e["seq"]
    res = s.ask(query, seal=True)
    receipt_seq = res["receipt"]["seq"]
    if expire_key is not None:
        s.expire(key=expire_key)
    v = s.verify_query_receipt(receipt_seq)
    s.close()
    return v, seq_of


def main():
    td = tempfile.mkdtemp(prefix="strata-f1-")
    try:
        pair = [("invoice/1", {"status": "paid", "cents": 500}),
                ("invoice/2", {"status": "open", "cents": 700})]

        # a — the excluded candidate departs (the trial's gap).
        v, seq_of = build(os.path.join(td, "a"), SUM_Q, pair,
                          expire_key="invoice/2")
        case("a expire-excluded -> UNVERIFIABLE",
             v["code"] == "QUERY_RECEIPT_UNVERIFIABLE"
             and v["valid"] is False
             and v["verifiable"] is False
             and departed_seqs(v) == [seq_of["invoice/2"]],
             "code=%s departed=%s" % (v["code"], departed_seqs(v)))

        # b — the matched candidate departs (standing control).
        v, seq_of = build(os.path.join(td, "b"), SUM_Q, pair,
                          expire_key="invoice/1")
        case("b expire-matched -> UNVERIFIABLE (unchanged)",
             v["code"] == "QUERY_RECEIPT_UNVERIFIABLE"
             and v["valid"] is False
             and departed_seqs(v) == [seq_of["invoice/1"]],
             "code=%s departed=%s" % (v["code"], departed_seqs(v)))

        # c — zero-match: the only candidate departs.
        v, seq_of = build(os.path.join(td, "c"), SUM_Q,
                          [("invoice/2",
                            {"status": "open", "cents": 700})],
                          expire_key="invoice/2")
        case("c zero-match expire -> UNVERIFIABLE",
             v["code"] == "QUERY_RECEIPT_UNVERIFIABLE"
             and v["valid"] is False
             and departed_seqs(v) == [seq_of["invoice/2"]],
             "code=%s departed=%s" % (v["code"], departed_seqs(v)))

        # d — count-shaped query, departed excluded candidate.
        v, seq_of = build(os.path.join(td, "d"), COUNT_Q, pair,
                          expire_key="invoice/2")
        case("d count expire-excluded -> UNVERIFIABLE",
             v["code"] == "QUERY_RECEIPT_UNVERIFIABLE"
             and v["valid"] is False
             and departed_seqs(v) == [seq_of["invoice/2"]],
             "code=%s departed=%s" % (v["code"], departed_seqs(v)))

        # e — no departure: the receipt still judges VALID.
        v, seq_of = build(os.path.join(td, "e"), SUM_Q, pair)
        case("e no departure -> VALID",
             v["code"] is None and v["valid"] is True
             and v["verifiable"] is True and v["departed"] == [],
             "code=%s valid=%s" % (v["code"], v["valid"]))

        # f — a record outside the query's scope departs: the
        # receipt's evidence is untouched, verdict stays VALID.
        s = Store.create(os.path.join(td, "f"))
        s.put("invoice/1", json.dumps({"status": "paid",
                                       "cents": 500}))
        s.put("invoice/2", json.dumps({"status": "open",
                                       "cents": 700}))
        s.put("note/1", json.dumps({"text": "not an invoice"}))
        res = s.ask(SUM_Q, seal=True)
        s.expire(key="note/1")
        v = s.verify_query_receipt(res["receipt"]["seq"])
        s.close()
        case("f non-candidate departs -> VALID",
             v["code"] is None and v["valid"] is True
             and v["departed"] == [],
             "code=%s valid=%s" % (v["code"], v["valid"]))
    finally:
        shutil.rmtree(td, ignore_errors=True)

    total = len(RESULTS)
    ok = sum(1 for _, p, _ in RESULTS if p)
    print("  TOTAL  %d/%d" % (ok, total))
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
