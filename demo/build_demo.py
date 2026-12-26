#!/usr/bin/env python3
"""build_demo.py — build the synthetic STRATA demo store.

    python3 build_demo.py [target-dir]     (default: ./demo-store)

Every record in the demo store is invented for this package: a
fictional community tool library ("Harbor Tool Library") that
never existed, lending tools that were never lent, under rules
nobody operates. No production data, no shadow data, no real
person, shop, or transaction appears in it.

The store is created with a FRESH throwaway Ed25519 identity
generated at build time. That key protects nothing, signs
nothing outside this demo, and is shipped with the store on
purpose so you can extend the demo yourself. It is not, and
must never be confused with, any production key — production
custody material is not in this package and never travels
with it. See THROWAWAY-KEYS.md beside this script.

The build crosses a signature-anchor boundary on purpose
(anchors seal every 100 entries), shows a rule revised over
time (history + as-of reads), a loan stream, and one provably
expired record (a retired tool, deleted with its receipt).
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "src"))

from strata import Store  # noqa: E402

TOOLS = [
    ("claw hammer", "hand tools"), ("step ladder, 6 ft", "access"),
    ("cordless drill", "power tools"), ("orbital sander", "power tools"),
    ("wheelbarrow", "garden"), ("hedge trimmer", "garden"),
    ("pressure washer", "outdoor power"), ("tile cutter", "tiling"),
    ("stud finder", "measuring"), ("laser level", "measuring"),
    ("pipe wrench, 14 in", "plumbing"), ("drain auger", "plumbing"),
    ("soldering iron", "electrical"), ("multimeter", "electrical"),
    ("circular saw", "power tools"), ("jigsaw", "power tools"),
    ("angle grinder", "power tools"), ("router", "power tools"),
    ("workbench, portable", "workshop"), ("bench vise", "workshop"),
]


def build(path):
    s = Store.create(path)
    # Inventory: 6 records per tool x 20 tools = 120 puts,
    # crossing the 100-entry anchor boundary.
    for i, (name, dept) in enumerate(TOOLS):
        base = "tool:%03d" % i
        s.put(base + ":name", name)
        s.put(base + ":department", dept)
        s.put(base + ":status", "available")
        s.put(base + ":acquired", "2026-01-%02d" % (i % 28 + 1))
        s.put(base + ":loan_days_max", "7")
        s.put(base + ":deposit", "25.00")
    # A rule, revised — history keeps both versions.
    s.put("rule:loan-period", "standard loans run 7 days")
    s.put("rule:loan-period",
          "standard loans run 7 days; renewals add 3, once")
    s.put("rule:deposits", "deposits are fictional and refundable "
                           "in fictional currency")
    # A loan stream (append-only).
    for borrower, tool, day in [
            ("member-004", "tool:002", "2026-02-03"),
            ("member-011", "tool:006", "2026-02-04"),
            ("member-004", "tool:014", "2026-02-09"),
            ("member-019", "tool:002", "2026-02-11")]:
        s.append("loans:log", json.dumps(
            {"borrower": borrower, "tool": tool, "out": day},
            sort_keys=True))
    # One provable deletion: a retired tool leaves with a receipt.
    s.put("tool:retired:001", "rotary phone book (retired)")
    receipt = s.expire(key="tool:retired:001")
    v = s.verify()
    s.close()
    return v, receipt


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "demo-store")
    if os.path.exists(os.path.join(target, "chain.jsonl")):
        print("demo store already exists at %s — remove it first "
              "if you want a fresh one" % target)
        return 1
    v, receipt = build(target)
    print("demo store built at %s" % target)
    print("verify: valid=%s entries=%d signed_through=%d policy=%s"
          % (v["valid"], v["entries"], v["signed_through"],
             v.get("verification_policy")))
    print("expiry receipt: seq %d attests hash %s…"
          % (receipt["seq"], receipt["target_hash"][:16]))
    return 0 if v["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
