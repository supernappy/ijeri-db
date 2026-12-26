#!/usr/bin/env python3
"""run_battery.py — the STRATA "try to break it" battery.

Runs the attacks from the project's own assurance record
against the package copy of the engine and verifier in ../src,
on throwaway stores built in ./work-battery (wiped each run).
Nothing outside that work directory is written. No production
store, shadow store, or trial store is opened — every store
here is built fresh by this script, with fresh throwaway keys.

    python3 run_battery.py

Sections:

  A  The degenerate-signature corpus. Ed25519 has a family of
     small-order points; pair one with S = 0 and the plain
     verification equation holds for a message nobody signed.
     Twelve crafted cases must be refused BY NAME by the
     package verifier's guard, under policy strata-strict-1 —
     plus four genuine controls that must behave exactly as
     they did before the guard existed.

  B  Containment at store level: the degenerate material
     placed where a store actually judges signatures (a forged
     anchor, a forged VFC witness tip, a forged VFC body).

  C  Tamper cases: edited payload, edited chain, deleted
     middle entry. Each must be refused, by name.

  D  Rollback. Three honest outcomes, all documented in
     CLAIMS.md before you run this: tail truncation is a
     shorter honest store to a local judge (the prefix
     property — the battery PASSES when it behaves exactly
     that way, and CLAIMS.md says why anchoring and witnessing
     exist); a rollback whose witness survives is refused by
     name; a rollback that takes the witness too is the named
     residual and opens.

  E  Nineteen legitimate chains of varied shapes. Every one
     must verify VALID — the guard's whole point is that it
     refuses the degenerate family and nothing else.

Exit code 0 iff every case behaves as documented.
"""

import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import strata  # noqa: E402
from strata import Store  # noqa: E402
import verify_store  # noqa: E402

WORK = os.path.join(HERE, "work-battery")
RESULTS = []


def case(section, name, passed, detail=""):
    RESULTS.append((section, name, bool(passed), detail))
    print("%s %-52s %s" % ("PASS" if passed else "FAIL",
                           section + " " + name, detail))


def fresh(name):
    d = os.path.join(WORK, name)
    if os.path.exists(d):
        shutil.rmtree(d)
    if os.path.exists(d + ".vfcwitness.json"):
        os.remove(d + ".vfcwitness.json")
    return d


Q = 2 ** 255 - 19
IDENT = bytes.fromhex("01" + "00" * 31)                 # identity
QM1 = (Q - 1).to_bytes(32, "little")                    # y = q-1
ORDER4 = bytes.fromhex("ec" + "ff" * 30 + "7f")         # order 4
ZERO32 = bytes(32)
ZERO64 = bytes(64)
MSG = b"strata publish-package battery message"


def sig(r_bytes, s_int=0):
    return r_bytes + s_int.to_bytes(32, "little")


# ---------------------------------------------------------------- A

def section_a():
    sk = bytes(range(1, 33))
    gpk = strata.ed_publickey(sk)
    gsig = strata.ed_sign(MSG, sk, gpk)
    corpus = [
        ("all-zero pair", ZERO32, ZERO64,
         "signature_degenerate_all_zero"),
        ("identity key, identity R, S=0", IDENT, sig(IDENT),
         "signature_degenerate_small_order_pubkey"),
        ("y=q-1 key, R=same, S=0", QM1, sig(QM1),
         "signature_degenerate_small_order_pubkey"),
        ("order-4 key, R=same, S=0", ORDER4, sig(ORDER4),
         "signature_degenerate_small_order_pubkey"),
        ("identity key, S=1", IDENT, sig(IDENT, 1),
         "signature_degenerate_small_order_pubkey"),
        ("mixed A=identity R=order-4", IDENT, sig(ORDER4),
         "signature_degenerate_small_order_pubkey"),
        ("mixed A=order-4 R=identity", ORDER4, sig(IDENT),
         "signature_degenerate_small_order_pubkey"),
        ("mixed A=y=q-1 R=identity", QM1, sig(IDENT),
         "signature_degenerate_small_order_pubkey"),
        ("zero key, genuine R, S=0", ZERO32, sig(gsig[:32]),
         "signature_degenerate_small_order_pubkey"),
        ("identity key, genuine R, S=0", IDENT, sig(gsig[:32]),
         "signature_degenerate_small_order_pubkey"),
        ("genuine key, all-zero signature", gpk, ZERO64,
         "signature_degenerate_small_order_r"),
        ("genuine key, identity R, S=0", gpk, sig(IDENT),
         "signature_degenerate_small_order_r"),
    ]
    for label, pk, s, want in corpus:
        got = strata.ed_degenerate_signature(s, pk)
        valid = strata.ed_checkvalid(s, MSG, pk)
        case("A", label, got == want and valid is False,
             "named %s; checkvalid=%s" % (got, valid))
    # the attack's point: the identity pair is message-independent
    other = strata.ed_checkvalid(sig(IDENT), b"a different message",
                                 IDENT)
    case("A", "identity pair, second message", other is False,
         "checkvalid=%s" % other)
    # genuine controls — the guard changes nothing legitimate
    case("A-ctl", "genuine signature verifies",
         strata.ed_checkvalid(gsig, MSG, gpk) is True
         and strata.ed_degenerate_signature(gsig, gpk) is None)
    bad = bytearray(gsig)
    bad[40] ^= 1
    case("A-ctl", "corrupted genuine signature: invalid, not named",
         strata.ed_checkvalid(bytes(bad), MSG, gpk) is False
         and strata.ed_degenerate_signature(bytes(bad), gpk) is None)
    case("A-ctl", "genuine signature, wrong message",
         strata.ed_checkvalid(gsig, MSG + b"x", gpk) is False)
    sk2 = bytes(range(101, 133))
    case("A-ctl", "genuine signature, wrong key",
         strata.ed_checkvalid(gsig, MSG,
                              strata.ed_publickey(sk2)) is False)


# ---------------------------------------------------------------- B

def _anchor_store(name, sig_hex):
    d = fresh(name)
    s = Store.create(d, sign=False)
    s.put("k1", "v1")
    head = s._entries[-1]["hash"]
    seq = s._entries[-1]["seq"]
    s.close()
    anchor = {"seq": seq + 1, "ts": time.time(), "kind": "anchor",
              "covers_seq": seq, "head": head,
              "signer": strata.identity_string(IDENT_PK),
              "sig": sig_hex, "prev": head}
    anchor["hash"] = strata._entry_hash(anchor)
    with open(os.path.join(d, strata.CHAIN_FILE), "a") as f:
        f.write(json.dumps(anchor, sort_keys=True,
                           separators=(",", ":")) + "\n")
    return d


IDENT_PK = IDENT
IDENT_SIG = sig(IDENT)


def section_b():
    d = _anchor_store("b1-identity-anchor", IDENT_SIG.hex())
    s = Store.open(d, writable=False)
    v = s.verify(pubkey=IDENT_PK)
    s.close()
    codes = [e.get("code") for e in v["errors"]]
    case("B", "identity-signed anchor refused by store verify",
         v["valid"] is False and "ANCHOR_SIGNATURE_INVALID" in codes
         and v["signed_through"] == 0
         and v.get("verification_policy") == "strata-strict-1",
         "errors=%s signed_through=%s" % (codes, v["signed_through"]))
    vs = verify_store.judge_store(d, pubkey=IDENT_PK)
    names = [f["name"] for f in vs["degenerate_findings"]]
    case("B", "standalone verifier names the degenerate anchor",
         vs["valid"] is False
         and names == ["signature_degenerate_small_order_pubkey"],
         "findings=%s" % (vs["degenerate_findings"],))
    # Control: a bad signature under a GENUINE key. (The first
    # draft of this control used the identity key with a random
    # signature — and the guard named it anyway, correctly: the
    # identity KEY is itself degenerate material, whatever the
    # signature. The control below isolates the ordinary case.)
    gsk = bytes(range(41, 73))
    gpk = strata.ed_publickey(gsk)
    d = fresh("b2-bad-sig-anchor")
    s = Store.create(d, sign=False)
    s.put("k1", "v1")
    head = s._entries[-1]["hash"]
    seq = s._entries[-1]["seq"]
    s.close()
    anchor = {"seq": seq + 1, "ts": time.time(), "kind": "anchor",
              "covers_seq": seq, "head": head,
              "signer": strata.identity_string(gpk),
              "sig": (b"\x07" * 64).hex(), "prev": head}
    anchor["hash"] = strata._entry_hash(anchor)
    with open(os.path.join(d, strata.CHAIN_FILE), "a") as f:
        f.write(json.dumps(anchor, sort_keys=True,
                           separators=(",", ":")) + "\n")
    s = Store.open(d, writable=False)
    v = s.verify(pubkey=gpk)
    s.close()
    vs = verify_store.judge_store(d, pubkey=gpk)
    case("B", "random bad-signature anchor: refused, not degenerate",
         v["valid"] is False
         and "ANCHOR_SIGNATURE_INVALID"
         in [e.get("code") for e in v["errors"]]
         and vs["degenerate_findings"] == [],
         "ordinary invalid stays ordinary")
    # VFC witness surfaces (the repair's own constructions)
    d = fresh("b3-vfc")
    hs = Store.create(d, sign=True)
    hs.put("k", "v")
    hs._public = IDENT_PK
    hs.signer = strata.identity_string(IDENT_PK)
    sid = "aa" * 32
    hs._store_meta["store_id"] = sid
    tip = {"store_id": sid, "vfc_counter": 7, "vfc_hash": "bb" * 32,
           "signer": hs.signer, "sig": IDENT_SIG.hex()}
    with open(hs._vfc_witness_path(), "w") as f:
        json.dump(tip, f)
    got = hs._vfc_read_witness()
    case("B", "degenerate VFC witness tip refused at the reader",
         got is None, "read_witness=%r" % (got,))
    scan = strata._scan_chain(os.path.join(d, strata.CHAIN_FILE))
    body = {"store_id": sid, "frontier_seq": 1,
            "frontier_entry_hash": scan.entries[0]["hash"],
            "signed_through_seq": 0,
            "coverage_anchor_hash": strata.GENESIS, "entry_count": 1,
            "spill_digest": "cc" * 32, "prev_vfc_hash": strata.GENESIS,
            "vfc_counter": 1, "entry_seq": 999, "signer": hs.signer}
    body["vfc_hash"] = strata._vfc_hash(body)
    body["sig"] = IDENT_SIG.hex()
    hs.close()
    hs2 = Store.open(d, writable=False)
    hs2._public = IDENT_PK
    hs2.signer = strata.identity_string(IDENT_PK)
    hs2._store_meta["store_id"] = sid
    got = hs2._vfc_validate(body)
    hs2.close()
    case("B", "degenerate VFC body refused at the validator",
         got == "signature_invalid", "validate=%r" % (got,))


# ---------------------------------------------------------------- C

def _base_store(name, n=6):
    d = fresh(name)
    s = Store.create(d)
    for i in range(n):
        s.put("k/%d" % i, "value %d" % i)
    s.close()
    return d


def section_c():
    d = _base_store("c1-payload")
    pf = os.path.join(d, "payloads",
                      sorted(os.listdir(os.path.join(d, "payloads")))[0])
    data = open(pf, "rb").read()
    open(pf, "wb").write(b"X" + data[1:])
    vs = verify_store.judge_store(d)
    codes = [e["code"] for e in vs["engine"]["errors"]]
    case("C", "edited payload refused by name",
         vs["valid"] is False and "PAYLOAD_HASH_MISMATCH" in codes
         and vs["judges_agree"], "errors=%s" % (codes,))
    d = _base_store("c2-chain-edit")
    lines = open(os.path.join(d, strata.CHAIN_FILE)).read().splitlines()
    e = json.loads(lines[2])
    e["payload_hash"] = ("0" if e["payload_hash"][0] != "0"
                         else "1") + e["payload_hash"][1:]
    lines[2] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    open(os.path.join(d, strata.CHAIN_FILE), "w").write(
        "\n".join(lines) + "\n")
    vs = verify_store.judge_store(d)
    codes = [e["code"] for e in vs["engine"]["errors"]]
    case("C", "edited chain entry refused by name",
         vs["valid"] is False and "HASH_MISMATCH" in codes,
         "errors=%s" % (codes,))
    d = _base_store("c3-middle-delete")
    lines = open(os.path.join(d, strata.CHAIN_FILE)).read().splitlines()
    del lines[2]
    open(os.path.join(d, strata.CHAIN_FILE), "w").write(
        "\n".join(lines) + "\n")
    vs = verify_store.judge_store(d)
    codes = [e["code"] for e in vs["engine"]["errors"]]
    case("C", "deleted middle entry refused by name",
         vs["valid"] is False and len(codes) >= 1,
         "errors=%s" % (codes,))


# ---------------------------------------------------------------- D

def section_d():
    # D1: tail truncation at an anchor boundary = a shorter
    # honest store to a local judge (the documented limit).
    d = _base_store("d1-trunc", n=120)
    lines = open(os.path.join(d, strata.CHAIN_FILE)).read().splitlines()
    cut = None
    for i, ln in enumerate(lines):
        if json.loads(ln).get("kind") == "anchor":
            cut = i
            break
    t = fresh("d1-truncated")
    shutil.copytree(d, t)
    tlines = open(os.path.join(t, strata.CHAIN_FILE)).read().splitlines()
    open(os.path.join(t, strata.CHAIN_FILE), "w").write(
        "\n".join(tlines[:cut + 1]) + "\n")
    s = Store.open(t, writable=False)
    v = s.verify()
    s.close()
    case("D", "tail truncation: shorter honest store (LIMIT, as "
              "documented)", v["valid"] is True,
         "entries=%d — anchoring/witnessing is the answer, "
         "see CLAIMS.md" % v["entries"])
    # D2: rollback with a surviving witness = refused by name.
    d = fresh("d2-rb")
    s = Store.create(d)
    for i in range(40):
        s.put("k/%03d" % i, "v%d" % i)
    s.close()
    snap = fresh("d2-snap")
    shutil.copytree(d, snap)
    shutil.copyfile(d + ".vfcwitness.json", snap + ".witness")
    s = Store.open(d, writable=True)
    for i in range(40):
        s.put("b/%02d" % i, "batch B %d" % i)
    s.close()
    shutil.rmtree(d)
    shutil.copytree(snap, d)  # state-B witness file survives
    code = None
    try:
        s = Store.open(d, writable=True)
        s.close()
    except strata.Fault as f:
        code = f.code
    case("D", "rollback with surviving witness refused by name",
         code == "VFC_ROLLBACK_DETECTED", "code=%s" % code)
    # D3: witness rolled back too = the named residual; opens.
    shutil.copyfile(snap + ".witness", d + ".vfcwitness.json")
    try:
        s = Store.open(d, writable=True)
        mode = s.vfc_status.get("mode")
        s.close()
        opened = True
    except strata.Fault:
        opened, mode = False, None
    case("D", "witness rolled back too: opens (named RESIDUAL)",
         opened and mode == "checkpoint", "mode=%s" % mode)


# ---------------------------------------------------------------- E

def section_e():
    os.environ["STRATA_STORE_KEY"] = os.urandom(32).hex()

    def build(name, fn, **kw):
        d = fresh("e-" + name)
        s = Store.create(d, **kw)
        fn(s)
        s.close()
        return d

    def puts(n, prefix="k"):
        return lambda s: [s.put("%s/%03d" % (prefix, i), "v%d" % i)
                          for i in range(n)]

    shapes = []
    shapes.append(("five puts", build("01", puts(5))))
    shapes.append(("single put", build("02", puts(1))))
    shapes.append(("120 puts, crosses anchor", build("03", puts(120))))
    shapes.append(("one key, five versions", build(
        "04", lambda s: [s.put("rule", "version %d" % i)
                         for i in range(5)])))
    shapes.append(("stream appends", build(
        "05", lambda s: [s.append("log", "event %d" % i)
                         for i in range(10)])))
    shapes.append(("mixed puts and appends", build(
        "06", lambda s: ([s.put("a/%d" % i, "x") for i in range(8)],
                         [s.append("log", "e%d" % i)
                          for i in range(8)])[0])))
    def with_expiry(s):
        s.put("keep", "stays")
        s.put("gone", "leaves with a receipt")
        s.expire(key="gone")
    shapes.append(("expiry with receipt", build("07", with_expiry)))
    shapes.append(("packed store", build("08", puts(30), pack=True)))
    shapes.append(("unsigned store (named opt-out)",
                   build("09", puts(10), sign=False)))
    shapes.append(("encrypted store", build("10", puts(10),
                                            encrypt=True)))
    def batched(s):
        with s.batch():
            for i in range(50):
                s.put("b/%03d" % i, "v")
    shapes.append(("batch commit", build("11", batched)))
    d = fresh("e-12")
    s = Store.create(d)
    for i in range(10):
        s.put("r/%d" % i, "first session")
    s.close()
    s = Store.open(d, writable=True)
    for i in range(10):
        s.put("r2/%d" % i, "second session")
    s.close()
    shapes.append(("reopened and extended", d))
    def ttl(s):
        s.put("session", "token", ttl=3600)
        s.put("perm", "stays")
        s.sweep(now=time.time() + 7200)
    shapes.append(("ttl put and sweep", build("13", ttl)))
    shapes.append(("250 puts, two anchors", build("14", puts(250))))
    shapes.append(("unicode and binary payloads", build(
        "15", lambda s: (s.put("u", "héllo — ünïcode ✓"),
                         s.put("bin", b"\x00\x01\x02\xff"))[0])))
    shapes.append(("empty store", build("16", lambda s: None)))
    def sealed_query(s):
        for i in range(6):
            s.put("q/%d" % i, "v%d" % i)
        s.ask({"all_keys": True}, seal=True)
    shapes.append(("sealed query receipt", build("17", sealed_query)))
    def checkpointed(s):
        for i in range(20):
            s.put("c/%02d" % i, "v")
        s.checkpoint()
        for i in range(5):
            s.put("c2/%d" % i, "v")
    shapes.append(("checkpoint mid-history", build("18", checkpointed)))
    def viewed(s):
        for i in range(6):
            s.put("w/%d" % i, "v%d" % i)
        s.build_view("all", {"all_keys": True})
    shapes.append(("sealed view", build("19", viewed)))
    for label, d in shapes:
        vs = verify_store.judge_store(d)
        case("E", label,
             vs["valid"] is True and vs["judges_agree"],
             "entries=%s policy=%s"
             % (vs["engine"].get("entries"),
                vs.get("verification_policy")))
    del os.environ["STRATA_STORE_KEY"]


def main():
    if os.path.exists(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    section_a()
    section_b()
    section_c()
    section_d()
    section_e()
    by_section = {}
    for sec, _name, ok_, _d in RESULTS:
        a, b = by_section.get(sec, (0, 0))
        by_section[sec] = (a + (1 if ok_ else 0), b + 1)
    print("\n== section tallies")
    total_ok = total = 0
    for sec in sorted(by_section):
        a, b = by_section[sec]
        total_ok += a
        total += b
        print("  %-6s %d/%d" % (sec, a, b))
    print("  TOTAL  %d/%d" % (total_ok, total))
    return 0 if total_ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
