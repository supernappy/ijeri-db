#!/usr/bin/env python3
"""verify_store.py — the standalone STRATA store verifier.

Judges a STRATA store directory without opening it for writing,
under verification policy `strata-strict-1` (the policy identifier
is carried on every verdict this tool prints).

    python3 verify_store.py <store-dir> [--pubkey HEX]

What it does:

  1. Runs the engine's own verify (strata.Store.verify) and the
     streaming verifier (strata_stream.verify_streaming) — two
     independent walks of the chain — and reports whether they
     agree. Both judge signatures through the one guarded
     function, strata.ed_checkvalid, whose guard refuses
     degenerate Ed25519 material BY NAME before the verification
     equation is consulted:

       signature_degenerate_all_zero
       signature_degenerate_small_order_pubkey
       signature_degenerate_small_order_r

  2. Scans the store's anchor entries (and the sibling VFC
     witness tip, when present) for degenerate signature
     material and names every case it finds. A store can fail
     the signature check for ordinary reasons (a corrupted
     signature is just invalid); the scan exists so that when
     the failure is the degenerate case — a signature nobody
     made, satisfying the equation because its key or R
     component is a small-order point — the verdict says which
     one it was.

Exit codes: 0 = VALID and both judges agree and no degenerate
material found; 1 = INVALID, refused, judges disagree, or
degenerate material found; 2 = usage error.

This tool judges the store in front of it. It does not judge
completeness against anything outside the store: a store rolled
back together with every witness and anchor held elsewhere is
a shorter honest store to any local judge. See CLAIMS.md for
exactly what a VALID here does and does not establish.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import strata  # noqa: E402
import strata_stream  # noqa: E402


def _degenerate_scan(path, pubkey):
    """Name degenerate signature material in anchors / VFC tip.

    The signer key is resolved from --pubkey when given, else
    from the store's own identity.json public key — and only
    used for an anchor when the anchor's signer string is that
    key's identity string, so a foreign anchor is never judged
    against the wrong key (it is reported as unresolvable)."""
    findings = []
    unresolved = 0
    candidates = []
    if pubkey is not None:
        candidates.append(pubkey)
    ident_path = os.path.join(path, "identity.json")
    if os.path.exists(ident_path):
        try:
            with open(ident_path) as f:
                own = bytes.fromhex(json.load(f)["public"])
            if own not in candidates:
                candidates.append(own)
        except Exception:
            pass

    def judge(sig_hex, signer, where, seq):
        nonlocal unresolved
        if signer is None:
            return
        for pk in candidates:
            if strata.identity_string(pk) == signer:
                try:
                    name = strata.ed_degenerate_signature(
                        bytes.fromhex(sig_hex), pk)
                except Exception:
                    name = None
                if name is not None:
                    findings.append({"where": where, "seq": seq,
                                     "name": name})
                return
        unresolved += 1

    chain_path = os.path.join(path, strata.CHAIN_FILE)
    if os.path.exists(chain_path):
        with open(chain_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if e.get("kind") == "anchor" and e.get("sig"):
                    judge(e["sig"], e.get("signer"), "anchor",
                          e.get("seq"))
    wit_path = path + ".vfcwitness.json"
    if os.path.exists(wit_path):
        try:
            with open(wit_path) as f:
                tip = json.load(f)
            if tip.get("sig"):
                judge(tip["sig"], tip.get("signer"), "vfc_witness_tip",
                      tip.get("vfc_counter"))
        except Exception:
            pass
    return findings, unresolved


def judge_store(path, pubkey=None):
    verdict = {"store": path,
               "verification_policy": strata.VERIFICATION_POLICY}
    # Judge 1: the engine's verify (read-only open; an open-time
    # refusal — e.g. a witnessed rollback — is itself a verdict).
    try:
        store = strata.Store.open(path, writable=False)
        try:
            v = store.verify(pubkey=pubkey)
        finally:
            store.close()
        verdict["engine"] = {
            "valid": v["valid"], "entries": v["entries"],
            "head": v["head"], "signing_mode": v["signing_mode"],
            "signed_through": v["signed_through"],
            "anchors": v["anchors"],
            "errors": [{"seq": e.get("seq"), "code": e.get("code")}
                       for e in v["errors"]],
            "verification_policy": v.get("verification_policy"),
        }
    except strata.Fault as f:
        verdict["engine"] = {"valid": False,
                              "open_refusal": f.code,
                              "message": str(f)}
    except Exception as e:  # a store too damaged to open
        verdict["engine"] = {"valid": False,
                              "open_refusal": type(e).__name__,
                              "message": str(e)[:300]}
    # Judge 2: the streaming verifier (independent chain walk).
    try:
        sv = strata_stream.verify_streaming(path, pubkey=pubkey)
        verdict["streaming"] = {
            "valid": sv["valid"], "entries": sv["entries"],
            "head": sv["head"],
            "errors": [{"seq": e.get("seq"), "code": e.get("code")}
                       for e in sv["errors"]],
        }
    except Exception as e:
        verdict["streaming"] = {"valid": False,
                                "error": type(e).__name__,
                                "message": str(e)[:300]}
    findings, unresolved = _degenerate_scan(path, pubkey)
    verdict["degenerate_findings"] = findings
    if unresolved:
        verdict["degenerate_scan_unresolved_signers"] = unresolved
    eng = verdict["engine"]
    stm = verdict["streaming"]
    verdict["judges_agree"] = (
        eng.get("valid") == stm.get("valid")
        and eng.get("entries") == stm.get("entries")
        and eng.get("head") == stm.get("head"))
    verdict["valid"] = bool(eng.get("valid")) \
        and verdict["judges_agree"] and not findings
    verdict["verdict"] = "VALID" if verdict["valid"] else "INVALID"
    return verdict


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    pubkey = None
    if "--pubkey" in argv:
        pubkey = bytes.fromhex(argv[argv.index("--pubkey") + 1])
    if len(args) != 1:
        print(__doc__)
        return 2
    verdict = judge_store(args[0], pubkey=pubkey)
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict["valid"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
