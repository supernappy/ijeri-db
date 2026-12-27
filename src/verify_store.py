#!/usr/bin/env python3
"""verify_store.py — the standalone STRATA store verifier.

Judges a STRATA store directory without opening it for writing,
under verification policy `strata-strict-1` (the policy identifier
is carried on every verdict this tool prints).

    python3 verify_store.py <store-dir> [--pubkey HEX]
                            [--witness PATH]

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


def judge_store(path, pubkey=None, witness=None):
    verdict = {"store": path,
               "verification_policy": strata.VERIFICATION_POLICY}
    # Judge 1: the engine's verify (read-only open; an open-time
    # refusal — e.g. a witnessed rollback — is itself a verdict).
    try:
        store = strata.Store.open(path, writable=False)
        try:
            v = store.verify(pubkey=pubkey, witness_path=witness)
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
            "encrypted": v.get("encrypted"),
            "content_checked": v.get("content_checked"),
            "vfc_witness": v.get("vfc_witness"),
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
        sv = strata_stream.verify_streaming(
            path, pubkey=pubkey, witness_path=witness)
        verdict["streaming"] = {
            "valid": sv["valid"], "entries": sv["entries"],
            "head": sv["head"],
            "errors": [{"seq": e.get("seq"), "code": e.get("code")}
                       for e in sv["errors"]],
            "encrypted": sv.get("encrypted"),
            "content_checked": sv.get("content_checked"),
            "vfc_witness": sv.get("vfc_witness"),
        }
    except Exception as e:
        verdict["streaming"] = {"valid": False,
                                "error": type(e).__name__,
                                "message": str(e)[:300]}
    findings, unresolved = _degenerate_scan(path, pubkey)
    verdict["degenerate_findings"] = findings
    if unresolved:
        verdict["degenerate_scan_unresolved_signers"] = unresolved
    # Verification scope, carried on every verdict: whether
    # the store is encrypted, and whether payload contents
    # were actually checked. Both walks report both fields;
    # the scope block states them once, from the engine walk
    # when it produced a verdict and the streaming walk
    # otherwise, so a reader never has to guess how far a
    # VALID reaches.
    eng = verdict["engine"]
    stm = verdict["streaming"]
    encrypted = eng.get("encrypted")
    if encrypted is None:
        encrypted = stm.get("encrypted")
    content_checked = eng.get("content_checked")
    if content_checked is None:
        content_checked = stm.get("content_checked")
    verdict["scope"] = {"encrypted": encrypted,
                        "content_checked": content_checked}
    if content_checked is False:
        verdict["scope_warning"] = (
            "content was not checked: this store is encrypted "
            "and no key was supplied, so payload contents were "
            "not read; this verdict covers the available "
            "evidence only — chain integrity, signatures and "
            "hashes of record — not what the payloads say")
    verdict["judges_agree"] = (
        eng.get("valid") == stm.get("valid")
        and eng.get("entries") == stm.get("entries")
        and eng.get("head") == stm.get("head"))
    verdict["valid"] = bool(eng.get("valid")) \
        and verdict["judges_agree"] and not findings
    verdict["verdict"] = "VALID" if verdict["valid"] else "INVALID"
    # REPAIR-WITNESS-001: the frontier cross-check's combined
    # grade. Both walks performed it (strata.judge_witness) and
    # carried the same block; the combined verdict states the
    # charter's grade for the situation, verbatim, and the
    # internal verdicts stay in their own blocks above, never
    # merged into the witness grade.
    wit = eng.get("vfc_witness") or stm.get("vfc_witness")
    verdict["vfc_witness"] = wit
    if wit:
        verdict["internal_valid"] = verdict["valid"]
        if wit["status"] == "mismatch":
            verdict["valid"] = False
            verdict["verdict"] = strata.WITNESS_GRADE_MISMATCH
        elif wit["status"] == "invalid":
            verdict["valid"] = False
            verdict["verdict"] = "INVALID"
        elif wit["status"] == "unavailable":
            verdict["valid"] = False
            verdict["verdict"] = strata.WITNESS_GRADE_UNAVAILABLE
        elif wit["status"] == "absent" and verdict["valid"]:
            verdict["verdict"] = strata.WITNESS_GRADE_SCOPED
        elif wit["status"] == "pass" and wit.get("stale") \
                and verdict["valid"]:
            verdict["verdict"] = strata.WITNESS_GRADE_SCOPED
    return verdict


def main(argv):
    args = []
    pubkey = None
    witness = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--pubkey":
            if i + 1 >= len(argv):
                print("verify_store: BAD_PUBKEY — --pubkey "
                      "needs a hex value after it",
                      file=sys.stderr)
                return 2
            try:
                pubkey = bytes.fromhex(argv[i + 1])
            except ValueError:
                print("verify_store: BAD_PUBKEY — %r is not "
                      "valid hexadecimal" % argv[i + 1],
                      file=sys.stderr)
                return 2
            if len(pubkey) != 32:
                print("verify_store: BAD_PUBKEY — an Ed25519 "
                      "public key is 32 bytes, got %d"
                      % len(pubkey), file=sys.stderr)
                return 2
            i += 2
        elif a == "--witness":
            if i + 1 >= len(argv):
                print("verify_store: BAD_WITNESS — --witness "
                      "needs a path after it", file=sys.stderr)
                return 2
            witness = argv[i + 1]
            i += 2
        elif a.startswith("--"):
            print("verify_store: unknown option %s" % a,
                  file=sys.stderr)
            print(__doc__)
            return 2
        else:
            args.append(a)
            i += 1
    if len(args) != 1:
        print(__doc__)
        return 2
    verdict = judge_store(args[0], pubkey=pubkey,
                          witness=witness)
    print(json.dumps(verdict, indent=2, sort_keys=True))
    if verdict.get("scope_warning"):
        print("verify_store: scope warning — "
              + verdict["scope_warning"], file=sys.stderr)
    return 0 if verdict["valid"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
