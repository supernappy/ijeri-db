#!/usr/bin/env python3
"""User-key custody provisioning for STRATA's memory lane.

Trial 002 established the production rule mechanically: a
provenance label inside a sealed record is a DECLARATION of
origin; origin judges ESTABLISHED only when the origin's own
key signs. The trial assumed the user's key existed. This
module is the provisioning path that assumption was missing —
and its custody boundary is the design, stated plainly:

    The user's secret key is generated and held ONLY where the
    user runs the keygen. It is written to exactly one file
    (mode 0600) on the user's own machine and never travels.
    What travels — to the operator, to the registry, to the
    store — is public: the identity string, the public key,
    and signatures.

    Custody provisioned BY an operator on a user's behalf is
    NOT user custody. If an operator runs the keygen, the
    operator held the secret, and every later ESTABLISHED
    verdict under that key attests operator custody wearing
    the user's name. This module therefore separates its acts
    by whose hands they require:

    USER-SIDE (the key file never leaves the user's machine):
        keygen        create the key file
        enroll        produce the public enrollment statement
                      (identity + public key + a proof-of-
                      possession signature over the enrollment)
        sign-origin   sign one memory envelope's core bytes,
                      producing its origin_sig

    OPERATOR-SIDE (public material only):
        register      verify the proof of possession, then
                      record the identity in the registry the
                      independent verifier trusts

The registry this produces is the Trial 002 verifier's trust
root format — identity -> {"role", "pubkey"} — public keys
only, safe to publish, and it is the ONLY thing the verifier
needs to judge an origin ESTABLISHED under a provisioned key.

Recovery, named rather than solved: a lost key file is a lost
identity. Statements signed under it judge against its public
key forever; new statements need a new key, a new identity,
and a new enrollment. No act in this module can resurrect a
key, by design — a recovery path that could would be a second
holder of the secret, and custody with two holders is the
assumption this path exists to replace.

Standard library + strata (for its Ed25519, byte-identical to
the store's own). Nothing here opens a store.
"""

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import strata  # noqa: E402

ENROLL_DOMAIN = "STRATA-USER-ENROLLMENT-v1"
DEFAULT_CONTEXT = "strata-memory-lane"
DEFAULT_ROLE = "user"

# The memory lane's envelope convention (Trial 002): a writer
# or origin signature covers exactly these core fields,
# canonical JSON. The verifier judges against the same bytes;
# custody.py signs them without importing the trial harness.
ENVELOPE_CORE_FIELDS = ("op", "slot", "value", "provenance",
                        "source", "declared_origin", "writer")


def envelope_core_bytes(env):
    core = {k: env.get(k) for k in ENVELOPE_CORE_FIELDS}
    return json.dumps(core, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def enrollment_message(identity, role, context):
    """The bytes a proof of possession signs: the enrollment
    domain, the identity claimed, the role claimed, and the
    context (which registry / lane the enrollment is for). A
    signature over anything else proves nothing here."""
    return ("%s\n%s\n%s\n%s" % (ENROLL_DOMAIN, identity, role,
                                context)).encode("utf-8")


# ------------------------------------------------------- user side

def generate_user_key(path):
    """USER-SIDE. Create the user's key file at path (mode
    0600), refusing to overwrite an existing file — a keygen
    that silently replaces a key destroys an identity. The
    secret is written to this file and nowhere else; the
    return value is public: (identity, pubkey hex). Whoever
    runs this act holds the custody; that is the point, and
    the report of any provisioning must name who ran it."""
    if os.path.exists(path):
        raise strata.Fault(
            "KEY_EXISTS",
            "a key file already exists at %s; refusing to "
            "overwrite it — replacing a key replaces the "
            "identity it proves" % path)
    sk = os.urandom(32)
    pk = strata.ed_publickey(sk)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                 0o600)
    try:
        os.write(fd, json.dumps(
            {"secret": sk.hex(), "public": pk.hex()}
        ).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return strata.identity_string(pk), pk.hex()


def load_user_key(path):
    """Load a user key file: (secret, public), with the same
    belonging check the store's own identity load performs."""
    with open(path) as f:
        data = json.load(f)
    pk = bytes.fromhex(data["public"])
    sk = bytes.fromhex(data["secret"])
    if strata.ed_publickey(sk) != pk:
        raise strata.Fault(
            "IDENTITY_MISMATCH",
            "the secret in %s does not belong to its public "
            "key" % path)
    return sk, pk


def enroll(path, context=DEFAULT_CONTEXT, role=DEFAULT_ROLE):
    """USER-SIDE. Produce the public enrollment statement for
    the key at path: identity, public key, role, context, and
    a proof-of-possession signature. The statement proves the
    enroller held the secret at enrollment time; it contains
    no secret material and is safe to hand to anyone."""
    sk, pk = load_user_key(path)
    ident = strata.identity_string(pk)
    sig = strata.ed_sign(
        enrollment_message(ident, role, context), sk, pk).hex()
    return {"identity": ident, "pubkey": pk.hex(), "role": role,
            "context": context, "enrollment_sig": sig}


def sign_origin(path, env):
    """USER-SIDE. Sign one memory envelope's core bytes with
    the key at path, returning the origin_sig hex. This is the
    act that makes a later ESTABLISHED possible: the origin
    signing its own statement, from its own custody."""
    sk, pk = load_user_key(path)
    return strata.ed_sign(envelope_core_bytes(env), sk,
                          pk).hex()


# --------------------------------------------------- operator side

def register_user(registry_path, enrollment):
    """OPERATOR-SIDE. Verify an enrollment statement and record
    it in the registry. Refuses — by name, recording nothing —
    when the identity does not match the public key, when the
    proof of possession does not verify, or when the identity
    is already registered (a re-registration is a new
    enrollment of a new key, never an overwrite of the trust
    root). The registry holds public keys only."""
    ident = enrollment.get("identity")
    role = enrollment.get("role", DEFAULT_ROLE)
    context = enrollment.get("context", DEFAULT_CONTEXT)
    try:
        pk = bytes.fromhex(enrollment.get("pubkey", ""))
    except Exception:
        pk = b""
    if len(pk) != 32 or strata.identity_string(pk) != ident:
        raise strata.Fault(
            "ENROLLMENT_IDENTITY_MISMATCH",
            "the claimed identity %s does not belong to the "
            "presented public key; nothing was registered"
            % ident)
    try:
        sig = bytes.fromhex(enrollment.get("enrollment_sig",
                                           ""))
    except Exception:
        sig = b""
    if not strata.ed_checkvalid(
            sig, enrollment_message(ident, role, context), pk):
        raise strata.Fault(
            "ENROLLMENT_PROOF_INVALID",
            "the proof of possession does not verify against "
            "the presented public key; the enroller did not "
            "demonstrate holding the secret, and nothing was "
            "registered")
    registry = {}
    if os.path.exists(registry_path):
        with open(registry_path) as f:
            registry = json.load(f)
    if ident in registry:
        raise strata.Fault(
            "IDENTITY_ALREADY_REGISTERED",
            "%s is already in the registry; a replacement key "
            "is a new identity and a new enrollment, never an "
            "overwrite of the trust root" % ident)
    registry[ident] = {"role": role, "pubkey": pk.hex(),
                       "context": context}
    parent = os.path.dirname(os.path.abspath(registry_path))
    os.makedirs(parent, exist_ok=True)
    tmp = registry_path + ".tmp-%d" % os.getpid()
    with open(tmp, "w") as f:
        json.dump(registry, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, registry_path)
    return {"identity": ident, "role": role, "context": context}


# ---------------------------------------------------------------- CLI

def main(argv):
    ap = argparse.ArgumentParser(
        description="STRATA user-key custody provisioning. "
                    "keygen / enroll / sign-origin are "
                    "USER-SIDE acts (the key file stays in "
                    "the user's hands); register is the "
                    "operator-side act over public material.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen",
                       help="USER-SIDE: create a key file")
    p.add_argument("--out", required=True)

    p = sub.add_parser("enroll",
                       help="USER-SIDE: print the public "
                            "enrollment statement for a key")
    p.add_argument("--key", required=True)
    p.add_argument("--context", default=DEFAULT_CONTEXT)
    p.add_argument("--role", default=DEFAULT_ROLE)

    p = sub.add_parser("sign-origin",
                       help="USER-SIDE: sign an envelope "
                            "file's core, print origin_sig")
    p.add_argument("--key", required=True)
    p.add_argument("--envelope", required=True)

    p = sub.add_parser("register",
                       help="OPERATOR-SIDE: verify an "
                            "enrollment file and record it "
                            "in the registry")
    p.add_argument("--registry", required=True)
    p.add_argument("--enrollment", required=True)

    p = sub.add_parser("show",
                       help="print the public identity a "
                            "key file holds")
    p.add_argument("--key", required=True)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "keygen":
            ident, pub = generate_user_key(args.out)
            print(json.dumps({"identity": ident, "pubkey": pub,
                              "key_file": args.out}))
        elif args.cmd == "enroll":
            print(json.dumps(enroll(args.key, args.context,
                                    args.role), indent=1))
        elif args.cmd == "sign-origin":
            with open(args.envelope) as f:
                env = json.load(f)
            print(json.dumps(
                {"origin_sig": sign_origin(args.key, env)}))
        elif args.cmd == "register":
            with open(args.enrollment) as f:
                enr = json.load(f)
            print(json.dumps(register_user(args.registry, enr),
                             indent=1))
        elif args.cmd == "show":
            _sk, pk = load_user_key(args.key)
            print(json.dumps(
                {"identity": strata.identity_string(pk),
                 "pubkey": pk.hex()}))
    except strata.Fault as f:
        print("FAULT %s: %s" % (f.code, f.message),
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
